import AccountContext
import Display
import Foundation
import ItemListUI
import PresentationDataUtils
import SwiftSignalKit
import TelegramCore
import TelegramPresentationData
import UIKit

private struct HGramEntry: ItemListNodeEntry {
    enum Content: Equatable {
        case header(String)
        case info(String)
        case open(String, String)
        case toggle(String, Bool)
        case erase(String)
    }

    let stableId: Int32
    let section: ItemListSectionId
    let content: Content

    static func < (lhs: HGramEntry, rhs: HGramEntry) -> Bool {
        return lhs.stableId < rhs.stableId
    }

    func item(presentationData: ItemListPresentationData, arguments: Any) -> ListViewItem {
        let model = arguments as? HGramModel
        switch content {
        case let .header(text):
            return ItemListSectionHeaderItem(presentationData: presentationData, text: text, sectionId: section)
        case let .info(text):
            return ItemListTextItem(presentationData: presentationData, text: .plain(text), sectionId: section)
        case let .open(text, detail):
            return ItemListDisclosureItem(presentationData: presentationData, systemStyle: .glass, title: text, label: detail, sectionId: section, style: .blocks, action: {
                model?.open(self.stableId)
            })
        case let .toggle(text, value):
            return ItemListSwitchItem(presentationData: presentationData, systemStyle: .glass, title: text, value: value, maximumNumberOfLines: 2, sectionId: section, style: .blocks, updated: { enabled in
                model?.toggle(self.stableId, enabled: enabled)
            })
        case let .erase(text):
            return ItemListActionItem(presentationData: presentationData, systemStyle: .glass, title: text, kind: .destructive, alignment: .natural, sectionId: section, style: .blocks, action: {
                model?.open(self.stableId)
            })
        }
    }
}

private struct HGramSummary: Equatable {
    var loaded = false
    var unavailable = false
    var missed = false
    var edits = false
    var deletions = false
    var incomingEdits = false
    var incomingDeletions = false
    var count = 0
}

private func hgramTime(_ timestamp: Int32, ru: Bool) -> String {
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: ru ? "ru_RU" : "en_US")
    formatter.dateStyle = .short
    formatter.timeStyle = .short
    return formatter.string(from: Date(timeIntervalSince1970: TimeInterval(timestamp)))
}

private final class HGramModel {
    let context: AccountContext
    weak var controller: ItemListController?
    let summary = ValuePromise(HGramSummary(), ignoreRepeated: true)
    private let presenceRequest = MetaDisposable()
    private let storyRequest = MetaDisposable()
    private var activating = false

    init(context: AccountContext) {
        self.context = context
    }

    deinit {
        self.presenceRequest.dispose()
        self.storyRequest.dispose()
    }

    private var ru: Bool {
        return context.sharedContext.currentPresentationData.with { $0.strings.baseLanguageCode.hasPrefix("ru") }
    }

    private func alert(_ text: String, confirm: String? = nil, destructive: Bool = false, action: @escaping () -> Void = {}) {
        let strings = context.sharedContext.currentPresentationData.with { $0.strings }
        var actions: [TextAlertAction] = []
        if let confirm {
            actions.append(TextAlertAction(type: .genericAction, title: strings.Common_Cancel, action: {}))
            actions.append(TextAlertAction(type: destructive ? .destructiveAction : .defaultAction, title: confirm, action: action))
        } else {
            actions.append(TextAlertAction(type: .defaultAction, title: strings.Common_OK, action: {}))
        }
        controller?.present(textAlertController(context: context, title: "AyuGram", text: text, actions: actions), in: .window(.root))
    }

    func update(_ action: HGramHistory.Action, viewRows: Bool = false) {
        HGramHistory.perform(action, record: context.account.id.int64) { [weak self] value, missed in
            guard let self else { return }
            self.summary.set(HGramSummary(loaded: true, unavailable: value == nil, missed: missed, edits: value?.edits ?? false, deletions: value?.deletions ?? false, incomingEdits: value?.incomingEdits == true, incomingDeletions: value?.incomingDeletions == true, count: value?.rows.count ?? 0))
            guard let value else {
                if case .read = action, !viewRows { return }
                self.alert(self.ru ? "Операция не подтверждена. Разблокируйте устройство и повторите попытку." : "Operation not confirmed. Unlock the device and try again.")
                return
            }
            if viewRows, UIApplication.shared.applicationState == .active, self.controller?.viewIfLoaded?.window != nil {
                if value.rows.isEmpty {
                    self.alert(self.ru ? "Пока нет записей." : "No entries yet.")
                } else {
                    self.controller?.push(hgramViewer(context: self.context, rows: value.rows))
                }
            } else if case .erase = action {
                self.alert(self.ru ? "Журнал этого аккаунта и его ключ удалены. Запись отключена." : "This account’s history and key have been removed. Recording is off.")
            }
        }
    }

    var privacy: AyuPrivacy { return AyuPrivacy.forRecord(context.account.id.int64) }

    func toggle(_ id: Int32, enabled: Bool) {
        let options: [Int32: AyuMask] = [-8: .all, -7: .online, -6: .reads, -5: .typing, -4: .voice, -3: .stories]
        if let option = options[id] {
            do {
                try privacy.set(option, enabled: enabled)
            } catch {
                alert(ru ? "Не удалось подтвердить сохранение. Проверьте переключатели при повторном открытии." : "Could not confirm saving. Reopen settings to verify.")
            }
        } else {
            let history: [Int32: HGramHistory.Kind] = [7: .edit, 8: .deletion, 9: .incomingEdit, 10: .incomingDeletion]
            if let kind = history[id] { update(.set(kind, enabled)) }
        }
    }

    func open(_ index: Int32) {
        let context = self.context
        switch index {
        case 1:
            presenceRequest.set((context.engine.privacy.requestAccountPrivacySettings()
            |> map(Optional.init)
            |> then(.single(nil))
            |> timeout(15.0, queue: .mainQueue(), alternate: .single(nil))
            |> take(1)
            |> deliverOnMainQueue).start(next: { [weak self] settings in
                guard let self, self.controller?.viewIfLoaded?.window != nil else { return }
                guard let settings else {
                    self.alert(self.ru ? "Не удалось получить настройки Telegram." : "Unable to load Telegram settings.")
                    return
                }
                self.controller?.push(selectivePrivacySettingsController(context: context, kind: .presence, current: settings.presence, globalSettings: settings.globalSettings, updated: { _, _, _, _ in }))
            }))
        case 3:
            guard !activating else { return }
            storyRequest.set((context.engine.data.get(
                TelegramEngine.EngineData.Item.Peer.Peer(id: context.account.peerId),
                TelegramEngine.EngineData.Item.Configuration.StoryConfigurationState(),
                TelegramEngine.EngineData.Item.Configuration.App()
            ) |> deliverOnMainQueue).start(next: { [weak self] peer, config, app in
                guard let self, !self.activating else { return }
                let ru = self.ru
                guard peer?.isPremium == true else {
                    self.alert(ru ? "Для анонимного просмотра историй нужен Telegram Premium." : "Story Stealth Mode requires Telegram Premium.")
                    return
                }
                let state = config.stealthModeState.actualizedNow()
                if let until = state.activeUntilTimestamp {
                    let time = hgramTime(until, ru: ru)
                    self.alert(ru ? "Сохранённое время окончания режима — \(time). Это локальные данные. Telegram мог не скрыть просмотр." : "Saved end time is \(time). This is local information. Your view may still be visible.")
                    return
                }
                if let until = state.cooldownUntilTimestamp {
                    self.alert((ru ? "По локальным данным следующая активация возможна с " : "According to local data, try again at ") + hgramTime(until, ru: ru))
                    return
                }
                var explanation = ru ? "Telegram скроет недавние и следующие просмотры на ограниченное время. Досрочно отменить режим нельзя." : "Telegram will hide recent and upcoming views for a limited time. You cannot end the period early."
                if let past = app.data?["stories_stealth_past_period"] as? Double,
                   let future = app.data?["stories_stealth_future_period"] as? Double,
                   past >= 0, past < 86400, future > 0, future < 86400 {
                    explanation += ru ? "\nДо активации \(Int(past)) с, после \(Int(future)) с." : "\nBefore activation \(Int(past)) s, after activation \(Int(future)) s."
                }
                self.alert(explanation, confirm: ru ? "Включить" : "Activate") { [weak self] in
                    self?.activate()
                }
            }))
        case 20:
            update(.read, viewRows: true)
        case 21:
            alert(ru ? "Удалить все версии и удалённые тексты этого аккаунта с устройства и отключить запись? Восстановление невозможно." : "Erase all revisions and deleted texts for this account on this device and stop recording? This cannot be undone.", confirm: ru ? "Удалить" : "Erase", destructive: true) { [weak self] in
                self?.update(.erase)
            }
        case 23:
            update(.read)
        default:
            break
        }
    }

    private func activate() {
        guard !activating else { return }
        activating = true
        storyRequest.set((context.engine.messages.hgramActivateStoryPrivacy()
        |> timeout(20.0, queue: .mainQueue(), alternate: .single(nil))
        |> take(1)
        |> deliverOnMainQueue).start(next: { [weak self] deadline in
            guard let self else { return }
            self.activating = false
            if let deadline {
                self.alert((self.ru ? "Telegram подтвердил режим до " : "Telegram confirmed Stealth Mode until ") + hgramTime(deadline, ru: self.ru))
            } else {
                self.alert(self.ru ? "Нет подтверждения от Telegram. Просмотр может быть виден автору." : "No confirmation from Telegram. Your view may be visible to the author.")
            }
        }))
    }
}

/// AyuGram follows the in-app language, including after a language switch.
public func hgramController(context: AccountContext) -> ViewController {
    let model = HGramModel(context: context)
    let signal = combineLatest(queue: .mainQueue(), context.sharedContext.presentationData, model.summary.get(), model.privacy.changes)
    |> map { presentation, summary, mask -> (ItemListControllerState, (ItemListNodeState, Any)) in
        let ru = presentation.strings.baseLanguageCode.hasPrefix("ru")
        let data = ItemListPresentationData(presentation)
        var entries: [HGramEntry] = []
        func add(_ id: Int32, _ section: Int32, _ content: HGramEntry.Content) {
            entries.append(HGramEntry(stableId: id, section: section, content: content))
        }
        add(-9, -1, .header(ru ? "Приватность на этом устройстве" : "Privacy on this device"))
        add(-8, -1, .toggle(ru ? "Режим призрака" : "Ghost mode", mask.contains(.all)))
        add(-7, -1, .toggle(ru ? "Скрывать онлайн" : "Hide online status", mask.contains(.online)))
        add(-6, -1, .toggle(ru ? "Не отмечать чаты прочитанными" : "Keep chats unread", mask.contains(.reads)))
        add(-5, -1, .toggle(ru ? "Скрывать набор текста" : "Hide typing", mask.contains(.typing)))
        add(-4, -1, .toggle(ru ? "Скрывать запись голоса" : "Hide voice recording", mask.contains(.voice)))
        add(-3, -1, .toggle(ru ? "Скрывать просмотр историй" : "Hide story views", mask.contains(.stories)))
        add(-2, -1, .info(ru ? "Общий переключатель меняет все пять настроек. Функции нарушают условия Telegram API. Возможны ограничения доступа. Сообщения, реакции, другие устройства и уже отправленные запросы могут выдать активность." : "The master switch changes all five options. These features violate Telegram API terms and may result in restrictions. Messages, reactions, other devices and existing requests can reveal activity."))
        add(-1, -1, .info(ru ? "Чаты и истории могут оставаться непрочитанными. Позднее прочтение может охватить и предыдущие сообщения или истории. Секретные чаты отмечаются как обычно." : "Chats and stories may remain unread. Later reads can include earlier messages or stories. Secret chats keep normal read behavior."))
        add(0, 0, .header(ru ? "Приватность в Telegram" : "Telegram privacy"))
        add(1, 0, .open(ru ? "Время захода и чтения" : "Last seen and read time", ""))
        add(2, 0, .info(ru ? "Ограничьте видимость времени захода, чтобы появилась настройка времени чтения. Правила аккаунта действуют и на других устройствах." : "Restrict Last Seen to reveal Hide Read Time. Account settings apply on other devices too."))
        add(3, 1, .open(ru ? "Режим историй Telegram" : "Telegram Story Stealth Mode", "Premium"))
        add(4, 1, .info(ru ? "Режим временный. Ответ или реакция могут раскрыть просмотр." : "This mode is temporary. Replies or reactions can reveal your view."))
        add(6, 2, .header(ru ? "На этом iPhone" : "On this iPhone"))
        if !summary.loaded {
            add(9, 2, .info(ru ? "Чтение журнала…" : "Loading history…"))
        } else {
            if !summary.unavailable {
                add(7, 2, .toggle(ru ? "Сохранять мои правки" : "Keep my previous versions", summary.edits))
                add(8, 2, .toggle(ru ? "Сохранять удалённое мной" : "Keep texts I delete", summary.deletions))
                add(9, 2, .toggle(ru ? "История правок собеседника" : "Keep incoming revisions", summary.incomingEdits))
                add(10, 2, .toggle(ru ? "Удалённые входящие сообщения" : "Keep deleted incoming texts", summary.incomingDeletions))
                add(11, 2, .info(ru ? "До 200 текстов из личных чатов. Входящие копируются из локальной базы при обработке изменения. Без медиа, пересылок, таймеров и защиты от копирования. Отключение записи сохраняет старые копии." : "Up to 200 private chat texts from local data. Excludes media, forwards, timers and protected content. Turning recording off keeps existing copies."))
                add(20, 3, .open(ru ? "Открыть журнал" : "View history", "\(summary.count)"))
            }
            add(21, 3, .erase(ru ? "Удалить журнал и ключ" : "Erase history and key"))
            if summary.unavailable || summary.missed {
                add(22, 3, .info(summary.unavailable ? (ru ? "Журнал недоступен. Разблокируйте устройство и повторите попытку." : "History unavailable. Unlock the device and try again.") : (ru ? "Некоторые записи могли не сохраниться." : "Some entries may not have been saved.")))
                add(23, 3, .open(ru ? "Обновить" : "Refresh", ""))
            }
        }
        add(24, 4, .info(ru ? "AyuGram — неофициальный клиент на базе Telegram API." : "AyuGram is an unofficial client using the Telegram API."))
        let state = ItemListControllerState(presentationData: data, title: .text("AyuGram"), leftNavigationButton: nil, rightNavigationButton: nil, backNavigationButton: ItemListBackButton(title: presentation.strings.Common_Back))
        return (state, (ItemListNodeState(presentationData: data, entries: entries, style: .blocks, animateChanges: false), model))
    }
    let controller = ItemListController(context: context, state: signal)
    model.controller = controller
    controller.didAppear = { _ in model.update(.read) }
    return controller
}

private final class HGramObservation {
    var token: NSObjectProtocol?
    deinit {
        if let token { NotificationCenter.default.removeObserver(token) }
    }
}

private func hgramViewer(context: AccountContext, rows: [HGramHistory.Row]) -> ViewController {
    let data = ItemListPresentationData(context.sharedContext.currentPresentationData.with { $0 })
    let ru = data.strings.baseLanguageCode.hasPrefix("ru")
    var entries: [HGramEntry] = []
    for (i, row) in rows.reversed().enumerated() {
        let kind: String
        switch row.kind {
        case .edit: kind = ru ? "Моё до правки" : "Mine before edit"
        case .deletion: kind = ru ? "Моё удалено" : "Mine deleted"
        case .incomingEdit: kind = ru ? "Входящее до правки" : "Incoming before edit"
        case .incomingDeletion: kind = ru ? "Входящее удалено" : "Incoming deleted"
        }
        let date = hgramTime(Int32(clamping: Int64(row.timestamp.timeIntervalSince1970)), ru: ru)
        entries.append(HGramEntry(stableId: Int32(2 * i), section: Int32(i), content: .header("\(kind) · \(date) · #\(row.messageId)")))
        entries.append(HGramEntry(stableId: Int32(2 * i + 1), section: Int32(i), content: .info(row.text)))
    }
    let state = ItemListControllerState(presentationData: data, title: .text(ru ? "Журнал" : "History"), leftNavigationButton: nil, rightNavigationButton: nil, backNavigationButton: ItemListBackButton(title: data.strings.Common_Back))
    let screen = ItemListNodeState(presentationData: data, entries: entries, style: .blocks, animateChanges: false)
    let observer = HGramObservation()
    let controller = ItemListController(context: context, state: .single((state, (screen, observer))))
    observer.token = NotificationCenter.default.addObserver(forName: UIApplication.willResignActiveNotification, object: nil, queue: .main) { [weak controller] _ in
        controller?.viewIfLoaded?.isHidden = true
        controller?.dismiss()
    }
    return controller
}
