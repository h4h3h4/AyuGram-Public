"""Static regression checks for the pinned overlay, not a proof of absence of bugs."""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

from prepare import BASE, OVERLAY, PATCH, git, require, verify_pin

CORE = "submodules/TelegramCore/Sources/"
PROTECTED = [
    "State/SynchronizePeerReadState.swift",
    "State/Core/SyncCoreReadStateExecutors.swift",
    "State/ManagedSynchronizeViewStoriesOperations.swift",
    "State/ManagedSecretChatOutgoingOperations.swift",
    "State/ManagedSynchronizeConsumeMessageContentsOperations.swift",
    "State/Sync/UpdateInterpreter.swift",
    "TelegramEngine/Messages/Stories.swift",
    "TelegramEngine/Messages/DeleteMessages.swift",
]


def check_project():
    workflow = (BASE / ".github/workflows/ios.yml").read_text(encoding="utf-8")
    require("pull_request_target" not in workflow and "write-all" not in workflow, "Unsafe workflow permissions")
    require("persist-credentials: false" in workflow and "contents: read" in workflow, "Unrestricted credential")
    for action in re.findall(r"^\s*-?\s*uses:\s+([^\s]+)", workflow, re.M):
        require(re.fullmatch(r"actions/(checkout|upload-artifact)@[a-f0-9]{40}", action), "Unpinned action")
    require(not re.search(r"(?i)\b(secrets|vars)\b|pull_request|workflow_run", workflow), "Unexpected workflow input")
    require("github.event.repository.default_branch" in workflow and "github.event_name == 'workflow_dispatch'" in workflow,
            "Manual template build required")
    require('config = build_config({}, True)' in (BASE / "scripts/build.py").read_text(encoding="utf-8"),
            "Template must use empty credentials")
    for svg in (BASE / "art").glob("*.svg"):
        require(ET.parse(svg).getroot().tag.endswith("svg"), "Invalid icon")
    added = "\n".join(line[1:] for line in PATCH.read_text(encoding="utf-8").splitlines()
                      if line.startswith("+") and not line.startswith("+++"))
    for source in OVERLAY.rglob("*.swift"):
        added += "\n" + source.read_text(encoding="utf-8")
    for token in ["URLSession.shared", "URL(string:", "URLRequest(", ".dataTask(", "NSLog(", "Logger.shared",
                  "print(", "UserDefaults", "UIPasteboard", "SecTrustSet", "try!", "kSecAttrAccessibleAlways",
                  "NSAllowsArbitraryLoads", "api.telegram.org", "fetchBackupIpsResolveGoogle:"]:
        require(token not in added, "Review newly introduced API " + token)
    sources = re.findall(r"Api\.functions\.([\w.]+)\(", added)
    require(sources == ["stories.activateStealthMode"], "Unexpected new MTProto request")
    for path in BASE.rglob("*"):
        if not path.is_file() or any(part in (".git", ".source", "Telegram-iOS", "dist", "__pycache__") for part in path.relative_to(BASE).parts):
            continue
        require(path.suffix.lower() not in (".p12", ".p8", ".cer", ".key", ".mobileprovision", ".ipa", ".pem"),
                "Signing material or build output in source package")
        require(not path.name.startswith(".env"), "Environment file in source package")
        data = path.read_text(encoding="utf-8")
        require(not re.search(r'(?i)(?:api[_-]?hash["\x27]?\s*[:=]\s*["\x27]?[0-9a-f]{32}|-----BEGIN (?:EC |RSA )?PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9]{32,})', data),
                "Possible embedded credential in " + path.name)
    print("Source and workflow checks passed")


def check_tree(tree):
    verify_pin(tree)
    git(tree, "apply", "--cached", "--check", "--whitespace=error", str(PATCH))
    git(tree, "diff", "--check", "--ignore-submodules=dirty")
    reviewed = {'State/ManagedAccountPresence.swift': '3507ecbeb505d31de1795cfb950acdefdb36c17d4fc2f42a5fbeb47426654a91', 'State/ManagedLocalInputActivities.swift': 'c67c25b45bf8be81990ce4f1a1308de7fd68493890a6aad6267dbf9a38c7e80f', 'State/Sync/StateReplay+Messages.swift': 'd7b9057bb28433a85d2b74a36f1a478889f440f40be35d45f16f4c03541a0617'}
    for path, digest in reviewed.items():
        require(hashlib.sha256((tree / CORE / path).read_bytes()).hexdigest() == digest, "Reviewed behavior changed: " + path)
    for path in PROTECTED:
        git(tree, "diff", "--exit-code", "HEAD", "--", CORE + path)
        require((tree / CORE / path).is_file(), "Missing upstream invariant")
    for source in OVERLAY.rglob("*.swift"):
        require(source.read_bytes() == (tree / source.relative_to(OVERLAY)).read_bytes(), "Overlay mismatch")
    build = (tree / "Telegram/BUILD").read_text(encoding="utf-8")
    registration = build.split('name = "UrlTypesInfoPlist"', 1)[1].split('    """.format(', 1)[0]
    require(registration.count("CFBundleURLSchemes") == 1 and "<string>ayugram</string>" in registration,
            "Unexpected deep link registration")
    for part, bad in [
        ("TelegramUI/Sources/AppDelegate.swift", ["localhost:", "example.com/", "downloadHTTPData(", "saveAppLog(", "maybeCheckForUpdates("]),
        ("MtProtoKit/Sources/MTBackupAddressSignals.m", ["dns.google", "dataForHttpUrl:"]),
        ("MtProtoKit/Sources/MTHttpRequestOperation.m", ["NSURLSession", "dataTaskWithRequest:"]),
        ("TelegramUniversalVideoContent/Sources/WebEmbedPlayerNode.swift", ["self.impl.setup(", "self.impl.pageReady()"]),
        ("BrowserUI/Sources/BrowserWebContent.swift", ["URLSession.shared", "self.webView.load(request)"]),
        ("TranslateUI/Sources/Translate.swift", ["translate.goo", "URLSession.shared"]),
        ("TelegramCore/Sources/State/AccountTaskManager.swift", ["managedSynchronizeAppLogEventsOperations("]),
        ("TelegramCore/Sources/Account/Account.swift", ["help.saveAppLog(", "managedNetworkTelemetryReports("]),
        ("TelegramCore/Sources/Network/Network.swift", ["NetworkTelemetry.shared(", "RecordingNetworkEngine("]),
        ("TelegramCore/Sources/TelegramEngine/Calls/RateCall.swift", ["saveCallDebug(", "saveCallLog(", "multipartUpload("]),
        ("TelegramCore/Sources/TelegramEngine/Feed/TelegramEngineFeed.swift", [".feedEventReporter."]),
        ("TelegramCore/Sources/Network/ProxyServersStatuses.swift", ["pingProxy("]),
        ("WalletContext/Sources/WalletStreaming.swift", [".webSocketTask(with:"]),
        ("BotPaymentsUI/Sources/BotCheckoutNativeCardEntryControllerNode.swift", [".createToken(", ".dataTask("]),
    ]:
        source = (tree / "submodules" / part).read_text(encoding="utf-8")
        require(not any(term in source for term in bad), "Review network path " + part)
    core = tree / CORE
    gate = (core / "TelegramEngine/Messages/TelegramEngineMessages.swift").read_text(encoding="utf-8").split("public func markStoryAsSeen(", 1)[1].split("\n        }", 1)[0]
    require(gate.index("current.contains(.stories)") < gate.index("return .complete()") < gate.index("_internal_markStoryAsSeen("), "Story visibility gate changed")
    chat = (tree / "submodules/TelegramUI/Sources/ChatController.swift").read_text(encoding="utf-8")
    require("secret || !mask.contains(.reads)" in chat and "Namespaces.Peer.SecretChat" in chat, "Read gate missing")
    for part, terms in [
        ("HGram/HGramHistory.swift", ["AES.GCM.open", "AES.GCM.seal", "kSecAttrAccessibleWhenUnlockedThisDeviceOnly",
                                     "kSecAttrSynchronizable as String: false", ".completeFileProtection",
                                     "isExcludedFromBackup = true", "SecItemDelete", "authenticating: Data(name.utf8)"]),
        ("TelegramEngine/Messages/DeleteMessagesInteractively.swift", [
            "message.author?.id == owner", "message.forwardInfo == nil", "!message.isCopyProtected()",
            "message.author?.id == id.peerId", "id.peerId != owner", "message.flags.contains(.Incoming)",
            "cached.myCopyProtectionEnableDate == nil", "case .known(nil) = cached.autoremoveTimeout", "AutoclearTimeoutMessageAttribute",
            "AutoremoveTimeoutMessageAttribute", "EphemeralMessageAttribute", "Namespaces.Peer.CloudUser",
            "message.media.isEmpty", "kind: .deletion"]),
        ("PendingMessages/RequestEditMessage.swift", ["kind: .edit", "id == messageId", "let record = network.hgramRecord"]),
        ("Network/Network.swift", ["hgramRecord: accountId.int64", "hgramRecord: nil", "let hgramRecord: Int64?"]),
        ("Account/AccountManager.swift", ["HGramHistory.retire(id.int64)"]),
        ("TelegramEngine/Messages/TelegramEngineMessages.swift", [".updateStoriesStealthMode(data)", "TimeInterval(until) >"]),
    ]:
        source = (core / part).read_text(encoding="utf-8")
        require(all(term in source for term in terms), "Missing security control " + part)
    rules = (tree / "build-system/bazel-rules/rules_apple/apple/internal/codesigning_support.bzl").read_text(encoding="utf-8")
    require('"disable_legacy_signing" in features' in rules, "Unknown Apple signing rules")
    for check in ["PostboxImportCheck.py", "QuickJSImportCheck.py"]:
        subprocess.run([sys.executable, "-B", "build-system/Make/" + check], cwd=tree, check=True)
    print("Protected upstream paths and Telegram import checks passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("tree", type=Path, nargs="?")
    args = parser.parse_args()
    check_project()
    if args.tree:
        check_tree(args.tree.resolve())
