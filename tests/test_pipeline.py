from pathlib import Path
import io
import json
import plistlib
import struct
import sys
import unittest
from unittest.mock import patch
import zipfile

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE / "scripts"))
import audit
import build
import checks
import ipa
import prepare


class BuildTests(unittest.TestCase):
    def test_serial_sync_keeps_every_target(self):
        source = "TEST_SUITES = " + repr({"sync": list(build.SYNC_TARGETS)})
        self.assertEqual(build.sync_args(source), ["--target=" + target for target in build.SYNC_TARGETS])
        for targets in ([], list(build.SYNC_TARGETS[:-1]), list(build.SYNC_TARGETS) + ["//extra"]):
            with self.assertRaises(RuntimeError):
                build.sync_args("TEST_SUITES = " + repr({"sync": targets}))

    def test_large_sync_failure_summary(self):
        import tempfile
        from contextlib import redirect_stdout
        with tempfile.TemporaryDirectory(dir=BASE) as folder:
            tree = Path(folder)
            for suite in ("TelegramCoreTests", "TelegramCoreTestsLeanSyncCore"):
                path = tree / "bazel-testlogs/submodules/TelegramCore" / suite / "test.log"
                path.parent.mkdir(parents=True)
                path.write_text("noise\n" * 190000 +
                                "/private/X.swift:53: error: -[Suite testOne] : XCTAssertEqual failed: PRIVATE_DATA\n"
                                "Test Case '-[Module.Suite testOne]' failed (0.4 seconds).\n",
                                encoding="utf-8")
            output = io.StringIO()
            with redirect_stdout(output):
                build.sync_diagnostics(tree)
            self.assertEqual(output.getvalue().count("X.swift:53 XCTAssertEqual"), 2)
            self.assertEqual(output.getvalue().count("Module.Suite.testOne"), 2)
            self.assertNotIn("PRIVATE_DATA", output.getvalue())

    def test_story_and_status_gates(self):
        diff = prepare.PATCH.read_text(encoding="utf-8")
        for marker in ["current.contains(.stories)", "secret || !mask.contains(.reads)",
                       "activity == .typingText && mask.contains(.typing)",
                       "activity == .recordingVoice && mask.contains(.voice)", "active && !mask.contains(.online)"]:
            self.assertEqual(diff.count(marker), 1)

    def test_incoming_capture_is_separate(self):
        diff = prepare.PATCH.read_text(encoding="utf-8")
        self.assertEqual(diff.count("kind: .incomingDeletion"), 2)
        self.assertEqual(diff.count("kind: .incomingEdit,"), 1)
        for term in ["message.author?.id == id.peerId", "message.attributes.contains(where: { $0 is EditedMessageAttribute })",
                     "AyuPrivacy.bind(postbox, record: id.int64)", "AyuPrivacy.record(for: postbox)"]:
            self.assertIn(term, diff)

    def test_ayugram_settings(self):
        ui = (prepare.OVERLAY / "submodules/SettingsUI/Sources/HGramController.swift").read_text(encoding="utf-8")
        self.assertNotIn('"HGram"', ui)
        self.assertIn('title: .text("AyuGram")', ui)
        for option in ("all", "online", "reads", "typing", "voice", "stories"):
            self.assertIn("mask.contains(." + option + ")", ui)

    def test_unsigned_profile_scope(self):
        guard = b"    if platform_prerequisites.platform.is_device:\n"
        action = guard + b"        processor_partials.append(\n            partials.provisioning_profile_partial())\n"
        sample = b"def _ios_application_impl(ctx):\n" + action + b"def _ios_app_clip_impl(ctx):\n" + action
        with self.assertRaises(RuntimeError):
            build.unsigned_packaging(sample)
        with patch.object(build, "RULES_SHA", build.hashlib.sha256(sample).hexdigest()):
            result = build.unsigned_packaging(sample)
        self.assertTrue(result.endswith(b"def _ios_app_clip_impl(ctx):\n" + action))
        self.assertEqual(result.count(b"partials.provisioning_profile_partial("), 2)
        self.assertIn(b'label.package == "Telegram" and label.name == "Telegram"', result)
        self.assertIn(b'provisioning_profile == None', result)
        for flag in ("ayugram_unsigned_archive", "disable_legacy_signing"):
            self.assertIn("--features=" + flag, build.BAZEL_OPTIONS)
            self.assertIn(f'"{flag}" in features and'.encode(), result)

    def config(self, **changes):
        env = dict(TG_API_ID="123", TG_API_HASH="01234567" * 4, AYU_BUNDLE_ID="org.example.ayugram")
        env.update(changes)
        return build.build_config(env, False)

    def test_control_ignores_credentials(self):
        conf = build.build_config({"TG_API_HASH": "unexpected"}, True)
        self.assertEqual((conf["api_id"], conf["api_hash"]), ("0", ""))

    def test_device_requires_credentials(self):
        with self.assertRaises(RuntimeError):
            build.build_config({}, False)

    def test_no_injection_or_published_bundle(self):
        for key, value in [("TG_API_ID", "0"), ("TG_API_ID", "1000\n"), ("TG_API_ID", "2147483648"),
                           ("TG_API_HASH", "x" * 32), ("TG_API_HASH", "a" * 32),
                           ("TG_API_HASH", "1" * 30 + '"\n'), ("AYU_BUNDLE_ID", "ph.telegra.Telegraph"),
                           ("AYU_BUNDLE_ID", "org.telegram.Test"), ("AYU_BUNDLE_ID", "org..App"),
                           ("AYU_BUNDLE_ID", "com.example.bad/path")]:
            with self.subTest(key=key, value=value), self.assertRaises(RuntimeError):
                self.config(**{key: value})

    def test_configuration(self):
        result = self.config()
        self.assertEqual(result["is_internal_build"], "false")
        self.assertFalse(result["enable_icloud"])
        self.assertFalse(result["enable_siri"])
        self.assertTrue(all(x in build.BAZEL_OPTIONS for x in
                            ("disableExtensions", "disableProvisioningProfiles", "disable_legacy_signing")))

    def test_ambiguous_source_edits_fail_closed(self):
        for old in ("aabc", "ab", "cab"):
            with self.subTest(old=old), self.assertRaises((RuntimeError, ValueError)):
                prepare.remove_range(old, "a", "c")

    def test_pin_and_patch(self):
        self.assertEqual(len(prepare.PIN["submodules"]), 14)
        self.assertEqual(len(prepare.PIN["commit"]), 40)
        text = prepare.PATCH.read_text(encoding="utf-8")
        for path in checks.PROTECTED:
            self.assertNotIn("diff --git a/" + checks.CORE + path, text)
        self.assertIn("hgramCapture(", text)
        self.assertIn("HGramHistory.retire(", text)
        self.assertNotIn("diff --git a/build-system/Make", text)

    def test_project_controls(self):
        checks.check_project()

    def test_unexpected_advisory_blocks(self):
        key = {"package": {"name": "chrono"}, "version": "0.4.45"}
        self.assertEqual(audit.classify("cargo", key, ["RUSTSEC-2026-0543"]), "unmaintained")
        self.assertEqual(audit.classify("cargo", key, ["RUSTSEC-2026-0543", "NEW"]), "review-required")
        self.assertEqual(audit.classify("gitlink", {}, ["NEW"]), "review-required")

    def test_existing_osv_reports_and_new_go_advisory(self):
        baseline = json.loads((BASE / "docs/osv-local.json").read_text(encoding="utf-8"))
        self.assertEqual(baseline["commit"], prepare.PIN["commit"])
        self.assertTrue(baseline["results"])
        for row in baseline["results"]:
            self.assertEqual(audit.classify(row["kind"], row["query"], row["matches"]), row["assessment"])
            if row["kind"] == "build-go":
                self.assertEqual(audit.classify("build-go", row["query"], row["matches"] + ["NEW"]), "review-required")

    def test_incomplete_osv_fails(self):
        with patch.object(audit.urllib.request, "urlopen") as opener, patch.object(audit.time, "sleep"):
            opener.side_effect = lambda *a, **k: io.BytesIO(json.dumps({"results": []}).encode())
            with self.assertRaises(ValueError):
                audit.query([("gitlink", "test", {"commit": "f" * 40})])

    def test_osv_errors_are_not_a_clean_report(self):
        for row in ({"error": "failed"}, {"next_page_token": "2"}, {"vulns": [{}]}, {"vulns": None}):
            with self.subTest(row=row), patch.object(audit.urllib.request, "urlopen") as opener, patch.object(audit.time, "sleep"):
                opener.side_effect = lambda *a, **k: io.BytesIO(json.dumps({"results": [row]}).encode())
                with self.assertRaises(ValueError):
                    audit.query([("gitlink", "test", {"commit": "f" * 40})])

    def test_sync_runtime_matches_device(self):
        runtimes = [
            dict(name="iOS 27.1", version="27.1", isAvailable=True, supportedDeviceTypes=[{"name": "iPhone Duo"}]),
            dict(name="iOS 27.0", version="27.0", isAvailable=True, supportedDeviceTypes=[{"name": "iPhone 17"}]),
            dict(name="iOS 26.5", version="26.5", isAvailable=False),
        ]
        self.assertEqual(build.choose_runtime(runtimes), "27.0")
        with self.assertRaises(RuntimeError):
            build.choose_runtime(runtimes[:1])

    def test_reject_ambiguous_build_target(self):
        with self.assertRaisesRegex(RuntimeError, "Choose either"):
            build.build(Path("."), control=True, sync_tests=True)


class IpaTests(unittest.TestCase):
    # Synthetic headers in memory only. They are never packaged as an artifact.
    @staticmethod
    def header(cpu=0x0100000C, platform=2, signed=False):
        commands = struct.pack("<6I", 0x32, 24, platform, 0, 0, 0)
        if signed:
            commands += struct.pack("<4I", 0x1D, 16, 0, 0)
        return struct.pack("<8I", 0xFEEDFACF, cpu, 0, 2, 1 + signed, len(commands), 0, 0) + commands

    def test_detects_signature(self):
        self.assertFalse(ipa.inspect_macho(self.header()))
        self.assertTrue(ipa.inspect_macho(self.header(signed=True)))

    def test_rejects_simulator_and_wrong_cpu(self):
        for data in (self.header(platform=7), self.header(cpu=0x01000007)):
            with self.assertRaises(RuntimeError):
                ipa.inspect_macho(data)

    def test_truncation(self):
        for data in (b"", self.header()[:-1], self.header()[:32] + bytes(24)):
            with self.assertRaises(RuntimeError):
                ipa.inspect_macho(data)

    def inspect(self, extra=None, **changes):
        data = io.BytesIO()
        root = "Payload/Telegram.app/"
        info = dict(CFBundleDisplayName="AyuGram", CFBundleIdentifier="org.example.app",
                    CFBundleSupportedPlatforms=["iPhoneOS"], CFBundleExecutable="Telegram",
                    CFBundlePackageType="APPL")
        info.update(changes)
        with zipfile.ZipFile(data, "w") as archive:
            archive.writestr(root + "Info.plist", plistlib.dumps(info))
            exe = zipfile.ZipInfo(root + "Telegram")
            exe.external_attr = 0o100755 << 16
            archive.writestr(exe, self.header())
            if extra:
                archive.writestr(root + extra, b"")
        with zipfile.ZipFile(data) as archive:
            return ipa.check_members(archive, "org.example.app", "AyuGram")

    def test_layout(self):
        self.assertEqual(self.inspect(), "Payload/Telegram.app/Telegram")

    def test_unsafe_members(self):
        for item in ["../other", "_CodeSignature/CodeResources", "embedded.mobileprovision",
                     "PlugIns/X.appex/Info.plist", "Watch/test", "secret.p12"]:
            with self.subTest(item=item), self.assertRaises(RuntimeError):
                self.inspect(item)

    def test_identity_and_platform(self):
        for changes in [dict(CFBundleDisplayName="Other"), dict(CFBundleIdentifier="org.other.app"),
                        dict(CFBundleSupportedPlatforms=["iPhoneSimulator"]), dict(CFBundleExecutable="Missing")]:
            with self.assertRaises(RuntimeError):
                self.inspect(**changes)


if __name__ == "__main__":
    unittest.main()
