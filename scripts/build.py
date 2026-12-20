"""Run upstream Make.py with a fresh, runner-local configuration and no signing identity."""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile

from ipa import package
from prepare import BASE, PIN, git, require, verify_pin

BAZEL_OPTIONS = """
# Single-app, unsigned input for local signing. Device binaries, not a simulator archive.
build --//Telegram:disableExtensions
build --//Telegram:disableProvisioningProfiles
build --features=disable_legacy_signing
build --features=ayugram_unsigned_archive
build --jobs=2
"""

RULES_PATH = "build-system/bazel-rules/rules_apple/apple/internal/ios_rules.bzl"
RULES_SHA = "b6776b1c10a2c965f01259dd95ebe1b045afc5e22b3446b8ae81d44f11c3a7da"


def unsigned_packaging(source):
    """Skip embedding a nonexistent profile only for our explicitly unsigned app.

    The pinned rules_apple honors disable_legacy_signing for signing but still
    schedules the embed-profile action for every device application.
    """
    require(hashlib.sha256(source).hexdigest() == RULES_SHA, "Unexpected rules_apple source")
    start = source.index(b"def _ios_application_impl(ctx):")
    end = source.index(b"def _ios_app_clip_impl(ctx):", start)
    app = source[start:end]
    guard = b"    if platform_prerequisites.platform.is_device:\n"
    marker = guard + b"        processor_partials.append(\n            partials.provisioning_profile_partial("
    require(app.count(marker) == 1, "Unknown profile embedding action")
    replacement = b"""    ayu_unsigned_archive = (
        label.package == "Telegram" and label.name == "Telegram" and
        "ayugram_unsigned_archive" in features and
        "disable_legacy_signing" in features and
        provisioning_profile == None
    )
    if platform_prerequisites.platform.is_device and not ayu_unsigned_archive:
"""
    return source[:start] + app.replace(marker, replacement + marker[len(guard):]) + source[end:]


def build_config(environment, control):
    if control:
        bundle, ident, digest = "org.local.ayugram.control", "0", ""
    else:
        ident = environment.get("TG_API_ID", "")
        digest = environment.get("TG_API_HASH", "")
        bundle = environment.get("AYU_BUNDLE_ID", "")
        require(re.fullmatch(r"[1-9][0-9]{0,9}", ident) and int(ident) < 2 ** 31, "Invalid TG_API_ID")
        require(re.fullmatch(r"[0-9a-f]{32}", digest) and len(set(digest)) > 1, "Invalid TG_API_HASH")
        require(len(bundle) <= 150 and re.fullmatch(r"[A-Za-z][A-Za-z0-9-]*(?:\.[A-Za-z][A-Za-z0-9-]*){2,}", bundle),
                "Invalid AYU_BUNDLE_ID")
        require(not bundle.lower().startswith(("org.telegram.", "ph.telegra.", "com.apple.")), "Use a unique bundle")
    return dict(bundle_id=bundle, api_id=ident, api_hash=digest,
                team_id="UNSIGNED00", is_internal_build="false", is_appstore_build="false",
                appstore_id="0", app_specific_url_scheme="ayugram", premium_iap_product_id="",
                enable_siri=False, enable_icloud=False)


def run_redacted(command, cwd, config):
    env = {k: v for k, v in os.environ.items()
           if k not in ("TG_API_ID", "TG_API_HASH", "GITHUB_TOKEN", "GH_TOKEN", "ACTIONS_RUNTIME_TOKEN")}
    with subprocess.Popen(command, cwd=cwd, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, errors="replace") as process:
        for line in process.stdout:
            if config["api_hash"]:
                line = line.replace(config["api_hash"], "***").replace(config["api_id"], "***")
            if "APP_CONFIG_API_" in line or "telegram_api_hash" in line:
                line = "[redacted build configuration]\n"
            print(line, end="", flush=True)
        require(process.wait() == 0, "Telegram Make.py failed. IPA will not be published.")


SYNC_TARGETS = (
    "//submodules/TelegramCore:TelegramCoreTests",
    "//submodules/TelegramCore:TelegramCoreTestsLeanSyncCore",
    "//submodules/TelegramCore/SyncCore/...",
    "//third-party/lean-runtime/...",
)


def sync_args(source):
    # Make.py forces four local test jobs for --suite, but respects Bazel's
    # local_test_jobs setting for explicit targets. Preserve the entire suite.
    suites = [ast.literal_eval(stmt.value) for stmt in ast.parse(source).body
              if isinstance(stmt, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "TEST_SUITES"
                                                     for t in stmt.targets)]
    require(len(suites) == 1 and suites[0].get("sync") == list(SYNC_TARGETS), "Unexpected upstream sync suite")
    return ["--target=" + target for target in SYNC_TARGETS]


def sync_diagnostics(tree):
    # Bazel suppresses an entire test transcript over 1 MiB. Never publish raw fixture data.
    for suite in ("TelegramCoreTests", "TelegramCoreTestsLeanSyncCore"):
        path = tree / "bazel-testlogs/submodules/TelegramCore" / suite / "test.log"
        found = set()
        try:
            with path.open(encoding="utf-8", errors="replace") as log:
                for line in log:
                    case = re.search(r"Test Case '[-+]\[([\w.]+) (\w+)\]' failed", line)
                    source = re.search(r"([\w.-]+\.swift:\d+)(?::\d+)?: error:", line)
                    if case:
                        found.add(".".join(case.groups()))
                    if source:
                        assertion = re.search(r"\b(XCTAssert\w*|XCTFail|XCTUnwrap)\b", line)
                        found.add(source[1] + (" " + assertion[1] if assertion else ""))
        except OSError:
            print(suite, "test.log unavailable", flush=True)
            continue
        print(suite, "XCTest failure locations:", len(found), flush=True)
        for item in sorted(found)[:150]:
            print("  XCTest:", item, flush=True)


def choose_runtime(runtimes):
    for version in ("26.5", "27.1", "27.0"):
        for runtime in runtimes:
            if not (runtime["name"].startswith("iOS ") and runtime["isAvailable"] and runtime["version"] == version):
                continue
            devices = runtime.get("supportedDeviceTypes")
            if devices is None or any(device["name"] == "iPhone 17" for device in devices):
                return version
    raise RuntimeError("No compatible iPhone 17 simulator runtime for Xcode 27.1")


def build(tree, control, sync_tests=False):
    require(not (control and sync_tests), "Choose either the control build or the sync suite")
    require(sys.platform == "darwin" and platform.machine() == "arm64", "Apple Silicon macOS required")
    require(sys.version_info >= (3, 11), "Python 3.11+ required")
    verify_pin(tree)
    require(subprocess.check_output(["xcodebuild", "-version"], text=True).splitlines()[0] ==
            "Xcode " + PIN["versions"]["xcode"], "Xcode version mismatch")
    if control:
        require(not git(tree, "status", "--porcelain", "--ignore-submodules=dirty"), "Control build must use original code")
    else:
        require((tree / "submodules/SettingsUI/Sources/HGramController.swift").exists(), "Missing HGram")
    for path, ref in PIN["submodules"].items():
        require(git(tree / path, "rev-parse", "HEAD") == ref, "Invalid submodule " + path)
    # Never use the runner environment as a source of Telegram credentials.
    config = build_config({}, True)
    if not (control or sync_tests):
        config["bundle_id"] = "org.local.ayugram.personal"
    require(config["api_id"] == "0" and not config["api_hash"], "Expected empty API configuration")
    build_number = 100000 + int(os.getenv("GITHUB_RUN_NUMBER", "1"))
    ipa = tree / "bazel-bin/Telegram/Telegram.ipa"
    require(not ipa.exists(), "Use a fresh build directory")
    variables = tree / "build-input/configuration-repository/variables.bzl"
    require(not variables.exists(), "Stale build configuration")
    temp = os.environ.get("RUNNER_TEMP")
    with tempfile.TemporaryDirectory(dir=temp) as private:
        private = Path(private)
        config_file = private / "build.json"
        # The temporary directory is owner-only. Limit the config itself without
        # changing permissions on binaries produced by Xcode or Bazel.
        with os.fdopen(os.open(config_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as stream:
            json.dump(config, stream)
        rc = tree / ".bazelrc"
        original = rc.read_bytes()
        rules = tree / RULES_PATH
        saved_rules = None
        try:
            if sync_tests:
                # The upstream target requests iOS 26.5. Hosted Xcode 27 images can ship
                # with newer runtimes only. Avoid competing simulator boots.
                runtimes = json.loads(subprocess.check_output(["xcrun", "simctl", "list", "runtimes", "-j"]))["runtimes"]
                version = choose_runtime(runtimes)
                runner = tree / "submodules/TelegramCore/BUILD"
                raw = runner.read_text(encoding="utf-8")
                require(raw.count('os_version = "26.5"') == 1, "Unknown TelegramCore simulator configuration")
                runner.write_text(raw.replace('os_version = "26.5"', f'os_version = "{version}"'), encoding="utf-8")
                print("TelegramCore sync tests on iOS", version)
                rc.write_bytes(original + b"\nbuild --//Telegram:disableProvisioningProfiles\nbuild --jobs=2\ntest --local_test_jobs=1\n")
            else:
                source = rules.read_bytes()
                adapted = unsigned_packaging(source)
                saved_rules = source
                rules.write_bytes(adapted)
                rc.write_bytes(original + BAZEL_OPTIONS.encode("ascii"))
            args = [sys.executable, "-u", "build-system/Make/Make.py",
                    "--bazelUserRoot=" + str(private / "bazel"),
                    "test" if sync_tests else "build",
                    "--configurationPath=" + str(config_file), "--xcodeManagedCodesigning"]
            args += sync_args((tree / "build-system/Make/Make.py").read_text(encoding="utf-8")) if sync_tests else ["--configuration=release_arm64",
                                                          "--buildNumber=" + str(build_number)]
            print("Free disk before Make.py (GiB)", shutil.disk_usage(tree).free // 2**30, flush=True)
            try:
                run_redacted(args, tree, config)
            except RuntimeError:
                if sync_tests:
                    sync_diagnostics(tree)
                raise
            if sync_tests:
                return
            require(ipa.is_file(), "Fresh device IPA was not generated")
            if control:
                package(ipa, private / "control.ipa", config["bundle_id"], "Telegram")
                print("Verified control archive. It will be discarded.")
            else:
                out = BASE / "dist"
                out.mkdir(exist_ok=True)
                package(ipa, out / "AyuGram-template.ipa", config["bundle_id"], "AyuGram")
        finally:
            if saved_rules is not None:
                rules.write_bytes(saved_rules)
            if sync_tests and "raw" in locals():
                runner.write_text(raw, encoding="utf-8")
            rc.write_bytes(original)
            variables.unlink(missing_ok=True)
            config_file.unlink(missing_ok=True)
            version = PIN["versions"]["bazel"].split(":")[0]
            bazel = tree / f"build-input/bazel-{version}-darwin-arm64"
            if bazel.is_file():
                subprocess.run([str(bazel), "--output_user_root=" + str(private / "bazel"), "shutdown"],
                               cwd=tree, timeout=90, check=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("tree", type=Path)
    parser.add_argument("--control", action="store_true")
    parser.add_argument("--sync-tests", action="store_true")
    args = parser.parse_args()
    build(args.tree.resolve(), args.control, args.sync_tests)
