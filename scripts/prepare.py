"""Materialize the pinned upstream tree. Refuse unreviewed sources and dirty trees."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

BASE = Path(__file__).resolve().parents[1]
PIN = json.loads((BASE / "upstream.json").read_text())
REMOTE = "https://github.com/TelegramMessenger/Telegram-iOS.git"
PATCH = BASE / "ayugram.patch"
OVERLAY = BASE / "overlay"


def git(tree, *args):
    return subprocess.check_output(
        ["git", "-c", "core.longpaths=true", "-c", "core.autocrlf=false", "-C", str(tree), *args],
        text=True, encoding="utf-8"
    ).strip()


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def fetch(tree, full):
    tree.mkdir(parents=True, exist_ok=False)
    git(tree, "init", "--quiet")
    git(tree, "config", "core.longpaths", "true")
    git(tree, "config", "core.autocrlf", "false")
    git(tree, "remote", "add", "origin", REMOTE)
    git(tree, "fetch", "--no-tags", "--depth=1", "origin", PIN["commit"])
    git(tree, "checkout", "--detach", "FETCH_HEAD")
    verify_pin(tree)
    paths = [] if full else ["build-system/bazel-rules/rules_apple", "third-party/mtproto-engine"]
    # No LFS input is needed for sample wallet screenshot tests.
    env = dict(os.environ, GIT_LFS_SKIP_SMUDGE="1", GIT_TERMINAL_PROMPT="0")
    subprocess.run(["git", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
                    "-C", str(tree), "submodule", "update", "--init", "--recursive", "--jobs=4",
                    "--depth=1", "--", *paths], check=True, env=env)
    for path in paths or PIN["submodules"]:
        require(git(tree / path, "rev-parse", "HEAD") == PIN["submodules"][path], "Submodule mismatch " + path)
    if full:
        status = git(tree, "submodule", "status", "--recursive")
        require(not any(line.startswith(("-", "+", "U")) for line in status.splitlines()), "Incomplete submodule tree")


def verify_pin(tree):
    require(git(tree, "rev-parse", "HEAD") == PIN["commit"], "Wrong Telegram-iOS commit")
    require(json.loads((tree / "versions.json").read_text()) == PIN["versions"], "Toolchain mismatch")
    links = {line.split("\t")[1]: line.split()[1] for line in git(tree, "ls-files", "-s").splitlines()
             if line.startswith("160000 ")}
    require(links == PIN["submodules"], "Unreviewed submodule pointers")


def remove_range(text, start, end, replacement=""):
    require(text.count(start) == 1 and text.count(end) == 1, "Unexpected AppDelegate layout")
    i = text.index(start)
    j = text.index(end, i)
    return text[:i] + replacement + text[j:]


def add_resources(tree):
    # Avoid copying even upstream debug endpoint credentials into this repository.
    app = tree / "submodules/TelegramUI/Sources/AppDelegate.swift"
    text = app.read_text(encoding="utf-8")
    text = remove_range(text, "    func uploadInBackround(", "    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError")
    text = remove_range(text, "    private var lastCheckForUpdatesTimestamp:", "    override var next: UIResponder?")
    check = "        self.maybeCheckForUpdates()\n"
    require(text.count(check) == 2, "Unexpected update calls")
    text = text.replace(check, "")
    text = remove_range(text, "private enum DownloadFileError {", "private func getMemoryConsumption()")
    app.write_text(text.replace("        //self.addBackgroundDownloadTask()\n", ""), encoding="utf-8", newline="\n")

    # Avoid competing for the official client's links or registering wallet schemes.
    build = tree / "Telegram/BUILD"
    data = build.read_text(encoding="utf-8")
    start = data.index('name = "UrlTypesInfoPlist"')
    stop = data.index('    """.format(', start)
    schemes = data[start:stop]
    require(schemes.count("<dict>") == 2 and schemes.count("<string>telegram</string>") == 1,
            "Unexpected URL registration")
    schemes = schemes[:schemes.rindex("        <dict>")] + "    </array>\n"
    schemes = schemes.replace("<string>telegram</string>", "<string>ayugram</string>")
    build.write_text(data[:start] + schemes + data[stop:], encoding="utf-8", newline="\n")

    icon = tree / "Telegram/Telegram-iOS/Telegram.icon"
    data = json.loads((icon / "icon.json").read_text())
    layers = data["groups"][0]["layers"]
    require([layer["image-name"] for layer in layers] == ["Plane.svg", "Oval.svg"], "Unexpected app icon layout")
    for layer, name in zip(layers, ["Monogram", "Tile"]):
        # Keep the existing file names, both SVG contents are entirely original.
        shutil.copyfile(BASE / "art" / (name + ".svg"), icon / "Assets" / layer["image-name"])
        layer["name"] = name
    layers[1]["fill-specializations"] = [
        {"value": {"linear-gradient": ["srgb:0.31,0.28,0.86,1.0", "srgb:0.03,0.62,0.63,1.0"]}},
        {"appearance": "dark", "value": {"automatic-gradient": "srgb:0.18,0.18,0.50,1.0"}},
    ]
    (icon / "icon.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")
    for source in sorted(OVERLAY.rglob("*.swift")):
        target = tree / source.relative_to(OVERLAY)
        require(not target.exists(), f"Overlay conflict in {target.name}")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)


def prepare(tree):
    verify_pin(tree)
    require(not git(tree, "status", "--porcelain", "--ignore-submodules=dirty"), "Use a fresh checkout")
    git(tree, "apply", "--check", "--whitespace=error", str(PATCH))
    git(tree, "apply", "--whitespace=error", str(PATCH))
    add_resources(tree)
    git(tree, "diff", "--check", "--ignore-submodules=dirty")
    print("AyuGram sources prepared at " + str(tree))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("tree", type=Path)
    parser.add_argument("--fetch", choices=("review", "full"))
    parser.add_argument("--upstream", action="store_true", help="Unmodified control build")
    args = parser.parse_args()
    root = args.tree.resolve()
    if args.fetch:
        fetch(root, args.fetch == "full")
    verify_pin(root)
    if not args.upstream:
        prepare(root)
