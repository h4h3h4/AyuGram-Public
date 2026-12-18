"""Inspect only locally built device archives. Never processes third-party IPA files."""
import hashlib
from pathlib import Path, PurePosixPath
import plistlib
import stat
import struct
import subprocess
import tempfile
import zipfile

from prepare import require


def inspect_macho(data):
    """Return whether a thin ARM64 iOS Mach-O has a code signature load command."""
    require(len(data) >= 32, "Truncated Mach-O")
    magic, cpu, _, kind, count, size, _, _ = struct.unpack_from("<8I", data)
    require(magic == 0xFEEDFACF and cpu == 0x0100000C and kind in (2, 6, 8), "Not a thin ARM64 executable")
    require(32 + size <= len(data) and count <= size // 8, "Invalid command table")
    index = 32
    platforms = []
    signed = False
    for _ in range(count):
        require(index + 8 <= 32 + size, "Truncated command")
        cmd, length = struct.unpack_from("<II", data, index)
        require(length >= 8 and index + length <= 32 + size, "Bad command length")
        if cmd == 0x32:  # LC_BUILD_VERSION
            require(length >= 24, "Missing platform")
            platforms.append(struct.unpack_from("<I", data, index + 8)[0])
        if cmd == 0x1D:
            signed = True
        index += length
    require(index == 32 + size and platforms == [2], "A physical iOS binary is required")
    return signed


def check_members(archive, bundle, display_name):
    names = set()
    for entry in archive.infolist():
        path = PurePosixPath(entry.filename)
        require(not path.is_absolute() and ".." not in path.parts and "\\" not in entry.filename,
                "Invalid IPA path")
        require(not stat.S_ISLNK(entry.external_attr >> 16), "Unexpected symlink")
        require(entry.filename not in names, "Duplicate entry")
        names.add(entry.filename)
        require("_CodeSignature" not in path.parts and "PlugIns" not in path.parts
                and "Watch" not in path.parts and not entry.filename.endswith((".mobileprovision", ".appex", ".p12")),
                "Unexpected signature, profile or extension")
    plists = [n for n in names if n.startswith("Payload/") and n.endswith(".app/Info.plist") and n.count("/") == 2]
    require(len(plists) == 1, "Expected exactly one app")
    info = plistlib.loads(archive.read(plists[0]))
    require(info["CFBundleIdentifier"] == bundle, "Unexpected bundle identifier")
    require(info["CFBundleDisplayName"] == display_name, "Unexpected app name")
    require(info.get("CFBundleSupportedPlatforms") == ["iPhoneOS"], "Expected an iPhoneOS application")
    require(info["CFBundlePackageType"] == "APPL", "Expected an application")
    executable = info["CFBundleExecutable"]
    require(executable and "/" not in executable and "\\" not in executable, "Invalid executable name")
    exe = str(PurePosixPath(plists[0]).parent / executable)
    require(exe in names, "App binary missing")
    require(archive.getinfo(exe).external_attr >> 16 & 0o111, "App not executable")
    require(archive.testzip() is None, "CRC failure")
    return exe


def package(ipa, output, bundle, name):
    """An ARM64 linker can add an ad-hoc signature even when no identity is used."""
    with zipfile.ZipFile(ipa) as archive:
        exe = check_members(archive, bundle, name)
        targets = []
        for entry in archive.infolist():
            if entry.is_dir() or not entry.filename.startswith("Payload/"):
                continue
            with archive.open(entry) as f:
                magic = f.read(4)
            if entry.filename == exe or magic == b"\xcf\xfa\xed\xfe":
                targets.append(entry.filename)
            elif entry.filename.endswith(".dylib") or magic in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
                raise RuntimeError("Unexpected multi-architecture or non-native library")
        require(exe in targets, "Missing device binary")
        with tempfile.TemporaryDirectory() as folder:
            temp = Path(folder) / "binary"
            with zipfile.ZipFile(output, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=5) as dest:
                for item in archive.infolist():
                    if not item.filename.startswith("Payload/"):
                        continue
                    data = archive.read(item)
                    if item.filename in targets and inspect_macho(data):
                        temp.write_bytes(data)
                        desc = subprocess.run(["codesign", "-dv", "--verbose=4", str(temp)],
                                              capture_output=True, text=True, check=True)
                        require("Signature=adhoc" in desc.stderr and "Authority=" not in desc.stderr,
                                "Refusing a binary signed with an identity")
                        subprocess.run(["codesign", "--remove-signature", str(temp)], check=True)
                        data = temp.read_bytes()
                        require(not inspect_macho(data), "Residual ad-hoc signature")
                    dest.writestr(item, data)
    with zipfile.ZipFile(output) as final:
        check_members(final, bundle, name)
        for target in targets:
            require(not inspect_macho(final.read(target)), "Signed binary found")
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    output.with_suffix(".ipa.sha256").write_text(f"{digest}  {output.name}\n", encoding="ascii")
    print(f"Verified {len(targets)} Mach-O entries. IPA SHA-256 {digest}")
