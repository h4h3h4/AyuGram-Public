"""Queries only public dependency identifiers. Never takes a build configuration."""
import argparse
import datetime as dt
import json
from pathlib import Path
import re
import sys
import time
import urllib.request

BASE = Path(__file__).resolve().parents[1]
PIN = json.loads((BASE / "upstream.json").read_text())
URL = "https://api.osv.dev/v1/querybatch"


def classify(kind, key, ids):
    if not ids:
        return "no-match"
    if kind == "build-go":
        # A newly reported Go issue must be reviewed even if its module is only
        # present in the source tree of a native build dependency.
        baseline = json.loads((BASE / "docs/osv-local.json").read_text(encoding="utf-8"))
        prior = next((r["matches"] for r in baseline["results"] if r["kind"] == kind and r["query"] == key), [])
        if baseline["commit"] == PIN["commit"] and set(ids).issubset(prior):
            return "separate-go-tooling"
        return "review-required"
    # See docs/SECURITY.md. This assessment applies only to the iOS ARM64 target.
    if kind == "cargo":
        exact = (key["package"]["name"], key["version"], tuple(ids))
        if exact == ("curve25519-dalek", "4.1.3", ("RUSTSEC-2026-0620",)):
            return "x86-avx512-only"
        if exact in {
            ("basic-toml", "0.1.10", ("RUSTSEC-2026-0374",)),
            ("chrono", "0.4.45", ("RUSTSEC-2026-0543",)),
        }:
            return "unmaintained"
    return "review-required"


def inventory(tree):
    for name, commit in PIN["submodules"].items():
        if not re.fullmatch("[0-9a-f]{40}", commit):
            raise ValueError("Invalid gitlink")
        yield ("gitlink", name, {"commit": commit})
    # This is the Go module used by the vendored BoringSSL tree, not an iOS Go runtime.
    sums = tree / "third-party/boringssl/src/go.sum"
    for line in sums.read_text().splitlines():
        name, version, _ = line.split()
        if "/" not in version:
            yield ("build-go", name, {"version": version.removeprefix("v"),
                                      "package": {"ecosystem": "Go", "name": name}})
    import tomllib
    labels = re.findall(r'cargo_lockfile\s*=\s*"//([^"]+)"', (tree / "MODULE.bazel").read_text(encoding="utf-8"))
    if len(labels) != 3:
        raise ValueError("Unexpected Bazel lockfile count")
    for label in labels:
        lock = tree / label.replace(":", "/")
        data = tomllib.loads(lock.read_text(encoding="utf-8"))
        for package in data["package"]:
            if package.get("source") == "registry+https://github.com/rust-lang/crates.io-index":
                package_name = package["name"]
                yield ("cargo", lock.relative_to(tree).as_posix() + " " + package_name,
                       {"version": package["version"], "package": {"ecosystem": "crates.io", "name": package_name}})


def query(batch):
    body = json.dumps({"queries": [q for _, _, q in batch]}).encode()
    for attempt in range(3):
        try:
            request = urllib.request.Request(URL, data=body, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(request, timeout=60) as response:
                results = json.load(response)["results"]
            if not isinstance(results, list) or len(results) != len(batch):
                raise ValueError("Incomplete OSV response")
            for row in results:
                if (not isinstance(row, dict) or set(row) - {"vulns", "next_page_token"} or
                        row.get("next_page_token") or not isinstance(row.get("vulns", []), list)):
                    raise ValueError("Invalid or paginated OSV response")
                for item in row.get("vulns", []):
                    if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"]:
                        raise ValueError("Invalid OSV vulnerability")
            return results
        except (OSError, ValueError, KeyError):
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)


def scan(tree, output):
    entries = list(inventory(tree))
    rows = []
    for pos in range(0, len(entries), 100):
        batch = entries[pos:pos + 100]
        for (kind, name, key), result in zip(batch, query(batch), strict=True):
            ids = sorted({item["id"] for item in result.get("vulns", [])})
            finding = classify(kind, key, ids)
            rows.append(dict(kind=kind, source=name, query=key, matches=ids, assessment=finding))
            if ids:
                print("::warning::", finding, name, ", ".join(ids))
    output.write_text(json.dumps(dict(commit=PIN["commit"], time=dt.datetime.now(dt.timezone.utc).isoformat(),
                                      results=rows), indent=2) + "\n", encoding="utf-8")
    print(f"OSV queries {len(rows)}, matches in {sum(bool(r['matches']) for r in rows)} rows")
    # Go tooling under boringssl/src is tracked separately. Never silently waive a runtime match.
    return int(any(r["assessment"] == "review-required" for r in rows))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("tree", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    sys.exit(scan(args.tree, args.output))
