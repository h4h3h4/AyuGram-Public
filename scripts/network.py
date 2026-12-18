"""Static index of candidate call sites, not a packet capture or a domain allowlist."""
from collections import Counter
import csv
from pathlib import Path
import re
import sys

SUFFIXES = {".swift", ".m", ".mm", ".c", ".cpp", ".rs", ".h"}
RPC = re.compile(r"\bApi\.functions\.([a-zA-Z0-9_]+\.[a-zA-Z0-9_]+)\(")
HOST = re.compile(r"(?:https?|wss?)://([a-z0-9.-]+\.[a-z]{2,}|localhost|(?:[0-9]+\.){3}[0-9]+)(?=[/?#\x22\x27:>\s]|$)", re.I)
API = re.compile(
    r"\b(URLSession|NSURLSession|NSURLConnection|URLRequest|WKWebView|SFSafariViewController|"
    r"webSocketTask|loadHTMLString|MTHttpRequestOperation|AVURLAsset|GCDAsyncSocket|NWConnection|"
    r"openURL|openUrl|registerForRemoteNotifications|PKPushRegistry|MKMapView|MKMapSnapshotter|"
    r"CLGeocoder|ASWebAuthenticationSession|ASAuthorizationController|SKPaymentQueue|"
    r"sendto|connectToHost|getaddrinfo|TcpStream|UdpSocket)\b")
SEEDS = re.compile(r'"([0-9a-fA-F:]{5,}|(?:\d+\.){3}\d+)"')


def rows(root):
    for subtree in ("Telegram", "submodules", "third-party/mtproto-engine/crates"):
        for path in sorted((root / subtree).rglob("*")):
            if path.suffix not in SUFFIXES or not path.is_file() or path.is_symlink():
                continue
            rel = path.relative_to(root)
            if any(p.lower() in ("telegramapi", "tests", "demo", "examples", "fixtures", "test",
                                "watchapp", "tgcalls", "tlottie", "prototypes", "benchmarks")
                   or p.endswith("Tests") for p in rel.parts):
                continue
            for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if line.strip().startswith(("//", "*", "/*")):
                    continue
                groups = [("rpc", RPC.findall(line)), ("host-literal", HOST.findall(line)),
                          ("api-reference", API.findall(line))]
                if rel.as_posix() == "submodules/TelegramCore/Sources/Network/Network.swift":
                    groups.append(("seed-candidate", SEEDS.findall(line)))
                for category, values in groups:
                    for value in sorted(set(values)):
                        yield (category, value, rel.as_posix(), number)


if __name__ == "__main__":
    counts = Counter()
    with Path(sys.argv[2]).open("w", encoding="utf-8", newline="") as out:
        writer = csv.writer(out, delimiter="\t", lineterminator="\n")
        writer.writerow(["category", "symbol_or_host", "source", "line"])
        for row in rows(Path(sys.argv[1])):
            counts[row[0]] += 1
            writer.writerow(row)
    if not counts["rpc"] or not counts["seed-candidate"]:
        raise RuntimeError("Incomplete network inventory")
    print(dict(counts))
