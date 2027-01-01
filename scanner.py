#!/usr/bin/env python3

import argparse
import json
import re
import tempfile
from html.parser import HTMLParser
from pathlib import Path
from urllib.error import URLError
from urllib.parse import urljoin, urlparse
from urllib.request import Request, urlopen

PATTERNS = {
    "PRIVATE_KEY": re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
    ),
    "AWS_ACCESS_KEY": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "GITHUB_TOKEN": re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,})\b"
    ),
    "JWT_TOKEN": re.compile(
        r"\beyJ[A-Za-z0-9_-]{10,}\."
        r"[A-Za-z0-9_-]{10,}\."
        r"[A-Za-z0-9_-]{10,}\b"
    ),
    "STRIPE_SECRET": re.compile(
        r"\bsk_(?:live|test)_[A-Za-z0-9]{10,}\b"
    ),
    "GENERIC_SECRET_ASSIGNMENT": re.compile(
        r"""(?i)\b(api[_-]?key|secret|password|"""
        r"""private[_-]?key|encryption[_-]?key|"""
        r"""access[_-]?token|client[_-]?secret)"""
        # The value is a credential, not prose: no spaces or JS punctuation,
        # so a quote that closes an unrelated enclosing string can't be
        # mistaken for the start of one (e.g. `throw"...password: "+x`).
        r"""\b\s*[:=]\s*["'][^"'\r\n\s;(){}\[\],]{8,}["']"""
    ),
    "SENSITIVE_NAMES": re.compile(
        r"""(?i)\b("""
        r"key|secret|token|password|passwd|"
        r"credential|private|signing|encryption|"
        r"authorization|auth|session|"
        r"access[_-]?key|client[_-]?secret"
        r""")\b"""
    ),
    "ENV_EXPOSURE": re.compile(
        r"""(?i)(
        import\.meta\.env
        |process\.env\.REACT_APP_
        |process\.env\.NEXT_PUBLIC_
        |VITE_[A-Z0-9_]+
        |REACT_APP_[A-Z0-9_]+
        |NEXT_PUBLIC_[A-Z0-9_]+
        )""",
        re.VERBOSE,
    ),
}

HIGH_CONFIDENCE = {
    "PRIVATE_KEY",
    "AWS_ACCESS_KEY",
    "GITHUB_TOKEN",
    "JWT_TOKEN",
    "STRIPE_SECRET",
    "GENERIC_SECRET_ASSIGNMENT",
}

EXTENSIONS = {
    ".js", ".mjs", ".cjs", ".json", ".html", ".map"
}

SOURCE_MAP_RE = re.compile(r"sourceMappingURL=([^\s*\"']+)")


def is_ui_label(assignment: str) -> bool:
    """True when the value only repeats the key name, e.g. password:"Password"."""
    key, value = re.split(r"\s*[:=]\s*", assignment, maxsplit=1)

    def normalize(text: str) -> str:
        return re.sub(r"[\s_\-\"']", "", text).lower()

    return normalize(key) == normalize(value)


class AssetParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.urls = set()

    def handle_starttag(self, tag, attrs):
        attr_map = dict(attrs)
        if tag == "script" and attr_map.get("src"):
            self.urls.add(attr_map["src"])
        elif tag in {"link", "a"} and attr_map.get("href"):
            self.urls.add(attr_map["href"])


def is_http_url(target: str) -> bool:
    parsed = urlparse(target)
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def fetch_bytes(url: str, timeout: int = 15) -> bytes | None:
    req = Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (SecretAuditScanner/1.0)"},
    )
    try:
        with urlopen(req, timeout=timeout) as resp:
            return resp.read()
    except (URLError, TimeoutError, ValueError, OSError) as exc:
        print(f"[WARN] Failed to fetch {url}: {exc}")
        return None


def safe_stem(url: str, fallback: str) -> str:
    parsed = urlparse(url)
    name = Path(parsed.path).name or fallback
    stem = Path(name).stem or fallback
    return re.sub(r"[^A-Za-z0-9._-]", "_", stem)


def download_url_assets(start_url: str, dest_dir: Path) -> dict[str, str]:
    url_map: dict[str, str] = {}
    html_bytes = fetch_bytes(start_url)
    if html_bytes is None:
        return url_map

    index_path = dest_dir / "index.html"
    index_path.write_bytes(html_bytes)
    url_map["index.html"] = start_url

    html_text = html_bytes.decode("utf-8", errors="ignore")
    parser = AssetParser()
    parser.feed(html_text)

    base_host = urlparse(start_url).netloc
    queue = []
    seen = {start_url}

    for raw_url in parser.urls:
        resolved = urljoin(start_url, raw_url)
        parsed = urlparse(resolved)
        if parsed.scheme not in {"http", "https"}:
            continue
        ext = Path(parsed.path).suffix.lower()
        if parsed.netloc == base_host and (ext in EXTENSIONS or ext == ""):
            if resolved not in seen:
                seen.add(resolved)
                queue.append(resolved)

    idx = 0
    while queue:
        asset_url = queue.pop(0)
        body = fetch_bytes(asset_url)
        if body is None:
            continue

        parsed = urlparse(asset_url)
        ext = Path(parsed.path).suffix.lower()
        if ext not in EXTENSIONS:
            ext = ".js"
        out_name = f"{idx:03d}_{safe_stem(asset_url, 'asset')}{ext}"
        idx += 1
        out_path = dest_dir / out_name
        out_path.write_bytes(body)
        url_map[out_name] = asset_url

        text = body.decode("utf-8", errors="ignore")
        for match in SOURCE_MAP_RE.findall(text):
            map_url = urljoin(asset_url, match.strip())
            if map_url not in seen and urlparse(map_url).netloc == base_host:
                seen.add(map_url)
                queue.append(map_url)

    return url_map


def scan_file(path: Path, base_root: Path, url_map: dict[str, str] | None = None):
    findings = []
    seen_keys = set()

    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings

    rel_file = str(path.relative_to(base_root))
    source_url = url_map.get(rel_file) if url_map else None

    for line_number, line in enumerate(content.splitlines(), start=1):
        for name, pattern in PATTERNS.items():
            matches = list(pattern.finditer(line))
            if name == "GENERIC_SECRET_ASSIGNMENT":
                # Filter per match: a minified line can hold a label and a secret.
                matches = [m for m in matches if not is_ui_label(m.group(0))]
            if not matches:
                continue

            if name == "ENV_EXPOSURE":
                env_names = sorted({m.group(0) for m in matches})
                key = (rel_file, line_number, name, tuple(env_names))
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                findings.append({
                    "file": rel_file,
                    "source_url": source_url,
                    "line": line_number,
                    "type": name,
                    "severity": "info",
                    "matched": env_names,
                    "value": "[REDACTED]",
                })
            else:
                key = (rel_file, line_number, name)
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                findings.append({
                    "file": rel_file,
                    "source_url": source_url,
                    "line": line_number,
                    "type": name,
                    "severity": "high" if name in HIGH_CONFIDENCE else "info",
                    "value": "[REDACTED]",
                })

    return findings


def main():
    parser = argparse.ArgumentParser(
        description="React build and staging security audit"
    )
    parser.add_argument(
        "target",
        help="Local build directory or authorized staging URL",
    )
    parser.add_argument(
        "--output",
        default="secret-audit.json",
    )
    parser.add_argument(
        "--include-info",
        action="store_true",
        help="Include informational SENSITIVE_NAMES and ENV_EXPOSURE matches",
    )

    args = parser.parse_args()
    findings = []
    url_map: dict[str, str] = {}

    if is_http_url(args.target):
        with tempfile.TemporaryDirectory(prefix="secret_audit_") as tmp:
            tmp_root = Path(tmp)
            url_map = download_url_assets(args.target, tmp_root)
            for path in tmp_root.rglob("*"):
                if path.is_file() and path.suffix.lower() in EXTENSIONS:
                    findings.extend(scan_file(path, tmp_root, url_map))
        scanned_target = args.target
    else:
        root = Path(args.target).resolve()
        if not root.is_dir():
            parser.error("Target does not exist")
        for path in root.rglob("*"):
            if path.is_file() and path.suffix.lower() in EXTENSIONS:
                findings.extend(scan_file(path, root))
        scanned_target = str(root)

    if not args.include_info:
        findings = [f for f in findings if f["severity"] == "high"]

    report = {
        "scanned_target": scanned_target,
        "source_urls": url_map,
        "total_findings": len(findings),
        "findings": findings,
    }

    Path(args.output).write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )

    print(f"Scanned: {args.target}")
    print(f"Potential findings: {len(findings)}")
    print(f"Report saved: {args.output}")

    for item in findings:
        extra = ""
        if item.get("matched"):
            extra = f" matched={','.join(item['matched'])}"
        loc = item["source_url"] or item["file"]
        print(
            f"[{item['severity'].upper()}:{item['type']}] "
            f"{loc}:{item['line']}{extra} "
            f"value={item['value']}"
        )


if __name__ == "__main__":
    main()