#!/usr/bin/env python3
"""VaultScrub - find and redact secrets & personal data in your files.

100% offline, zero dependencies (Python 3.9+ standard library only).
Your files are never uploaded, and reports never contain full secrets:
findings are shown masked (e.g. ``a***@e***.com``).

Usage:
    python vaultscrub.py scan <file-or-folder> [--json report.json]
    python vaultscrub.py redact <file-or-folder> --out <output>
    python vaultscrub.py demo

Exit codes: scan -> 0 = clean, 1 = findings present (handy in CI).
            redact -> 0 = done.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

__version__ = "0.1.0"

SKIP_DIRS = {
    ".git", "__pycache__", "node_modules", ".venv", "venv",
    "dist", "build", ".mypy_cache", ".pytest_cache",
}

REDACTED = {
    "email": "[REDACTED_EMAIL]",
    "credit_card": "[REDACTED_CREDIT_CARD]",
    "phone": "[REDACTED_PHONE]",
    "aadhaar": "[REDACTED_AADHAAR]",
    "pan": "[REDACTED_PAN]",
    "ssn": "[REDACTED_SSN]",
    "aws_access_key": "[REDACTED_AWS_ACCESS_KEY]",
    "github_token": "[REDACTED_GITHUB_TOKEN]",
    "openai_key": "[REDACTED_OPENAI_KEY]",
    "private_key": "[REDACTED_PRIVATE_KEY]",
    "generic_secret": "[REDACTED_SECRET]",
    "ipv4": "[REDACTED_IP]",
}

SEVERITY = {
    "private_key": "high",
    "aws_access_key": "high",
    "github_token": "high",
    "openai_key": "high",
    "credit_card": "high",
    "aadhaar": "high",
    "pan": "high",
    "ssn": "high",
    "generic_secret": "high",
    "email": "medium",
    "phone": "medium",
    "ipv4": "low",
}

# Order matters: earlier patterns win when matches overlap.
PRIORITY = [
    "private_key", "aws_access_key", "github_token", "openai_key",
    "credit_card", "aadhaar", "pan", "ssn", "email", "phone",
    "generic_secret", "ipv4",
]


@dataclass
class Finding:
    type: str
    severity: str
    start: int          # char offset in the scanned text
    end: int            # char offset (exclusive)
    masked: str         # safe preview, never the full secret
    line: int           # 1-based line number
    placeholder: str    # replacement used when redacting


def mask_secret(value: str, kind: str) -> str:
    """Return a safe preview of a secret. Never return the full value."""
    if kind == "email" and "@" in value:
        local, domain = value.split("@", 1)
        host, dot, tld = domain.rpartition(".")
        if host and dot:
            return f"{local[:1]}***@{host[:1]}***.{tld}"
        return f"{local[:1]}***@{domain[:1]}***"
    if len(value) <= 6:
        return "***"
    return f"{value[:2]}***{value[-2:]}"


def luhn_valid(digits: str) -> bool:
    """Standard Luhn checksum used by payment cards."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# --------------------------------------------------------------------------
# Detectors. Each returns raw span matches as (start, end, type) tuples.
# --------------------------------------------------------------------------

def _find_private_key(text: str):
    out = []
    block = re.compile(
        r"-----BEGIN[^-]*PRIVATE KEY-----.*?-----END[^-]*PRIVATE KEY-----",
        re.DOTALL,
    )
    for m in block.finditer(text):
        out.append((m.start(), m.end()))
    covered = [(s, e) for s, e in out]
    header = re.compile(r"-----BEGIN[^-]*PRIVATE KEY-----")
    for m in header.finditer(text):
        if not any(s <= m.start() < e for s, e in covered):
            out.append((m.start(), m.end()))
    return out


def _valid_ssn(value: str) -> bool:
    area, group, serial = value.split("-")
    if area in {"000", "666"} or int(area) >= 900:
        return False
    return group != "00" and serial != "0000"


def scan_text(text: str, include_ips: bool = False) -> list[Finding]:
    """Scan one text blob and return non-overlapping findings."""
    raw: list[tuple[int, int, str]] = []

    for s, e in _find_private_key(text):
        raw.append((s, e, "private_key"))

    for m in re.finditer(r"\bAKIA[0-9A-Z]{16}\b", text):
        raw.append((m.start(), m.end(), "aws_access_key"))

    for m in re.finditer(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,})\b", text):
        raw.append((m.start(), m.end(), "github_token"))

    for m in re.finditer(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b", text):
        raw.append((m.start(), m.end(), "openai_key"))

    for m in re.finditer(r"\b(?:\d[ -]?){12,}\d\b", text):
        digits = re.sub(r"\D", "", m.group())
        # 13-19 digit strings passing Luhn are treated as payment cards.
        if " " in m.group() or "-" in m.group() or not (12 == len(digits)):
            if luhn_valid(digits):
                raw.append((m.start(), m.end(), "credit_card"))

    for m in re.finditer(r"\b[2-9]\d{3}[- ]\d{4}[- ]\d{4}\b", text):
        raw.append((m.start(), m.end(), "aadhaar"))
    for m in re.finditer(r"(?<![\d-])[2-9]\d{11}(?![\d-])", text):
        raw.append((m.start(), m.end(), "aadhaar"))

    for m in re.finditer(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", text):
        raw.append((m.start(), m.end(), "pan"))

    for m in re.finditer(r"\b\d{3}-\d{2}-\d{4}\b", text):
        if _valid_ssn(m.group()):
            raw.append((m.start(), m.end(), "ssn"))

    for m in re.finditer(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", text):
        raw.append((m.start(), m.end(), "email"))

    phone_patterns = [
        r"\+\d{1,3}[\s-]?\(?\d{3}\)?[\s-]\d{3,4}[\s-]\d{4}\b",          # +CC ...
        r"(?:\+91[\s-]?|0)?\b[6-9]\d{4}[\s-]?\d{5}\b",                  # India mobile
        r"\b(?:\+1[\s-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b",         # US-style
    ]
    for pat in phone_patterns:
        for m in re.finditer(pat, text):
            raw.append((m.start(), m.end(), "phone"))

    generic = re.compile(
        r"(?i)\b(?:api[_-]?key|apikey|secret|password|passwd|pwd|token|"
        r"access[_-]?key|auth[_-]?token)\b\s*[:=]\s*"
        r"(['\"])(?!\[REDACTED)([^'\"\s]{8,})\1"
    )
    for m in generic.finditer(text):
        raw.append((m.start(2), m.end(2), "generic_secret"))

    if include_ips:
        for m in re.finditer(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
            if all(int(p) <= 255 for p in m.group().split(".")):
                raw.append((m.start(), m.end(), "ipv4"))

    # Resolve overlaps: earliest start wins; ties broken by detector
    # priority, then longest match.
    rank = {name: i for i, name in enumerate(PRIORITY)}
    raw.sort(key=lambda t: (t[0], rank[t[2]], -(t[1] - t[0])))

    findings: list[Finding] = []
    occupied_end = -1
    for start, end, kind in raw:
        if start < occupied_end:
            continue
        occupied_end = end
        findings.append(Finding(
            type=kind,
            severity=SEVERITY[kind],
            start=start,
            end=end,
            masked=mask_secret(text[start:end], kind),
            line=text.count("\n", 0, start) + 1,
            placeholder=REDACTED[kind],
        ))
    return findings


def redact_text(text: str, include_ips: bool = False) -> tuple[str, list[Finding]]:
    """Return (redacted_text, findings_that_were_removed)."""
    findings = scan_text(text, include_ips=include_ips)
    pieces: list[str] = []
    cursor = 0
    for f in findings:
        pieces.append(text[cursor:f.start])
        pieces.append(f.placeholder)
        cursor = f.end
    pieces.append(text[cursor:])
    return "".join(pieces), findings


# --------------------------------------------------------------------------
# File walking / IO
# --------------------------------------------------------------------------

def _is_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def _decode(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")  # byte-preserving fallback


def iter_files(root: Path):
    """Yield files under root (or root itself), skipping junk dirs."""
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if path.is_file():
            yield path


def scan_path(root: Path, include_ips: bool = False, max_mb: float = 20.0):
    """Scan a file or folder. Returns (results, files_scanned, files_skipped)."""
    results = []
    scanned = skipped = 0
    limit = int(max_mb * 1024 * 1024)
    for path in iter_files(root):
        try:
            data = path.read_bytes()
        except OSError:
            skipped += 1
            continue
        if len(data) > limit or _is_binary(data):
            skipped += 1
            continue
        scanned += 1
        text = _decode(data)
        for f in scan_text(text, include_ips=include_ips):
            results.append({"file": str(path), **asdict(f)})
    return results, scanned, skipped


def redact_path(src: Path, dst: Path, include_ips: bool = False) -> int:
    """Redact a file or folder into dst. Returns total findings removed."""
    total = 0
    if src.is_file():
        data = src.read_bytes()
        if _is_binary(data):
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
            return 0
        new_text, findings = redact_text(_decode(data), include_ips=include_ips)
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(new_text, encoding="utf-8")
        return len(findings)

    for path in iter_files(src):
        rel = path.relative_to(src)
        out = dst / rel
        data = path.read_bytes()
        out.parent.mkdir(parents=True, exist_ok=True)
        if _is_binary(data):
            shutil.copyfile(path, out)
            continue
        new_text, findings = redact_text(_decode(data), include_ips=include_ips)
        out.write_text(new_text, encoding="utf-8")
        total += len(findings)
    return total


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def _print_report(results, scanned, skipped):
    if not results:
        print(f"Clean: no secrets or personal data found in {scanned} file(s).")
        if skipped:
            print(f"(skipped {skipped} binary/oversized/unreadable file(s))")
        return
    by_type: dict[str, int] = {}
    for r in results:
        by_type[r["type"]] = by_type.get(r["type"], 0) + 1
        print(f"{r['file']}:{r['line']}  [{r['severity']}] {r['type']}  {r['masked']}")
    print()
    summary = ", ".join(f"{k}={v}" for k, v in sorted(by_type.items()))
    print(f"Found {len(results)} item(s) in {scanned} file(s): {summary}")
    if skipped:
        print(f"(skipped {skipped} binary/oversized/unreadable file(s))")


def cmd_scan(args) -> int:
    root = Path(args.path)
    if not root.exists():
        print(f"error: no such file or folder: {root}", file=sys.stderr)
        return 2
    results, scanned, skipped = scan_path(root, args.include_ips, args.max_size_mb)
    _print_report(results, scanned, skipped)
    if args.json:
        payload = {
            "tool": "vaultscrub", "version": __version__,
            "path": str(root), "files_scanned": scanned,
            "files_skipped": skipped, "findings": results,
        }
        Path(args.json).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"JSON report written to {args.json}")
    return 1 if results else 0


def cmd_redact(args) -> int:
    src, dst = Path(args.path), Path(args.out)
    if not src.exists():
        print(f"error: no such file or folder: {src}", file=sys.stderr)
        return 2
    if src.is_dir() and dst == src:
        print("error: --out must be a different folder than the input folder", file=sys.stderr)
        return 2
    removed = redact_path(src, dst, args.include_ips)
    print(f"Redacted {removed} item(s): {src} -> {dst}")
    remaining, scanned, _ = scan_path(dst, args.include_ips, args.max_size_mb)
    _print_report(remaining, scanned, 0)
    return 0


DEMO_TEXT = """\
Demo notes (all values below are FAKE, for testing only)
Contact: alice@example.com or +91 98765 43210
Card on file: 4111 1111 1111 1111
Aadhaar (fake): 2345 6789 0123    PAN (fake): ABCDE1234F
AWS key: AKIAIOSFODNN7EXAMPLE
password = "correcthorsebatterystaple"
Server IP (only flagged with --include-ips): 192.168.1.1
"""


def cmd_demo(args) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="vaultscrub-demo-"))
    sample = tmp / "demo-input.txt"
    sample.write_text(DEMO_TEXT, encoding="utf-8")
    print(f"Demo folder: {tmp}\n")
    print("== scan ==")
    results, scanned, skipped = scan_path(sample)
    _print_report(results, scanned, skipped)
    out = tmp / "redacted"
    print("\n== redact ==")
    cmd_redact(argparse.Namespace(path=str(sample), out=str(out / sample.name),
                                  include_ips=False, max_size_mb=20.0))
    print(f"\nRedacted copy: {out / sample.name}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="vaultscrub",
        description="Find and redact secrets & personal data in files. 100% offline.",
    )
    parser.add_argument("--version", action="version", version=f"vaultscrub {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="scan a file/folder and report findings (masked)")
    p_scan.add_argument("path")
    p_scan.add_argument("--json", metavar="FILE", help="also write a JSON report")
    p_scan.add_argument("--include-ips", action="store_true", help="also flag IPv4 addresses (low severity)")
    p_scan.add_argument("--max-size-mb", type=float, default=20.0, help="skip files larger than this (default 20)")
    p_scan.set_defaults(func=cmd_scan)

    p_redact = sub.add_parser("redact", help="copy input to --out with secrets replaced")
    p_redact.add_argument("path")
    p_redact.add_argument("--out", required=True, help="output file (for a file) or folder (for a folder)")
    p_redact.add_argument("--include-ips", action="store_true", help="also redact IPv4 addresses")
    p_redact.add_argument("--max-size-mb", type=float, default=20.0, help="skip files larger than this when verifying (default 20)")
    p_redact.set_defaults(func=cmd_redact)

    p_demo = sub.add_parser("demo", help="run a built-in demo on fake data")
    p_demo.set_defaults(func=cmd_demo)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
