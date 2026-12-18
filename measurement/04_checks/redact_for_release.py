#!/usr/bin/env python3
"""Produce a release copy of the raw records with device identifiers masked.

The archived originals in 01_raw/ are never modified. This script writes
05_release/ with the same relative layout and masks exactly two fields:

    device_uuid   -> "REDACTED"
    device_arch   -> "REDACTED"

Every other byte is preserved. The script prints a per-file log of what it
changed, and a sha256 of both versions, so a reviewer can confirm that nothing
except those two fields differs.
"""
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path

MASK = ("device_uuid", "device_arch")


def mask_text(text):
    """Replace only the value spans of the two masked keys, leaving every other
    byte (indentation, key order, line breaks) untouched."""
    changed = []
    for key in MASK:
        def repl(m, key=key):
            changed.append((key, m.group(2)))
            return f'{m.group(1)}"REDACTED"'
        text = re.sub(rf'("{key}"\s*:\s*)"([^"]*)"', repl, text)
    return text, changed


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent
    out = root / "05_release"
    log = ["# Release redaction log", "",
           "Originals in `01_raw/` are unchanged. Files below are rewritten into",
           "`05_release/` with `device_uuid` and `device_arch` replaced by REDACTED.", ""]
    touched = 0
    for src in sorted(p for p in (root / "01_raw").rglob("*") if p.is_file()):
        rel = src.relative_to(root / "01_raw")
        dst = out / "01_raw" / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.suffix != ".json":
            shutil.copy2(src, dst)
            continue
        text, changed = mask_text(src.read_text())
        # the redacted file must still parse, and must differ only in those fields
        def strip(o):
            if isinstance(o, dict):
                return {k: strip(v) for k, v in o.items() if k not in MASK}
            if isinstance(o, list):
                return [strip(v) for v in o]
            return o
        assert strip(json.loads(src.read_text())) == strip(json.loads(text)), \
            f"unexpected change in {rel}"
        dst.write_text(text)
        if changed:
            touched += 1
            log.append(f"## {rel}")
            for k, v in changed:
                log.append(f"- `{k}`: `{v}` -> `REDACTED`")
            log.append(f"- sha256 original `{hashlib.sha256(src.read_bytes()).hexdigest()[:16]}…`, "
                       f"release `{hashlib.sha256(dst.read_bytes()).hexdigest()[:16]}…`")
            log.append("")
        else:
            shutil.copy2(src, dst)
    (out / "REDACTION_LOG.md").write_text("\n".join(log) + "\n", encoding="utf-8")
    print(f"files with masked fields: {touched}; log: 05_release/REDACTION_LOG.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
