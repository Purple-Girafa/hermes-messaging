"""Shared test helpers for outbound redaction (available in public snapshots)."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_RULE_PATH = _HERE / "redact_rule.py" if (_HERE / "redact_rule.py").exists() else _HERE.parent / "redact_rule.py"
_SPEC = importlib.util.spec_from_file_location("redact_rule_shared", _RULE_PATH)
assert _SPEC and _SPEC.loader
R = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(R)

_GENERIC_PW = re.compile(r"(password|passwd|secret)=([^\s'\"]+)")


def _reference_style_mask(token: str, mask: str) -> str:
    if mask == R.MASK_PEM:
        return "[REDACTED PRIVATE KEY]"
    if mask == R.MASK_STARS:
        return "***"
    if len(token) <= 10:
        return "*" * len(token)
    return f"{token[:6]}...{token[-4:]}"


def stub_reference(text: str) -> str:
    for _family, fam in R.FAMILIES.items():
        if fam.get("origin") != "hermes" or fam.get("coverage") != "scrubbed":
            continue
        text = re.sub(
            fam["pattern"],
            lambda m, mk=fam["mask"]: _reference_style_mask(m.group(0), mk),
            text,
        )
    return _GENERIC_PW.sub(lambda m: f"{m.group(1)}=***", text)
