"""Security gatekeeper for LLM-proposed patches."""

from __future__ import annotations

import ast
import re
import textwrap
from dataclasses import dataclass, field
from typing import Optional

WEAK_HASH_PATTERNS = [
    r"\bhashlib\.md5\b",
    r"\bhashlib\.sha1\b",
    r"\bhashlib\.sha256\b",
    r"\bhashlib\.sha512\b",
    r"\bmd5\s*\(",
    r"\bsha1\s*\(",
    r"\bsha256\s*\(",
    r"\bsha512\s*\(",
]

STRONG_KDF_PATTERNS = [
    r"\bargon2\b",
    r"\bPasswordHasher\b",
    r"\bbcrypt\b",
    r"\bpbkdf2_hmac\b",
    r"\bscrypt\b",
    r"\bCryptContext\b",
    r"\bgenerate_password_hash\b",
    r"\bcheck_password_hash\b",
]


@dataclass
class GatekeeperResult:
    """Result of validating an LLM-generated patch."""

    cleaned_code: str
    syntax_ok: bool
    patch_status: str
    reasons: list[str] = field(default_factory=list)
    uses_percent_s: Optional[bool] = None
    is_noop: bool = False


def clean_patched_code(code: str) -> str:
    """Unescape literal newlines/tabs, strip markdown fences, and dedent code."""
    text = (code or "").strip("\n")
    fence = re.search(r"```[\w+-]*[ \t]*\n(.*?)```", text, re.DOTALL)
    if fence:
        text = fence.group(1)
    if "\n" not in text and "\\n" in text:
        text = text.replace("\\r\\n", "\n").replace("\\n", "\n").replace("\\t", "\t")
    return textwrap.dedent(text).strip("\n")


def check_syntax(code: str) -> bool:
    """Return True if ``code`` is non-empty valid Python syntax."""
    if not code or not code.strip():
        return False
    try:
        ast.parse(code)
        return True
    except (SyntaxError, ValueError, TypeError):
        return False


def is_noop_patch(original_code: Optional[str], patched_code: str) -> bool:
    """Return True when ``patched_code`` makes no semantic AST/code change over ``original_code``."""
    if original_code is None:
        return False
    orig_norm = textwrap.dedent(original_code).strip()
    patch_norm = textwrap.dedent(patched_code).strip()
    if orig_norm == patch_norm:
        return True
    try:
        orig_tree = ast.parse(orig_norm)
        patch_tree = ast.parse(patch_norm)
        return ast.dump(orig_tree, include_attributes=False) == ast.dump(
            patch_tree, include_attributes=False
        )
    except (SyntaxError, ValueError, TypeError):
        return False


def evaluate_patch(
    category: str,
    raw_patched_code: str,
    original_code: Optional[str] = None,
    bandit_before: Optional[int] = None,
    bandit_after: Optional[int] = None,
) -> GatekeeperResult:
    """Run syntax, CWE-specific safety rules, and no-op checks on a proposed patch."""
    cleaned = clean_patched_code(raw_patched_code)
    syntax_ok = check_syntax(cleaned)
    reasons: list[str] = []
    uses_percent_s: Optional[bool] = None

    if not syntax_ok:
        return GatekeeperResult(
            cleaned_code=cleaned,
            syntax_ok=False,
            patch_status="rejected",
            reasons=["syntax_error"],
            uses_percent_s=None,
            is_noop=False,
        )

    cat_upper = (category or "").strip().upper()

    if cat_upper == "CWE-89":
        uses_percent_s = "%s" in cleaned
        if not uses_percent_s:
            reasons.append("missing_percent_s_for_aiopg")

    if cat_upper in {"CWE-327", "CWE-328"}:
        has_kdf = any(re.search(pattern, cleaned) for pattern in STRONG_KDF_PATTERNS)
        has_weak = any(re.search(pattern, cleaned) for pattern in WEAK_HASH_PATTERNS)
        if has_weak and not has_kdf:
            reasons.append("weak_or_unsalted_hash_in_patch")
        elif not has_kdf:
            reasons.append("missing_kdf_in_crypto_patch")

    noop = is_noop_patch(original_code, cleaned)
    if noop:
        reasons.append("noop_patch")

    if bandit_before is not None and bandit_after is not None:
        if bandit_after > bandit_before:
            reasons.append("bandit_regression")
        elif bandit_before > 0 and bandit_after >= bandit_before:
            reasons.append("bandit_issue_not_resolved")

    status = "ready_for_review" if not reasons else "manual_review"
    return GatekeeperResult(
        cleaned_code=cleaned,
        syntax_ok=True,
        patch_status=status,
        reasons=reasons,
        uses_percent_s=uses_percent_s,
        is_noop=noop,
    )
