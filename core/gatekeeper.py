"""Multi-language security gatekeeper for LLM-proposed patches."""

from __future__ import annotations

import ast
import re
import textwrap
from dataclasses import dataclass, field
from typing import Optional

from tamizcode_cli.core.ast_extractor import get_tree_sitter_parser

WEAK_HASH_PATTERNS = [
    # Python
    r"\bhashlib\.md5\b",
    r"\bhashlib\.sha1\b",
    r"\bhashlib\.sha256\b",
    r"\bhashlib\.sha512\b",
    r"\bmd5\s*\(",
    r"\bsha1\s*\(",
    r"\bsha256\s*\(",
    r"\bsha512\s*\(",
    # JS / TS
    r"\bcreateHash\s*\(\s*['\"](?:md5|sha1|sha256|sha512)['\"]\s*\)",
    # C#
    r"\b(?:MD5|SHA1|SHA256|SHA512)\.Create\b",
    r"\b(?:MD5|SHA1|SHA256|SHA512)CryptoServiceProvider\b",
    # Java
    r"MessageDigest\.getInstance\s*\(\s*['\"](?:MD5|SHA-?1|SHA-?256|SHA-?512)['\"]\s*\)",
    # Go
    r"\b(?:md5|sha1|sha256|sha512)\.(?:New|Sum|Sum256|Sum512)\b",
]

STRONG_KDF_PATTERNS = [
    # Python / cross-lang
    r"\bargon2\b",
    r"\bPasswordHasher\b",
    r"\bbcrypt\b",
    r"\bBCrypt\b",
    r"\bpbkdf2_hmac\b",
    r"\bscrypt\b",
    r"\bCryptContext\b",
    r"\bgenerate_password_hash\b",
    r"\bcheck_password_hash\b",
    # JS / TS
    r"\bscryptSync\b",
    r"\bpbkdf2Sync\b",
    # C#
    r"\bRfc2898DeriveBytes\b",
    r"\bKeyDerivation\.Pbkdf2\b",
    # Java
    r"\bBCryptPasswordEncoder\b",
    r"\bArgon2PasswordEncoder\b",
    r"\bPBKDF2WithHmacSHA\d+\b",
    r"\bPBEKeySpec\b",
    # Go
    r"\bGenerateFromPassword\b",
    r"\bCompareHashAndPassword\b",
    r"\bIDKey\b",
]

NON_PY_PARAM_SQL_PATTERNS = [
    r"\?",
    r"\$\d+",
    r"@[A-Za-z_]\w*",
    r":[A-Za-z_]\w*",
    r"\bSqlParameter\b",
    r"\bParameters\.Add",
    r"\bPreparedStatement\b",
    r"\bsetString\s*\(",
    r"\bsetInt\s*\(",
    r"\bsetLong\s*\(",
    r"\bFromSqlInterpolated\b",
]

_WRAP_IN_CLASS_LANGS = {"java", "csharp", "typescript", "tsx", "javascript"}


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
    """Unescape literal newlines/tabs, strip markdown fences (closed or unclosed), and dedent code."""
    text = (code or "").strip("\n")
    if "\n" not in text and "\\n" in text:
        text = text.replace("\\r\\n", "\n").replace("\\n", "\n").replace("\\t", "\t")
    fence = re.search(r"```[\w+-]*[ \t]*\n(.*?)```", text, re.DOTALL)
    if fence:
        text = fence.group(1)
    else:
        text = re.sub(r"^\s*```[\w+-]*[ \t]*\n", "", text)
        text = re.sub(r"\n?```\s*$", "", text)
    return textwrap.dedent(text).strip("\n")


def check_syntax(code: str, lang: str = "python") -> bool:
    """Return True if ``code`` is non-empty valid syntax for ``lang``."""
    if not code or not code.strip():
        return False
    norm_lang = (lang or "python").strip().lower()
    if norm_lang == "python":
        try:
            ast.parse(code)
            return True
        except (SyntaxError, ValueError, TypeError):
            return False

    parser = get_tree_sitter_parser(norm_lang)
    if parser is None:
        return True

    tree = parser.parse(code.encode("utf-8", errors="ignore"))
    if not tree.root_node.has_error:
        return True

    # Standalone class methods in Java/C#/TS/JS may need a class wrapper to parse cleanly
    if norm_lang in _WRAP_IN_CLASS_LANGS:
        wrapped = f"class _TamizWrapper {{\n{code}\n}}\n"
        wrapped_tree = parser.parse(wrapped.encode("utf-8", errors="ignore"))
        if not wrapped_tree.root_node.has_error:
            return True
    return False


def _strip_c_style_comments(code: str) -> str:
    no_block = re.sub(r"/\*.*?\*/", "", code, flags=re.DOTALL)
    no_line = re.sub(r"//[^\n]*", "", no_block)
    return re.sub(r"\s+", " ", no_line).strip()


def is_noop_patch(
    original_code: Optional[str], patched_code: str, lang: str = "python"
) -> bool:
    """Return True when ``patched_code`` makes no semantic AST/code change over ``original_code``."""
    if original_code is None:
        return False
    orig_norm = textwrap.dedent(original_code).strip()
    patch_norm = textwrap.dedent(patched_code).strip()
    if orig_norm == patch_norm:
        return True
    if (lang or "python").strip().lower() == "python":
        try:
            orig_tree = ast.parse(orig_norm)
            patch_tree = ast.parse(patch_norm)
            return ast.dump(orig_tree, include_attributes=False) == ast.dump(
                patch_tree, include_attributes=False
            )
        except (SyntaxError, ValueError, TypeError):
            return False
    return _strip_c_style_comments(orig_norm) == _strip_c_style_comments(patch_norm)


def evaluate_patch(
    category: str,
    raw_patched_code: str,
    original_code: Optional[str] = None,
    bandit_before: Optional[int] = None,
    bandit_after: Optional[int] = None,
    lang: str = "python",
) -> GatekeeperResult:
    """Run syntax, CWE-specific safety rules, and no-op checks on a proposed patch."""
    norm_lang = (lang or "python").strip().lower()
    cleaned = clean_patched_code(raw_patched_code)
    syntax_ok = check_syntax(cleaned, lang=norm_lang)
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
        if norm_lang == "python":
            uses_percent_s = "%s" in cleaned
            if not uses_percent_s:
                reasons.append("missing_percent_s_for_aiopg")
        else:
            has_param = any(re.search(p, cleaned) for p in NON_PY_PARAM_SQL_PATTERNS)
            if not has_param:
                reasons.append("missing_parameterized_query_in_patch")

    if cat_upper in {"CWE-327", "CWE-328"}:
        has_kdf = any(re.search(pattern, cleaned) for pattern in STRONG_KDF_PATTERNS)
        has_weak = any(re.search(pattern, cleaned) for pattern in WEAK_HASH_PATTERNS)
        orig_has_weak = bool(
            original_code
            and any(re.search(pattern, original_code) for pattern in WEAK_HASH_PATTERNS)
        )
        if has_weak and not has_kdf:
            reasons.append("weak_or_unsalted_hash_in_patch")
        elif not has_kdf and (cat_upper == "CWE-328" or orig_has_weak):
            reasons.append("missing_kdf_in_crypto_patch")

    noop = is_noop_patch(original_code, cleaned, lang=norm_lang)
    if noop:
        reasons.append("noop_patch")

    if (
        bandit_before is not None
        and bandit_after is not None
        and bandit_before > 0
        and bandit_after >= bandit_before
    ):
        reasons.append("bandit_issue_not_resolved")
    elif bandit_before is not None and bandit_after is not None and bandit_after > bandit_before:
        reasons.append("bandit_regression")

    status = "ready_for_review" if not reasons else "manual_review"
    return GatekeeperResult(
        cleaned_code=cleaned,
        syntax_ok=True,
        patch_status=status,
        reasons=reasons,
        uses_percent_s=uses_percent_s,
        is_noop=noop,
    )
