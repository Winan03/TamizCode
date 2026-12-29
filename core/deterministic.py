"""Deterministic config/template scanner plus optional Bandit and Semgrep integration."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

CONFIG_EXTENSIONS = {".jinja2", ".yaml", ".yml", ".sql"}

IGNORED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
}


@dataclass(frozen=True)
class DeterministicRule:
    rule_id: str
    category: str
    severity: str
    pattern: str
    description: str


DEFAULT_RULES: tuple[DeterministicRule, ...] = (
    DeterministicRule(
        rule_id="TC-DET-001",
        category="CWE-79",
        severity="High",
        pattern=r"autoescape\s*=\s*False",
        description="Jinja2 autoescape deshabilitado",
    ),
    DeterministicRule(
        rule_id="TC-DET-002",
        category="CWE-209",
        severity="Medium",
        pattern=r"\bdebug\s*=\s*True\b",
        description="Modo debug activado",
    ),
    DeterministicRule(
        rule_id="TC-DET-003",
        category="CWE-209",
        severity="Medium",
        pattern=r"error\.__dict__",
        description="Exposicion de error.__dict__ en plantilla",
    ),
    DeterministicRule(
        rule_id="TC-DET-004",
        category="CWE-798",
        severity="High",
        pattern=r"(?i)(password|passwd|secret)\s*[:=]\s*['\"]?(postgres|admin|superadmin|changeme)['\"]?",
        description="Posible credencial embebida",
    ),
    DeterministicRule(
        rule_id="TC-DET-005",
        category="CWE-328",
        severity="High",
        pattern=r"(?i)\bmd5\s*\(",
        description="Uso de MD5 en SQL/fixtures",
    ),
)


def _find_tool(name: str) -> Optional[str]:
    """Locate an executable on PATH or inside the active Python environment's Scripts/bin dir."""
    found = shutil.which(name)
    if found:
        return found
    py_dir = Path(sys.executable).resolve().parent
    for candidate_name in (name, f"{name}.exe"):
        candidate = py_dir / candidate_name
        if candidate.is_file():
            return str(candidate)
    return None


def tool_availability() -> dict[str, bool]:
    """Report whether optional external scanners (bandit, semgrep) are available."""
    return {
        "bandit": _find_tool("bandit") is not None,
        "semgrep": _find_tool("semgrep") is not None,
    }


def _iter_config_files(target: Path, only: Optional[list[str]] = None) -> list[Path]:
    if target.is_file():
        files = [target]
    elif target.is_dir():
        files = sorted(
            p
            for p in target.rglob("*")
            if p.is_file() and not any(part in IGNORED_DIRS for part in p.parts)
        )
    else:
        return []

    filtered: list[Path] = []
    for path in files:
        if path.name.lower() == "readme.rst":
            continue
        if path.suffix.lower() not in CONFIG_EXTENSIONS:
            continue
        if only and not any(k in path.as_posix() for k in only):
            continue
        filtered.append(path)
    return filtered


def scan_deterministic_config(
    target: Path,
    only: Optional[list[str]] = None,
    file_line_filters: Optional[dict[Path, set[int]]] = None,
) -> list[dict[str, Any]]:
    """Scan ``.jinja2``, ``.yaml``, ``.yml``, and ``.sql`` files (excluding ``README.rst``)."""
    findings: list[dict[str, Any]] = []
    base = target.parent if target.is_file() else target

    for path in _iter_config_files(target, only=only):
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        try:
            rel = path.relative_to(base).as_posix()
        except ValueError:
            rel = path.as_posix()

        allowed_lines = file_line_filters.get(path.resolve()) if file_line_filters else None
        for idx, line in enumerate(lines, start=1):
            if allowed_lines is not None and idx not in allowed_lines:
                continue
            for rule in DEFAULT_RULES:
                if re.search(rule.pattern, line):
                    findings.append(
                        {
                            "source": "deterministic",
                            "rule_id": rule.rule_id,
                            "file": rel,
                            "line": idx,
                            "category": rule.category,
                            "severity": rule.severity,
                            "description": rule.description,
                        }
                    )
    return findings


def run_bandit_count(code: str) -> Optional[int]:
    """Run Bandit against a temporary Python snippet and return finding count or None."""
    bandit_bin = _find_tool("bandit")
    if not bandit_bin or not code.strip():
        return None

    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as tmp:
        tmp.write(code)
        tmp_path = Path(tmp.name)

    try:
        res = subprocess.run(
            [bandit_bin, "-f", "json", "-q", str(tmp_path)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        data = json.loads(res.stdout) if res.stdout.strip() else {}
        if data.get("errors"):
            return None
        return len(data.get("results", []))
    except Exception:
        return None
    finally:
        tmp_path.unlink(missing_ok=True)


def _normalize_bandit_severity(raw: str) -> str:
    mapping = {"LOW": "Low", "MEDIUM": "Medium", "HIGH": "High"}
    return mapping.get((raw or "").upper(), "Medium")


def scan_bandit_target(target: Path, files: Optional[list[Path]] = None) -> list[dict[str, Any]]:
    """Run Bandit across Python files in ``target`` and normalize results."""
    bandit_bin = _find_tool("bandit")
    if not bandit_bin:
        return []

    base = target.parent if target.is_file() else target
    if files is not None:
        if not files:
            return []
        cmd = [bandit_bin, "-f", "json", "-q", *[str(f) for f in files]]
    elif target.is_file():
        cmd = [bandit_bin, "-f", "json", "-q", str(target)]
    else:
        cmd = [bandit_bin, "-r", "-f", "json", "-q", str(target)]

    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        data = json.loads(res.stdout) if res.stdout.strip() else {}
    except Exception:
        return []

    findings: list[dict[str, Any]] = []
    for item in data.get("results", []):
        filename = Path(item.get("filename", ""))
        try:
            rel = filename.resolve().relative_to(base.resolve()).as_posix()
        except Exception:
            rel = filename.as_posix()
        cwe_info = item.get("issue_cwe") or {}
        cwe_id = cwe_info.get("id")
        category = f"CWE-{cwe_id}" if cwe_id else str(item.get("test_id", "BANDIT"))
        findings.append(
            {
                "source": "bandit",
                "rule_id": item.get("test_id", ""),
                "file": rel,
                "line": int(item.get("line_number") or 1),
                "category": category,
                "severity": _normalize_bandit_severity(item.get("issue_severity", "")),
                "description": item.get("issue_text", "Hallazgo de Bandit"),
            }
        )
    return findings


def _normalize_semgrep_severity(raw: str) -> str:
    mapping = {
        "ERROR": "High",
        "WARNING": "Medium",
        "INFO": "Low",
        "CRITICAL": "Critical",
        "HIGH": "High",
        "MEDIUM": "Medium",
        "LOW": "Low",
    }
    return mapping.get((raw or "").upper(), "Medium")


def scan_semgrep_target(
    target: Path,
    config: str = "auto",
    files: Optional[list[Path]] = None,
) -> list[dict[str, Any]]:
    """Run Semgrep if installed and normalize results into deterministic findings."""
    semgrep_bin = _find_tool("semgrep")
    if not semgrep_bin:
        return []

    base = target.parent if target.is_file() else target
    targets = [str(f) for f in files] if files else [str(target)]
    if not targets:
        return []

    cmd = [semgrep_bin, "--json", "--quiet", "--config", config, *targets]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        data = json.loads(res.stdout) if res.stdout.strip() else {}
    except Exception:
        return []

    findings: list[dict[str, Any]] = []
    for item in data.get("results", []):
        path = Path(item.get("path", ""))
        try:
            rel = path.resolve().relative_to(base.resolve()).as_posix()
        except Exception:
            rel = path.as_posix()
        extra = item.get("extra") or {}
        meta = extra.get("metadata") or {}
        cwe_raw = meta.get("cwe")
        if isinstance(cwe_raw, list) and cwe_raw:
            cwe_str = str(cwe_raw[0]).split(":")[0].strip()
        elif isinstance(cwe_raw, str) and cwe_raw.strip():
            cwe_str = cwe_raw.split(":")[0].strip()
        else:
            cwe_str = str(item.get("check_id", "SEMGREP"))
        findings.append(
            {
                "source": "semgrep",
                "rule_id": item.get("check_id", ""),
                "file": rel,
                "line": int((item.get("start") or {}).get("line") or 1),
                "category": cwe_str,
                "severity": _normalize_semgrep_severity(extra.get("severity", "")),
                "description": extra.get("message", "Hallazgo de Semgrep"),
            }
        )
    return findings
