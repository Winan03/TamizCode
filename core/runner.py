"""Audit orchestration harness shared by ``audit`` and ``diff`` CLI subcommands."""

from __future__ import annotations

import ast
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from tamizcode_cli import __version__
from tamizcode_cli.core.ast_extractor import (
    build_import_map,
    extract_units,
    filter_units_by_lines,
    iter_python_files,
    resolve_imported_context,
)
from tamizcode_cli.core.deterministic import (
    run_bandit_count,
    scan_bandit_target,
    scan_deterministic_config,
    scan_semgrep_target,
    tool_availability,
)
from tamizcode_cli.core.gatekeeper import check_syntax, clean_patched_code, evaluate_patch
from tamizcode_cli.core.ollama_client import OllamaClient, OllamaConfig

MAX_CONTEXT_CHARS = 4000
MAX_UNIT_CHARS = 9000


def _relative_display(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def run_audit(
    target: Path,
    *,
    model: str = "tamizcode-v2",
    ollama_url: str = "http://localhost:11434/api/chat",
    use_context: bool = False,
    only: Optional[list[str]] = None,
    skip_llm: bool = False,
    with_bandit: bool = False,
    with_semgrep: bool = False,
    semgrep_config: str = "auto",
    timeout_s: float = 300.0,
    max_retries: int = 3,
    python_files_override: Optional[list[Path]] = None,
    python_line_filters: Optional[dict[Path, set[int]]] = None,
    config_files_override: Optional[list[Path]] = None,
    config_line_filters: Optional[dict[Path, set[int]]] = None,
    ollama_client: Optional[OllamaClient] = None,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> dict[str, Any]:
    """Execute AST+LLM audit and deterministic scanners on ``target``."""
    root = target.parent if target.is_file() else target
    py_files = (
        python_files_override
        if python_files_override is not None
        else iter_python_files(target, only=only)
    )

    client = ollama_client or OllamaClient(
        OllamaConfig(
            url=ollama_url,
            model=model,
            num_ctx=2048,
            temperature=0.0,
            timeout_s=timeout_s,
            max_retries=max_retries,
        )
    )

    llm_results: list[dict[str, Any]] = []
    skipped_files: list[dict[str, str]] = []

    if not skip_llm:
        for py_file in py_files:
            rel_file = _relative_display(py_file, root)
            text = py_file.read_text(encoding="utf-8-sig", errors="ignore")
            try:
                imports, units = extract_units(text)
                import_map = build_import_map(ast.parse(text), py_file, root) if use_context else {}
            except SyntaxError as exc:
                skipped_files.append({"file": rel_file, "reason": f"SyntaxError: {exc}"})
                if progress_cb:
                    progress_cb(f"{rel_file}: [OMITIDO: {exc}]")
                continue

            if python_line_filters is not None:
                allowed = python_line_filters.get(py_file.resolve())
                units = filter_units_by_lines(units, allowed)

            header = f"{imports}\n\n" if imports else ""
            max_len = MAX_UNIT_CHARS - (MAX_CONTEXT_CHARS if use_context else 0)

            for unit in units:
                if len(unit.code) > max_len:
                    continue

                ctx_text, ctx_used = (
                    resolve_imported_context(unit.code, import_map, root, MAX_CONTEXT_CHARS)
                    if use_context
                    else ("", [])
                )

                bandit_before = run_bandit_count(header + unit.code)
                res = client.audit_unit(unit.code, ctx_text)

                patched: Optional[str] = None
                patch_valid_syntax: Optional[bool] = None
                bandit_after: Optional[int] = None
                uses_percent_s: Optional[bool] = None
                patch_status: Optional[str] = None
                patch_reasons: list[str] = []
                is_noop: Optional[bool] = None

                if res.is_vulnerable:
                    cleaned = clean_patched_code(res.raw_patched_code)
                    syntax_ok = check_syntax(cleaned)
                    if syntax_ok:
                        bandit_after = run_bandit_count(header + cleaned)
                    gate = evaluate_patch(
                        category=res.category,
                        raw_patched_code=res.raw_patched_code,
                        original_code=unit.code,
                        bandit_before=bandit_before,
                        bandit_after=bandit_after,
                    )
                    patched = gate.cleaned_code
                    patch_valid_syntax = gate.syntax_ok
                    patch_status = gate.patch_status
                    patch_reasons = gate.reasons
                    uses_percent_s = gate.uses_percent_s
                    is_noop = gate.is_noop

                entry: dict[str, Any] = {
                    "source": "llm",
                    "file": rel_file,
                    "function": unit.name,
                    "line": unit.line,
                    "end_line": unit.end_line,
                    "context": ctx_used,
                    "elapsed_s": res.elapsed_s,
                    "tok_per_s": res.tok_per_s,
                    "json_valid": res.json_valid,
                    "is_vulnerable": res.is_vulnerable,
                    "category": res.category,
                    "severity": res.severity,
                    "bandit_before": bandit_before,
                    "patch_syntax_ok": patch_valid_syntax,
                    "patch_status": patch_status,
                    "patch_reasons": patch_reasons,
                    "bandit_after": bandit_after,
                    "uses_percent_s": uses_percent_s,
                    "is_noop": is_noop,
                    "technical_analysis": res.technical_analysis,
                    "plain_explanation": res.plain_explanation,
                    "original_code": unit.code,
                    "patched_code": patched,
                }
                if res.error:
                    entry["error"] = res.error
                llm_results.append(entry)

                if progress_cb:
                    status_msg = (
                        f"Auditando: {rel_file}::{unit.name} -> "
                        f"Vuln={res.is_vulnerable} | CWE={res.category} | "
                        f"Gate={patch_status} | {res.tok_per_s} tok/s"
                    )
                    if res.error:
                        status_msg += f" | Error={res.error}"
                    progress_cb(status_msg)

    det_results: list[dict[str, Any]] = []
    if config_files_override is not None:
        for cfg_file in config_files_override:
            items = scan_deterministic_config(
                cfg_file,
                only=only,
                file_line_filters=config_line_filters,
            )
            rel_cfg = _relative_display(cfg_file, root)
            for item in items:
                item["file"] = rel_cfg
            det_results.extend(items)
    else:
        det_results.extend(
            scan_deterministic_config(
                target,
                only=only,
                file_line_filters=config_line_filters,
            )
        )

    if with_bandit:
        bandit_files = python_files_override if python_files_override is not None else py_files
        det_results.extend(scan_bandit_target(target, files=bandit_files))

    if with_semgrep:
        semgrep_files = (
            (python_files_override or []) + (config_files_override or [])
            if (python_files_override is not None or config_files_override is not None)
            else None
        )
        if semgrep_files is None or semgrep_files:
            det_results.extend(
                scan_semgrep_target(target, config=semgrep_config, files=semgrep_files)
            )

    return {
        "metadata": {
            "tool": "tamizcode",
            "version": __version__,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "target": target.as_posix(),
            "model": model,
            "use_context": use_context,
            "skip_llm": skip_llm,
            "tools_available": tool_availability(),
            "skipped_files": skipped_files,
        },
        "llm_findings": llm_results,
        "deterministic_findings": det_results,
    }
