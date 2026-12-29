"""CLI entrypoint for TamizCode (``audit``, ``diff``, ``report``)."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Optional

from tamizcode_cli.core.ast_extractor import SUPPORTED_CODE_EXTENSIONS
from tamizcode_cli.core.deterministic import CONFIG_EXTENSIONS
from tamizcode_cli.core.ollama_client import DEFAULT_MODEL_NAME, DEFAULT_OLLAMA_URL
from tamizcode_cli.core.runner import run_audit
from tamizcode_cli.report import load_report_json, render_report

SEVERITY_RANK = {
    "none": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def compute_exit_code(report: dict[str, Any], fail_on: str) -> int:
    """Return 1 if any finding meets or exceeds ``fail_on`` severity, else 0."""
    threshold = SEVERITY_RANK.get((fail_on or "none").strip().lower(), 0)
    if threshold == 0:
        return 0

    for item in report.get("llm_findings") or []:
        if not item.get("is_vulnerable"):
            continue
        rank = SEVERITY_RANK.get(str(item.get("severity") or "").strip().lower(), 0)
        if rank >= threshold:
            return 1

    for item in report.get("deterministic_findings") or []:
        rank = SEVERITY_RANK.get(str(item.get("severity") or "").strip().lower(), 0)
        if rank >= threshold:
            return 1

    return 0


def parse_git_diff_lines(diff_text: str, repo_root: Path) -> dict[Path, set[int]]:
    """Parse ``git diff -U0`` output into a map of resolved file paths to changed line numbers."""
    changed: dict[Path, set[int]] = {}
    current_file: Optional[Path] = None
    hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")

    for line in diff_text.splitlines():
        if line.startswith("+++ "):
            raw_path = line[4:].strip()
            if raw_path == "/dev/null":
                current_file = None
                continue
            if raw_path.startswith("b/"):
                raw_path = raw_path[2:]
            current_file = (repo_root / raw_path).resolve()
            changed.setdefault(current_file, set())
        elif line.startswith("@@ ") and current_file is not None:
            match = hunk_re.match(line)
            if match:
                start = int(match.group(1))
                count = int(match.group(2)) if match.group(2) is not None else 1
                if count > 0:
                    changed[current_file].update(range(start, start + count))
    return changed


def collect_git_diff(
    repo_root: Path,
    *,
    staged: bool = False,
    base: Optional[str] = None,
) -> dict[Path, set[int]]:
    """Run ``git diff`` in ``repo_root`` and return changed file -> line numbers."""
    cmd = ["git", "-C", str(repo_root), "diff", "-U0", "--no-color", "--diff-filter=ACMR"]
    if staged:
        cmd.append("--cached")
    elif base:
        cmd.append(base)

    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="ignore")
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "Error ejecutando git diff").strip()
        raise RuntimeError(err)

    return parse_git_diff_lines(proc.stdout, repo_root)


def _infer_format(fmt: Optional[str], output_path: Optional[Path], default: str = "json") -> str:
    if fmt:
        return fmt.lower()
    if output_path:
        suffix = output_path.suffix.lower().lstrip(".")
        if suffix in {"md", "markdown"}:
            return "md"
        if suffix in {"json", "html", "sarif"}:
            return suffix
    return default


def _write_or_print(rendered: str, output_path: Optional[Path]) -> None:
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered, encoding="utf-8")
        print(f"Reporte guardado en: {output_path}", file=sys.stderr)
    else:
        sys.stdout.write(rendered)


def _print_summary(report: dict[str, Any]) -> None:
    llm_results = report.get("llm_findings") or []
    det_results = report.get("deterministic_findings") or []
    vulns = [r for r in llm_results if r.get("is_vulnerable")]
    print(
        f"[TamizCode] Fragmentos LLM: {len(llm_results)} | "
        f"Vulnerables LLM: {len(vulns)} | Deterministas: {len(det_results)}",
        file=sys.stderr,
    )


def _add_shared_audit_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--model",
        default=DEFAULT_MODEL_NAME,
        help=f"Modelo de Ollama a usar (por defecto: {DEFAULT_MODEL_NAME})",
    )
    parser.add_argument(
        "--ollama-url",
        default=DEFAULT_OLLAMA_URL,
        help=f"Endpoint /api/chat de Ollama (por defecto: {DEFAULT_OLLAMA_URL})",
    )
    ctx_group = parser.add_mutually_exclusive_group()
    ctx_group.add_argument(
        "--no-context",
        action="store_false",
        dest="use_context",
        help="Desactiva el contexto importado entre archivos (por defecto)",
    )
    ctx_group.add_argument(
        "--with-context",
        action="store_true",
        dest="use_context",
        help="Activa resolución de definiciones importadas locales",
    )
    parser.set_defaults(use_context=False)
    parser.add_argument(
        "--skip-llm",
        action="store_true",
        help="Omite inferencia LLM y ejecuta solo reglas deterministas/SAST",
    )
    parser.add_argument(
        "--with-bandit",
        action="store_true",
        help="Agrega hallazgos completos de Bandit al bloque determinista",
    )
    parser.add_argument(
        "--with-semgrep",
        action="store_true",
        help="Ejecuta Semgrep (si está instalado) y agrega hallazgos al bloque determinista",
    )
    parser.add_argument(
        "--semgrep-config",
        default="auto",
        help="Configuración para Semgrep (por defecto: auto)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=300.0,
        help="Timeout HTTP en segundos para cada llamada a Ollama",
    )
    parser.add_argument(
        "--retries",
        type=int,
        default=3,
        help="Número máximo de reintentos ante fallos transitorios de Ollama",
    )
    parser.add_argument(
        "--fail-on",
        choices=["none", "low", "medium", "high", "critical"],
        default="none",
        help="Devuelve exit code 1 si hay hallazgos con severidad >= umbral",
    )
    parser.add_argument(
        "--format",
        choices=["json", "md", "html", "sarif"],
        default=None,
        help="Formato de salida (json, md, html, sarif)",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Ruta de archivo para guardar el reporte",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suprime progreso por stderr",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tamizcode",
        description="TamizCode CLI: auditoría de seguridad híbrida (AST + Ollama + reglas deterministas).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Audita un archivo o directorio completo")
    p_audit.add_argument("target", type=Path, help="Ruta de archivo o carpeta a auditar")
    p_audit.add_argument(
        "--only",
        nargs="*",
        default=[],
        help="Subcadenas de ruta para filtrar archivos",
    )
    _add_shared_audit_flags(p_audit)

    p_diff = sub.add_parser("diff", help="Audita únicamente cambios detectados en git diff")
    p_diff.add_argument(
        "--repo",
        type=Path,
        default=Path("."),
        help="Ruta del repositorio Git (por defecto: directorio actual)",
    )
    diff_mode = p_diff.add_mutually_exclusive_group()
    diff_mode.add_argument(
        "--staged",
        action="store_true",
        help="Audita cambios en staging (git diff --cached)",
    )
    diff_mode.add_argument(
        "--base",
        default=None,
        help="Referencia base para git diff (ej. HEAD~1 o main)",
    )
    _add_shared_audit_flags(p_diff)

    p_report = sub.add_parser(
        "report",
        help="Convierte un JSON de reporte a md, json, html o sarif",
    )
    p_report.add_argument("input", type=Path, help="Archivo JSON de entrada")
    p_report.add_argument(
        "--format",
        required=True,
        choices=["md", "json", "html", "sarif"],
        help="Formato de salida deseado",
    )
    p_report.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Archivo de salida (si se omite, escribe a stdout)",
    )
    p_report.add_argument(
        "--fail-on",
        choices=["none", "low", "medium", "high", "critical"],
        default="none",
        help="Devuelve exit code 1 si el reporte contiene hallazgos >= umbral",
    )

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "audit":
        target: Path = args.target
        if not target.exists():
            print(f"Error: la ruta '{target}' no existe.", file=sys.stderr)
            return 2

        progress = None if args.quiet else (lambda msg: print(msg, file=sys.stderr, flush=True))
        report = run_audit(
            target,
            model=args.model,
            ollama_url=args.ollama_url,
            use_context=args.use_context,
            only=args.only,
            skip_llm=args.skip_llm,
            with_bandit=args.with_bandit,
            with_semgrep=args.with_semgrep,
            semgrep_config=args.semgrep_config,
            timeout_s=args.timeout,
            max_retries=args.retries,
            progress_cb=progress,
        )
        fmt = _infer_format(args.format, args.output, default="json")
        rendered = render_report(report, fmt)
        _write_or_print(rendered, args.output)
        if not args.quiet:
            _print_summary(report)
        return compute_exit_code(report, args.fail_on)

    if args.command == "diff":
        repo_root: Path = args.repo.resolve()
        try:
            changed_map = collect_git_diff(repo_root, staged=args.staged, base=args.base)
        except RuntimeError as exc:
            print(f"Error en git diff ({repo_root}): {exc}", file=sys.stderr)
            return 2

        code_files = sorted(
            p
            for p, lines in changed_map.items()
            if lines and p.is_file() and p.suffix.lower() in SUPPORTED_CODE_EXTENSIONS
        )
        cfg_files = sorted(
            p
            for p, lines in changed_map.items()
            if lines
            and p.is_file()
            and p.name.lower() != "readme.rst"
            and p.suffix.lower() in CONFIG_EXTENSIONS
        )
        code_filters = {p: changed_map[p] for p in code_files}
        cfg_filters = {p: changed_map[p] for p in cfg_files}

        progress = None if args.quiet else (lambda msg: print(msg, file=sys.stderr, flush=True))
        report = run_audit(
            repo_root,
            model=args.model,
            ollama_url=args.ollama_url,
            use_context=args.use_context,
            skip_llm=args.skip_llm,
            with_bandit=args.with_bandit,
            with_semgrep=args.with_semgrep,
            semgrep_config=args.semgrep_config,
            timeout_s=args.timeout,
            max_retries=args.retries,
            source_files_override=code_files,
            source_line_filters=code_filters,
            config_files_override=cfg_files,
            config_line_filters=cfg_filters,
            progress_cb=progress,
        )
        fmt = _infer_format(args.format, args.output, default="json")
        rendered = render_report(report, fmt)
        _write_or_print(rendered, args.output)
        if not args.quiet:
            _print_summary(report)
        return compute_exit_code(report, args.fail_on)

    if args.command == "report":
        if not args.input.is_file():
            print(f"Error: el archivo '{args.input}' no existe.", file=sys.stderr)
            return 2
        report = load_report_json(args.input)
        rendered = render_report(report, args.format)
        _write_or_print(rendered, args.output)
        return compute_exit_code(report, args.fail_on)

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
