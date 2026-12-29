"""Report generation in JSON, Markdown, SARIF 2.1.0, and self-contained HTML."""

from __future__ import annotations

import difflib
import html
import json
from pathlib import Path
from typing import Any

from tamizcode_cli import __version__


def load_report_json(path: Path) -> dict[str, Any]:
    """Load an audit report JSON from disk."""
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError(f"El archivo {path} no contiene un objeto JSON válido.")
    return {
        "metadata": data.get("metadata", {}),
        "llm_findings": list(data.get("llm_findings") or []),
        "deterministic_findings": list(data.get("deterministic_findings") or []),
    }


def render_json(report: dict[str, Any]) -> str:
    """Serialize report data to formatted JSON."""
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"


def render_markdown(report: dict[str, Any]) -> str:
    """Render report findings into Markdown tables."""
    meta = report.get("metadata") or {}
    llm_results = report.get("llm_findings") or []
    det_results = report.get("deterministic_findings") or []
    vulns = [r for r in llm_results if r.get("is_vulnerable")]

    model = meta.get("model", "tamizcode-v2")
    use_ctx = meta.get("use_context", False)
    target = meta.get("target", "N/A")

    lines = [
        f"# Reporte TamizCode ({target})\n",
        f"- **Modelo:** `{model}` | **Contexto importado:** `{use_ctx}`",
        f"- **Fragmentos LLM:** {len(llm_results)} | **Vulnerables LLM:** {len(vulns)} | **Hallazgos deterministas:** {len(det_results)}\n",
        "## Hallazgos LLM\n",
        "| Archivo | Funcion | CWE | Severidad | Gate | %s | Razones |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :--- |",
    ]
    if vulns:
        for r in vulns:
            reasons = ", ".join(r.get("patch_reasons") or []) or "-"
            lines.append(
                f"| `{r.get('file', '')}` | `{r.get('function', '')}` | "
                f"{r.get('category', '')} | {r.get('severity', '')} | "
                f"{r.get('patch_status', '')} | {r.get('uses_percent_s')} | {reasons} |"
            )
    else:
        lines.append("| - | - | - | - | - | - | Sin hallazgos vulnerables |")

    lines.extend(
        [
            "\n## Hallazgos Deterministas (config/templates/SAST)\n",
            "| Origen | Archivo | Linea | CWE | Severidad | Descripcion |",
            "| :---: | :--- | :---: | :---: | :---: | :--- |",
        ]
    )
    if det_results:
        for d in det_results:
            lines.append(
                f"| {d.get('source', 'deterministic')} | `{d.get('file', '')}` | "
                f"{d.get('line', '')} | {d.get('category', '')} | "
                f"{d.get('severity', '')} | {d.get('description', '')} |"
            )
    else:
        lines.append("| - | - | - | - | - | Sin hallazgos deterministas |")

    return "\n".join(lines) + "\n"


def _sarif_level(severity: str) -> str:
    sev = (severity or "").strip().lower()
    if sev in {"critical", "high"}:
        return "error"
    if sev == "medium":
        return "warning"
    return "note"


def render_sarif(report: dict[str, Any]) -> str:
    """Render actionable findings into SARIF 2.1.0 JSON."""
    llm_results = report.get("llm_findings") or []
    det_results = report.get("deterministic_findings") or []

    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    def register_rule(rule_id: str, name: str, short_desc: str, severity: str) -> None:
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": name,
                "shortDescription": {"text": short_desc},
                "defaultConfiguration": {"level": _sarif_level(severity)},
            }

    for item in llm_results:
        if not item.get("is_vulnerable"):
            continue
        category = str(item.get("category") or "LLM-VULN")
        severity = str(item.get("severity") or "Medium")
        rule_id = f"tamizcode-llm/{category}"
        register_rule(rule_id, category, f"Vulnerabilidad detectada por LLM ({category})", severity)

        msg = item.get("technical_analysis") or f"Posible vulnerabilidad {category} en {item.get('function')}"
        results.append(
            {
                "ruleId": rule_id,
                "level": _sarif_level(severity),
                "message": {"text": msg},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(item.get("file") or "")},
                            "region": {"startLine": max(1, int(item.get("line") or 1))},
                        }
                    }
                ],
                "properties": {
                    "source": item.get("source", "llm"),
                    "function": item.get("function", ""),
                    "severity": severity,
                    "patch_status": item.get("patch_status"),
                    "patch_reasons": item.get("patch_reasons") or [],
                    "uses_percent_s": item.get("uses_percent_s"),
                },
            }
        )

    for item in det_results:
        source = str(item.get("source") or "deterministic")
        category = str(item.get("category") or "DET")
        rule_id = str(item.get("rule_id") or f"tamizcode-{source}/{category}")
        severity = str(item.get("severity") or "Medium")
        desc = str(item.get("description") or category)
        register_rule(rule_id, category, desc, severity)

        results.append(
            {
                "ruleId": rule_id,
                "level": _sarif_level(severity),
                "message": {"text": desc},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(item.get("file") or "")},
                            "region": {"startLine": max(1, int(item.get("line") or 1))},
                        }
                    }
                ],
                "properties": {
                    "source": source,
                    "category": category,
                    "severity": severity,
                },
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "TamizCode",
                        "version": __version__,
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"


def _render_diff_html(original: str | None, patched: str | None) -> str:
    if not original and not patched:
        return '<div class="muted">Sin código de parche disponible.</div>'
    if original and patched:
        diff_lines = list(
            difflib.unified_diff(
                original.splitlines(),
                patched.splitlines(),
                fromfile="antes",
                tofile="despues",
                lineterm="",
            )
        )
        if not diff_lines:
            diff_html = '<div class="diff-line diff-ctx">Sin diferencias textuales entre original y parche.</div>'
        else:
            rendered_lines: list[str] = []
            for dl in diff_lines:
                escaped = html.escape(dl)
                if dl.startswith(("+++", "---", "@@")):
                    cls = "diff-hdr"
                elif dl.startswith("+"):
                    cls = "diff-add"
                elif dl.startswith("-"):
                    cls = "diff-del"
                else:
                    cls = "diff-ctx"
                rendered_lines.append(f'<div class="diff-line {cls}">{escaped}</div>')
            diff_html = "\n".join(rendered_lines)

        return f"""
        <div class="diff-tabs">
          <div class="diff-block">
            <div class="code-title">Diff unificado (antes / después)</div>
            <pre class="code-pre diff-pre">{diff_html}</pre>
          </div>
          <details class="split-details">
            <summary class="split-summary">Ver comparación lado a lado (Antes / Después)</summary>
            <div class="split-code">
              <div>
                <div class="code-title">Antes (original)</div>
                <pre class="code-pre">{html.escape(original)}</pre>
              </div>
              <div>
                <div class="code-title">Después (parche)</div>
                <pre class="code-pre">{html.escape(patched)}</pre>
              </div>
            </div>
          </details>
        </div>
        """

    if patched:
        return f"""
        <div class="diff-tabs">
          <div class="muted">Código original no almacenado en el JSON de entrada; mostrando parche propuesto.</div>
          <div class="code-title">Después (parche)</div>
          <pre class="code-pre">{html.escape(patched)}</pre>
        </div>
        """
    return f"""
    <div class="diff-tabs">
      <div class="code-title">Código analizado</div>
      <pre class="code-pre">{html.escape(original or "")}</pre>
    </div>
    """


def _display_target_name(raw_target: str) -> str:
    """Avoid leaking local absolute user paths in shareable HTML/Markdown headers."""
    text = (raw_target or "").strip().replace("\\", "/")
    if not text:
        return "TamizCode Audit"
    is_abs = text.startswith("/") or (len(text) >= 3 and text[1] == ":" and text[2] == "/")
    if not is_abs:
        return text
    parts = [p for p in text.split("/") if p]
    return "/".join(parts[-2:]) if len(parts) >= 2 else (parts[-1] if parts else text)


def render_html(report: dict[str, Any]) -> str:
    """Render a standalone, dependency-free HTML security report with filters and diffs."""
    meta = report.get("metadata") or {}
    llm_results = report.get("llm_findings") or []
    det_results = report.get("deterministic_findings") or []

    vulns = [r for r in llm_results if r.get("is_vulnerable")]
    ready_count = sum(1 for r in vulns if r.get("patch_status") == "ready_for_review")
    manual_count = sum(1 for r in vulns if r.get("patch_status") == "manual_review")
    rejected_count = sum(1 for r in vulns if r.get("patch_status") == "rejected")

    all_sources = sorted(
        {str(item.get("source") or "llm") for item in llm_results}
        | {str(item.get("source") or "deterministic") for item in det_results}
    )
    all_severities = ["Critical", "High", "Medium", "Low", "None"]

    cards_html: list[str] = []

    for item in llm_results:
        source = str(item.get("source") or "llm")
        is_vuln = bool(item.get("is_vulnerable"))
        gate = str(item.get("patch_status") or "none")
        severity = str(item.get("severity") or "None")
        category = str(item.get("category") or "NONE")
        file_name = str(item.get("file") or "")
        func_name = str(item.get("function") or "")
        line_no = item.get("line", "")
        reasons = item.get("patch_reasons") or []
        reasons_str = ", ".join(str(r) for r in reasons) if reasons else "ninguna"
        analysis = str(item.get("technical_analysis") or "")
        plain_exp = str(item.get("plain_explanation") or "")
        uses_ps = item.get("uses_percent_s")
        bandit_b = item.get("bandit_before")
        bandit_a = item.get("bandit_after")
        search_blob = f"{file_name} {func_name} {category} {severity} {gate} {analysis}".lower()

        diff_section = ""
        if is_vuln or item.get("patched_code"):
            diff_section = _render_diff_html(item.get("original_code"), item.get("patched_code"))

        lang_tag = str(item.get("language") or "")
        lang_badge = (
            f'<span class="badge badge-lang">{html.escape(lang_tag)}</span>' if lang_tag else ""
        )
        meta_parts: list[str] = []
        if bandit_b is not None or bandit_a is not None:
            meta_parts.append(f"Bandit: {html.escape(str(bandit_b))} &rarr; {html.escape(str(bandit_a))}")
        if uses_ps is not None:
            meta_parts.append(f"%s: {html.escape(str(uses_ps))}")
        meta_parts.append(f"Razones: {html.escape(reasons_str)}")
        meta_line = " &middot; ".join(meta_parts)

        cards_html.append(
            f"""
            <article class="finding-card card-sev-{html.escape(severity.lower())}"
              data-source="{html.escape(source)}"
              data-gate="{html.escape(gate)}"
              data-severity="{html.escape(severity)}"
              data-vuln="{str(is_vuln).lower()}"
              data-search="{html.escape(search_blob)}">
              <div class="card-head">
                <div class="card-title">
                  <span class="badge badge-src">{html.escape(source)}</span>
                  {lang_badge}
                  <span class="badge badge-sev sev-{html.escape(severity.lower())}">{html.escape(severity)}</span>
                  <span class="badge badge-cwe">{html.escape(category)}</span>
                  <span class="badge badge-gate gate-{html.escape(gate)}">{html.escape(gate)}</span>
                  <strong class="symbol-name">{html.escape(file_name)}::{html.escape(func_name)}</strong>
                  <span class="line-pill">L{html.escape(str(line_no))}</span>
                </div>
                <div class="card-meta muted">{meta_line}</div>
              </div>
              {f'<div class="analysis-box"><span class="box-label">Análisis técnico</span><p class="analysis">{html.escape(analysis)}</p></div>' if analysis else ''}
              {f'<div class="plain-box"><span class="box-label">Explicación simple</span><p class="plain">{html.escape(plain_exp)}</p></div>' if plain_exp else ''}
              {diff_section}
            </article>
            """
        )

    for item in det_results:
        source = str(item.get("source") or "deterministic")
        severity = str(item.get("severity") or "Medium")
        category = str(item.get("category") or "DET")
        file_name = str(item.get("file") or "")
        line_no = item.get("line", "")
        desc = str(item.get("description") or "")
        rule_id = str(item.get("rule_id") or "")
        search_blob = f"{source} {file_name} {category} {severity} {desc} {rule_id}".lower()

        cards_html.append(
            f"""
            <article class="finding-card card-sev-{html.escape(severity.lower())}"
              data-source="{html.escape(source)}"
              data-gate="none"
              data-severity="{html.escape(severity)}"
              data-vuln="true"
              data-search="{html.escape(search_blob)}">
              <div class="card-head">
                <div class="card-title">
                  <span class="badge badge-src">{html.escape(source)}</span>
                  <span class="badge badge-sev sev-{html.escape(severity.lower())}">{html.escape(severity)}</span>
                  <span class="badge badge-cwe">{html.escape(category)}</span>
                  <strong class="symbol-name">{html.escape(file_name)}</strong>
                  <span class="line-pill">L{html.escape(str(line_no))}</span>
                </div>
                {f'<div class="card-meta muted">Regla: {html.escape(rule_id)}</div>' if rule_id else ''}
              </div>
              <p class="analysis">{html.escape(desc)}</p>
            </article>
            """
        )

    source_options = "\n".join(
        f'<option value="{html.escape(s)}">{html.escape(s)}</option>' for s in all_sources
    )
    sev_options = "\n".join(
        f'<option value="{html.escape(s)}">{html.escape(s)}</option>' for s in all_severities
    )

    target_label = html.escape(_display_target_name(str(meta.get("target") or "TamizCode Audit")))
    model_label = html.escape(str(meta.get("model") or "tamizcode-v2"))
    ctx_label = html.escape(str(meta.get("use_context", False)))

    return f"""<!DOCTYPE html>
<html lang="es" data-theme="light">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>TamizCode Security Report - {target_label}</title>
  <style>
    :root, [data-theme="light"] {{
      --bg: #f8fafc;
      --panel: #ffffff;
      --panel-2: #f8fafc;
      --plain-bg: #f0fdfa;
      --plain-border: #ccfbf1;
      --text: #0f172a;
      --heading: #0f172a;
      --muted: #475569;
      --border: #e2e8f0;
      --accent: #0f766e;
      --shadow: 0 1px 2px rgba(15, 23, 42, 0.05);
      --badge-src-bg: #f0fdfa; --badge-src-fg: #0f766e; --badge-src-bd: #99f6e4;
      --badge-lang-bg: #f1f5f9; --badge-lang-fg: #334155; --badge-lang-bd: #cbd5e1;
      --badge-cwe-bg: #f8fafc; --badge-cwe-fg: #0f172a; --badge-cwe-bd: #cbd5e1;
      --sev-crit-bg: #fef2f2; --sev-crit-fg: #991b1b; --sev-crit-bd: #fecaca;
      --sev-high-bg: #fff7ed; --sev-high-fg: #9a3412; --sev-high-bd: #fed7aa;
      --sev-med-bg: #fefce8; --sev-med-fg: #854d0e; --sev-med-bd: #fde68a;
      --sev-low-bg: #eff6ff; --sev-low-fg: #1e40af; --sev-low-bd: #bfdbfe;
      --sev-none-bg: #f1f5f9; --sev-none-fg: #475569; --sev-none-bd: #cbd5e1;
      --gate-ok-bg: #f0fdf4; --gate-ok-fg: #166534; --gate-ok-bd: #bbf7d0;
      --gate-man-bg: #fffbeb; --gate-man-fg: #92400e; --gate-man-bd: #fde68a;
      --gate-rej-bg: #fef2f2; --gate-rej-fg: #991b1b; --gate-rej-bd: #fecaca;
      --diff-add-bg: #dcfce7; --diff-add-fg: #14532d;
      --diff-del-bg: #fee2e2; --diff-del-fg: #7f1d1d;
      --diff-hdr-fg: #0f766e; --diff-ctx-fg: #334155;
    }}
    [data-theme="dark"] {{
      --bg: #0b0f17;
      --panel: #111827;
      --panel-2: #090d14;
      --plain-bg: rgba(15, 118, 110, 0.14);
      --plain-border: rgba(45, 212, 191, 0.28);
      --text: #e2e8f0;
      --heading: #f8fafc;
      --muted: #94a3b8;
      --border: #1f2937;
      --accent: #2dd4bf;
      --shadow: 0 1px 3px rgba(0, 0, 0, 0.35);
      --badge-src-bg: rgba(15, 118, 110, 0.25); --badge-src-fg: #5eead4; --badge-src-bd: #0f766e;
      --badge-lang-bg: #1f2937; --badge-lang-fg: #cbd5e1; --badge-lang-bd: #374151;
      --badge-cwe-bg: #1e293b; --badge-cwe-fg: #f1f5f9; --badge-cwe-bd: #334155;
      --sev-crit-bg: rgba(153, 27, 27, 0.35); --sev-crit-fg: #fecaca; --sev-crit-bd: #ef4444;
      --sev-high-bg: rgba(154, 52, 18, 0.35); --sev-high-fg: #fed7aa; --sev-high-bd: #f97316;
      --sev-med-bg: rgba(133, 77, 14, 0.35); --sev-med-fg: #fef08a; --sev-med-bd: #eab308;
      --sev-low-bg: rgba(30, 64, 175, 0.35); --sev-low-fg: #bfdbfe; --sev-low-bd: #3b82f6;
      --sev-none-bg: #1e293b; --sev-none-fg: #94a3b8; --sev-none-bd: #334155;
      --gate-ok-bg: rgba(20, 83, 45, 0.45); --gate-ok-fg: #bbf7d0; --gate-ok-bd: #16a34a;
      --gate-man-bg: rgba(120, 53, 15, 0.45); --gate-man-fg: #fde68a; --gate-man-bd: #d97706;
      --gate-rej-bg: rgba(127, 29, 29, 0.45); --gate-rej-fg: #fecaca; --gate-rej-bd: #dc2626;
      --diff-add-bg: rgba(34, 197, 94, 0.16); --diff-add-fg: #86efac;
      --diff-del-bg: rgba(239, 68, 68, 0.18); --diff-del-fg: #fca5a5;
      --diff-hdr-fg: #2dd4bf; --diff-ctx-fg: #cbd5e1;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.55;
      transition: background 0.15s ease, color 0.15s ease;
    }}
    .container {{ max-width: 1180px; margin: 0 auto; padding: 28px 24px 48px; }}
    header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 16px; margin-bottom: 22px; }}
    .eyebrow {{
      font-size: 0.72rem; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase;
      color: var(--accent); margin-bottom: 4px;
    }}
    h1 {{ margin: 0 0 6px; font-size: 1.55rem; color: var(--heading); letter-spacing: -0.02em; }}
    .header-actions {{ display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }}
    .theme-btn {{
      background: var(--panel); color: var(--text); border: 1px solid var(--border);
      border-radius: 8px; padding: 7px 12px; font-size: 0.82rem; font-weight: 600;
      cursor: pointer; box-shadow: var(--shadow);
    }}
    .theme-btn:hover {{ border-color: var(--accent); color: var(--accent); }}
    .muted {{ color: var(--muted); font-size: 0.86rem; }}
    code {{
      font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
      font-size: 0.84em; background: var(--panel-2); padding: 1px 5px;
      border-radius: 4px; border: 1px solid var(--border);
    }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 18px; }}
    .kpi {{
      background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
      padding: 14px 16px; box-shadow: var(--shadow);
    }}
    .kpi .val {{ font-size: 1.55rem; font-weight: 700; color: var(--heading); line-height: 1.2; }}
    .kpi.kpi-accent .val {{ color: var(--accent); }}
    .kpi .lbl {{ font-size: 0.74rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; margin-top: 4px; font-weight: 600; }}
    .filters {{
      display: flex; flex-wrap: wrap; gap: 12px; align-items: flex-end;
      background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
      padding: 14px 16px; margin-bottom: 20px; box-shadow: var(--shadow);
    }}
    .filters label {{ display: flex; flex-direction: column; gap: 4px; font-size: 0.76rem; font-weight: 600; color: var(--muted); }}
    .filters select, .filters input[type="search"] {{
      background: var(--panel-2); color: var(--text); border: 1px solid var(--border);
      border-radius: 7px; padding: 7px 10px; font-size: 0.88rem; min-width: 140px;
    }}
    .filters input[type="search"] {{ min-width: 220px; }}
    .filters .chk {{ flex-direction: row; align-items: center; gap: 8px; padding: 8px 4px; color: var(--text); font-weight: 500; }}
    .finding-card {{
      background: var(--panel); border: 1px solid var(--border); border-left: 4px solid var(--border);
      border-radius: 10px; padding: 18px; margin-bottom: 14px; box-shadow: var(--shadow);
    }}
    .card-sev-critical {{ border-left-color: #dc2626; }}
    .card-sev-high {{ border-left-color: #ea580c; }}
    .card-sev-medium {{ border-left-color: #ca8a04; }}
    .card-sev-low {{ border-left-color: #2563eb; }}
    .card-head {{ display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px; align-items: center; padding-bottom: 10px; border-bottom: 1px solid var(--border); }}
    .card-title {{ display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }}
    .symbol-name {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.92rem; color: var(--heading); }}
    .line-pill {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.78rem; color: var(--muted); }}
    .badge {{
      display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 0.72rem; font-weight: 600;
      border: 1px solid transparent; letter-spacing: 0.01em;
    }}
    .badge-src {{ background: var(--badge-src-bg); color: var(--badge-src-fg); border-color: var(--badge-src-bd); }}
    .badge-lang {{ background: var(--badge-lang-bg); color: var(--badge-lang-fg); border-color: var(--badge-lang-bd); }}
    .badge-cwe {{ background: var(--badge-cwe-bg); color: var(--badge-cwe-fg); border-color: var(--badge-cwe-bd); font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }}
    .sev-critical {{ background: var(--sev-crit-bg); color: var(--sev-crit-fg); border-color: var(--sev-crit-bd); }}
    .sev-high {{ background: var(--sev-high-bg); color: var(--sev-high-fg); border-color: var(--sev-high-bd); }}
    .sev-medium {{ background: var(--sev-med-bg); color: var(--sev-med-fg); border-color: var(--sev-med-bd); }}
    .sev-low {{ background: var(--sev-low-bg); color: var(--sev-low-fg); border-color: var(--sev-low-bd); }}
    .sev-none {{ background: var(--sev-none-bg); color: var(--sev-none-fg); border-color: var(--sev-none-bd); }}
    .gate-ready_for_review {{ background: var(--gate-ok-bg); color: var(--gate-ok-fg); border-color: var(--gate-ok-bd); }}
    .gate-manual_review {{ background: var(--gate-man-bg); color: var(--gate-man-fg); border-color: var(--gate-man-bd); }}
    .gate-rejected {{ background: var(--gate-rej-bg); color: var(--gate-rej-fg); border-color: var(--gate-rej-bd); }}
    .gate-none {{ background: var(--sev-none-bg); color: var(--sev-none-fg); border-color: var(--sev-none-bd); }}
    .box-label {{
      display: inline-block; font-size: 0.7rem; font-weight: 700; text-transform: uppercase;
      letter-spacing: 0.05em; color: var(--muted); margin-bottom: 3px;
    }}
    .analysis-box {{ margin-top: 12px; }}
    .analysis {{ margin: 0; font-size: 0.92rem; color: var(--text); }}
    .plain-box {{
      margin-top: 10px; padding: 10px 12px; border-radius: 8px;
      background: var(--plain-bg); border: 1px solid var(--plain-border);
    }}
    .plain-box .box-label {{ color: var(--accent); }}
    .plain {{ margin: 0; font-size: 0.88rem; color: var(--text); }}
    .diff-tabs {{ margin-top: 14px; display: flex; flex-direction: column; gap: 10px; }}
    .split-details {{ margin-top: 2px; }}
    .split-summary {{
      cursor: pointer; font-size: 0.82rem; font-weight: 600; color: var(--accent);
      user-select: none; padding: 4px 0;
    }}
    .split-code {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 12px; margin-top: 8px; }}
    .code-title {{ font-size: 0.78rem; color: var(--muted); margin-bottom: 5px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; }}
    .code-pre {{
      margin: 0; padding: 12px; background: var(--panel-2); border: 1px solid var(--border);
      border-radius: 8px; overflow-x: auto; font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
      font-size: 0.81rem; white-space: pre; line-height: 1.5;
    }}
    .diff-pre {{ white-space: normal; }}
    .diff-line {{ white-space: pre; padding: 1px 8px; border-radius: 3px; }}
    .diff-add {{ background: var(--diff-add-bg); color: var(--diff-add-fg); }}
    .diff-del {{ background: var(--diff-del-bg); color: var(--diff-del-fg); }}
    .diff-hdr {{ color: var(--diff-hdr-fg); font-weight: 600; }}
    .diff-ctx {{ color: var(--diff-ctx-fg); }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <div class="eyebrow">TamizCode &middot; Security Audit Report</div>
        <h1>Reporte de Auditoría de Seguridad</h1>
        <div class="muted">Objetivo: <code>{target_label}</code> &middot; Modelo: <code>{model_label}</code> &middot; Contexto: <code>{ctx_label}</code></div>
      </div>
      <div class="header-actions">
        <div class="muted" id="visible-counter"></div>
        <button type="button" class="theme-btn" id="theme-toggle">Modo oscuro</button>
      </div>
    </header>

    <section class="kpis">
      <div class="kpi"><div class="val">{len(llm_results)}</div><div class="lbl">Unidades LLM</div></div>
      <div class="kpi kpi-accent"><div class="val">{len(vulns)}</div><div class="lbl">Vulnerables LLM</div></div>
      <div class="kpi"><div class="val">{len(det_results)}</div><div class="lbl">Deterministas</div></div>
      <div class="kpi"><div class="val">{ready_count}</div><div class="lbl">Ready for Review</div></div>
      <div class="kpi"><div class="val">{manual_count}</div><div class="lbl">Manual Review</div></div>
      <div class="kpi"><div class="val">{rejected_count}</div><div class="lbl">Rejected</div></div>
    </section>

    <section class="filters">
      <label>Source
        <select id="filter-source">
          <option value="all">Todos</option>
          {source_options}
        </select>
      </label>
      <label>Gate
        <select id="filter-gate">
          <option value="all">Todos</option>
          <option value="ready_for_review">ready_for_review</option>
          <option value="manual_review">manual_review</option>
          <option value="rejected">rejected</option>
          <option value="none">none (N/A)</option>
        </select>
      </label>
      <label>Severidad
        <select id="filter-severity">
          <option value="all">Todas</option>
          {sev_options}
        </select>
      </label>
      <label>Buscar
        <input id="filter-search" type="search" placeholder="archivo, función, CWE..." />
      </label>
      <label class="chk">
        <input id="filter-only-vuln" type="checkbox" checked />
        Solo vulnerables / hallazgos
      </label>
    </section>

    <main id="findings-list">
      {"".join(cards_html)}
    </main>
  </div>

  <script>
    (function () {{
      const rootEl = document.documentElement;
      const themeBtn = document.getElementById("theme-toggle");
      function setTheme(theme) {{
        rootEl.setAttribute("data-theme", theme);
        themeBtn.textContent = theme === "dark" ? "Modo claro" : "Modo oscuro";
        try {{ localStorage.setItem("tamizcode-theme", theme); }} catch (_) {{}}
      }}
      try {{
        const saved = localStorage.getItem("tamizcode-theme");
        if (saved === "dark" || saved === "light") setTheme(saved);
      }} catch (_) {{}}
      themeBtn.addEventListener("click", () => {{
        const next = rootEl.getAttribute("data-theme") === "dark" ? "light" : "dark";
        setTheme(next);
      }});

      const srcEl = document.getElementById("filter-source");
      const gateEl = document.getElementById("filter-gate");
      const sevEl = document.getElementById("filter-severity");
      const searchEl = document.getElementById("filter-search");
      const onlyVulnEl = document.getElementById("filter-only-vuln");
      const counterEl = document.getElementById("visible-counter");
      const cards = Array.from(document.querySelectorAll(".finding-card"));

      function applyFilters() {{
        const src = srcEl.value;
        const gate = gateEl.value;
        const sev = sevEl.value.toLowerCase();
        const q = searchEl.value.trim().toLowerCase();
        const onlyVuln = onlyVulnEl.checked;
        let visible = 0;

        for (const card of cards) {{
          const cSrc = card.dataset.source || "";
          const cGate = card.dataset.gate || "none";
          const cSev = (card.dataset.severity || "").toLowerCase();
          const cVuln = card.dataset.vuln === "true";
          const cSearch = card.dataset.search || "";

          const okSrc = src === "all" || cSrc === src;
          const okGate = gate === "all" || cGate === gate;
          const okSev = sev === "all" || cSev === sev;
          const okVuln = !onlyVuln || cVuln;
          const okSearch = !q || cSearch.includes(q);

          const show = okSrc && okGate && okSev && okVuln && okSearch;
          card.style.display = show ? "block" : "none";
          if (show) visible++;
        }}
        counterEl.textContent = `Mostrando ${{visible}} de ${{cards.length}} registros`;
      }}

      [srcEl, gateEl, sevEl, onlyVulnEl].forEach((el) => el.addEventListener("change", applyFilters));
      searchEl.addEventListener("input", applyFilters);
      applyFilters();
    }})();
  </script>
</body>
</html>
"""


def render_report(report: dict[str, Any], fmt: str) -> str:
    """Dispatch report rendering by format (``json``, ``md``, ``html``, ``sarif``)."""
    normalized = fmt.strip().lower()
    if normalized == "json":
        return render_json(report)
    if normalized in {"md", "markdown"}:
        return render_markdown(report)
    if normalized == "html":
        return render_html(report)
    if normalized == "sarif":
        return render_sarif(report)
    raise ValueError(f"Formato no soportado: {fmt}")
