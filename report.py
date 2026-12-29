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

        cards_html.append(
            f"""
            <article class="finding-card"
              data-source="{html.escape(source)}"
              data-gate="{html.escape(gate)}"
              data-severity="{html.escape(severity)}"
              data-vuln="{str(is_vuln).lower()}"
              data-search="{html.escape(search_blob)}">
              <div class="card-head">
                <div class="card-title">
                  <span class="badge badge-src">{html.escape(source)}</span>
                  <span class="badge badge-sev sev-{html.escape(severity.lower())}">{html.escape(severity)}</span>
                  <span class="badge badge-cwe">{html.escape(category)}</span>
                  <span class="badge badge-gate gate-{html.escape(gate)}">{html.escape(gate)}</span>
                  <strong>{html.escape(file_name)}::{html.escape(func_name)}</strong>
                  <span class="muted">L{html.escape(str(line_no))}</span>
                </div>
                <div class="card-meta muted">
                  Bandit: {html.escape(str(bandit_b))} &rarr; {html.escape(str(bandit_a))} |
                  %s: {html.escape(str(uses_ps))} |
                  Razones: {html.escape(reasons_str)}
                </div>
              </div>
              {f'<p class="analysis">{html.escape(analysis)}</p>' if analysis else ''}
              {f'<p class="plain muted">{html.escape(plain_exp)}</p>' if plain_exp else ''}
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
            <article class="finding-card"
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
                  <strong>{html.escape(file_name)}</strong>
                  <span class="muted">L{html.escape(str(line_no))}</span>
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

    target_label = html.escape(str(meta.get("target") or "TamizCode Audit"))
    model_label = html.escape(str(meta.get("model") or "tamizcode-v2"))
    ctx_label = html.escape(str(meta.get("use_context", False)))

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>TamizCode Security Report - {target_label}</title>
  <style>
    :root {{
      --bg: #0f172a;
      --panel: #1e293b;
      --panel-2: #0b1220;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --border: #334155;
      --accent: #38bdf8;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .container {{ max-width: 1200px; margin: 0 auto; padding: 24px; }}
    header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 12px; margin-bottom: 20px; }}
    h1 {{ margin: 0; font-size: 1.6rem; color: #f8fafc; }}
    .muted {{ color: var(--muted); font-size: 0.9rem; }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-bottom: 20px; }}
    .kpi {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px; }}
    .kpi .val {{ font-size: 1.5rem; font-weight: 700; color: #f8fafc; }}
    .kpi .lbl {{ font-size: 0.8rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }}
    .filters {{
      display: flex; flex-wrap: wrap; gap: 12px; align-items: center;
      background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
      padding: 14px; margin-bottom: 20px;
    }}
    .filters label {{ display: flex; flex-direction: column; gap: 4px; font-size: 0.8rem; color: var(--muted); }}
    .filters select, .filters input[type="search"] {{
      background: var(--panel-2); color: var(--text); border: 1px solid var(--border);
      border-radius: 6px; padding: 6px 10px; font-size: 0.9rem;
    }}
    .filters .chk {{ flex-direction: row; align-items: center; gap: 8px; padding-top: 16px; color: var(--text); }}
    .finding-card {{
      background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
      padding: 16px; margin-bottom: 14px;
    }}
    .card-head {{ display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px; align-items: center; }}
    .card-title {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }}
    .badge {{
      display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 600;
      border: 1px solid transparent;
    }}
    .badge-src {{ background: #1d4ed8; color: #dbeafe; }}
    .badge-cwe {{ background: #334155; color: #f1f5f9; }}
    .sev-critical {{ background: #7f1d1d; color: #fecaca; border-color: #ef4444; }}
    .sev-high {{ background: #7c2d12; color: #fed7aa; border-color: #f97316; }}
    .sev-medium {{ background: #713f12; color: #fef08a; border-color: #eab308; }}
    .sev-low {{ background: #1e3a8a; color: #bfdbfe; }}
    .sev-none {{ background: #1e293b; color: #94a3b8; border-color: #475569; }}
    .gate-ready_for_review {{ background: #14532d; color: #bbf7d0; }}
    .gate-manual_review {{ background: #78350f; color: #fde68a; }}
    .gate-rejected {{ background: #7f1d1d; color: #fecaca; }}
    .gate-none {{ background: #1e293b; color: #94a3b8; border-color: #475569; }}
    .analysis {{ margin: 10px 0 4px; }}
    .plain {{ margin: 0 0 10px; }}
    .diff-tabs {{ margin-top: 12px; display: flex; flex-direction: column; gap: 10px; }}
    .split-code {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 12px; }}
    .code-title {{ font-size: 0.8rem; color: var(--accent); margin-bottom: 4px; font-weight: 600; }}
    .code-pre {{
      margin: 0; padding: 12px; background: var(--panel-2); border: 1px solid var(--border);
      border-radius: 8px; overflow-x: auto; font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
      font-size: 0.82rem; white-space: pre;
    }}
    .diff-pre {{ white-space: normal; }}
    .diff-line {{ white-space: pre; padding: 1px 6px; border-radius: 3px; }}
    .diff-add {{ background: rgba(34, 197, 94, 0.16); color: #86efac; }}
    .diff-del {{ background: rgba(239, 68, 68, 0.18); color: #fca5a5; }}
    .diff-hdr {{ color: #38bdf8; font-weight: 600; }}
    .diff-ctx {{ color: #cbd5e1; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>TamizCode &mdash; Reporte de Auditoría de Seguridad</h1>
        <div class="muted">Objetivo: <code>{target_label}</code> | Modelo: <code>{model_label}</code> | Contexto: <code>{ctx_label}</code></div>
      </div>
      <div class="muted" id="visible-counter"></div>
    </header>

    <section class="kpis">
      <div class="kpi"><div class="val">{len(llm_results)}</div><div class="lbl">Unidades LLM</div></div>
      <div class="kpi"><div class="val">{len(vulns)}</div><div class="lbl">Vulnerables LLM</div></div>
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
