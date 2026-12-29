"""Unit and integration tests for TamizCode CLI."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

from tamizcode_cli.cli import compute_exit_code, main, parse_git_diff_lines
from tamizcode_cli.core.ast_extractor import (
    extract_units,
    extract_units_for_language,
    filter_units_by_lines,
    iter_source_files,
    tree_sitter_available,
)
from tamizcode_cli.core.deterministic import scan_deterministic_config
from tamizcode_cli.core.gatekeeper import clean_patched_code, evaluate_patch, is_noop_patch
from tamizcode_cli.core.ollama_client import (
    OllamaClient,
    OllamaConfig,
    build_audit_prompt,
    extract_json_block,
)
from tamizcode_cli.core.runner import run_audit
from tamizcode_cli.report import load_report_json, render_report

REPO_ROOT = Path(__file__).resolve().parents[2]
DVPWA_DIR = REPO_ROOT / "dvpwa"
REF_REPORT = REPO_ROOT / "reporte_validacion_dvpwa_v4_prod.json"


SAMPLE_DAO_CODE = """from typing import NamedTuple
from aiopg.connection import Connection

class Student(NamedTuple):
    id: int
    name: str

    @classmethod
    def from_raw(cls, raw: tuple):
        return cls(*raw) if raw else None

    @staticmethod
    async def get(conn: Connection, id_: int):
        async with conn.cursor() as cur:
            await cur.execute('SELECT id, name FROM students WHERE id = %s', (id_,))
            return Student.from_raw(await cur.fetchone())

    @staticmethod
    async def create(conn: Connection, name: str):
        q = ("INSERT INTO students (name) VALUES ('%(name)s')" % {'name': name})
        async with conn.cursor() as cur:
            await cur.execute(q)
"""

SAMPLE_REPORT_DATA = {
    "metadata": {"target": "sample_app", "model": "tamizcode-v3", "use_context": False},
    "llm_findings": [
        {
            "source": "llm",
            "file": "dao/student.py",
            "function": "Student.create",
            "line": 18,
            "is_vulnerable": True,
            "category": "CWE-89",
            "severity": "Critical",
            "patch_status": "manual_review",
            "patch_reasons": ["missing_percent_s_for_aiopg"],
            "uses_percent_s": False,
            "bandit_before": 1,
            "bandit_after": 0,
            "technical_analysis": "SQLi por interpolacion directa.",
            "plain_explanation": "Usa parametros preparados.",
            "original_code": "def create(name):\n    q = f'INSERT {name}'",
            "patched_code": "def create(name):\n    q = 'INSERT VALUES (?)'",
        }
    ],
    "deterministic_findings": [
        {
            "source": "deterministic",
            "rule_id": "TC-DET-004",
            "file": "config/dev.yaml",
            "line": 3,
            "category": "CWE-798",
            "severity": "High",
            "description": "Posible credencial embebida",
        }
    ],
}


class TestAstExtractor(unittest.TestCase):
    def test_omits_class_fields_and_extracts_methods(self) -> None:
        imports, units = extract_units(SAMPLE_DAO_CODE)
        names = [u.name for u in units]
        self.assertIn("from aiopg.connection import Connection", imports)
        self.assertEqual(names, ["Student.from_raw", "Student.get", "Student.create"])
        self.assertNotIn("Student.<nivel superior>", names)
        self.assertNotIn("<nivel superior>", names)

    def test_filter_units_by_lines(self) -> None:
        _, units = extract_units(SAMPLE_DAO_CODE)
        filtered = filter_units_by_lines(units, {20})
        self.assertEqual([u.name for u in filtered], ["Student.create"])
        self.assertEqual(filter_units_by_lines(units, set()), [])


class TestOllamaClient(unittest.TestCase):
    def test_payload_and_retries(self) -> None:
        session = MagicMock(spec=requests.Session)
        bad_resp = MagicMock()
        bad_resp.status_code = 503
        ok_resp = MagicMock()
        ok_resp.status_code = 200
        ok_resp.json.return_value = {
            "eval_count": 20,
            "eval_duration": 1_000_000_000,
            "message": {
                "content": (
                    "<think>razonamiento</think>\n"
                    '{"is_vulnerable": false, "category": "NONE", "severity": "None", '
                    '"technical_analysis": "ok", "plain_explanation": "ok", "patched_code": ""}'
                )
            },
        }
        session.post.side_effect = [requests.Timeout("timeout"), bad_resp, ok_resp]

        cfg = OllamaConfig(
            url="http://localhost:11434/api/chat",
            model="tamizcode-v2",
            num_ctx=2048,
            temperature=0.0,
            timeout_s=10.0,
            max_retries=3,
            retry_backoff_s=0.0,
        )
        client = OllamaClient(config=cfg, session=session)
        result = client.audit_unit("def foo():\n    return 1")

        self.assertTrue(result.json_valid)
        self.assertFalse(result.is_vulnerable)
        self.assertEqual(session.post.call_count, 3)
        sent_payload = session.post.call_args.kwargs["json"]
        self.assertEqual(sent_payload["options"]["num_ctx"], 2048)
        self.assertEqual(sent_payload["options"]["temperature"], 0.0)
        self.assertEqual(sent_payload["model"], "tamizcode-v2")

    def test_extract_json_block_from_fenced_and_think(self) -> None:
        raw = "<think>abc</think>\n```json\n{\"a\": 1}\n```"
        self.assertEqual(extract_json_block(raw), {"a": 1})


class TestDeterministicScanner(unittest.TestCase):
    def test_config_scanner_and_readme_exclusion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "dev.yaml").write_text("password: changeme\n", encoding="utf-8")
            (root / "seed.sql").write_text("INSERT INTO u VALUES (md5('x'));\n", encoding="utf-8")
            (root / "err.jinja2").write_text("<pre>{{ error.__dict__ }}</pre>\n", encoding="utf-8")
            (root / "README.rst").write_text("password: admin\nmd5('x')\n", encoding="utf-8")

            findings = scan_deterministic_config(root)
            self.assertEqual(len(findings), 3)
            self.assertEqual({f["file"] for f in findings}, {"dev.yaml", "seed.sql", "err.jinja2"})
            self.assertEqual({f["category"] for f in findings}, {"CWE-798", "CWE-328", "CWE-209"})

    @unittest.skipUnless(DVPWA_DIR.is_dir(), "Requires local dvpwa fixture")
    def test_dvpwa_deterministic_matches_reference(self) -> None:
        findings = scan_deterministic_config(DVPWA_DIR)
        self.assertEqual(len(findings), 7)
        files = {f["file"] for f in findings}
        self.assertNotIn("README.rst", files)
        self.assertEqual(
            files,
            {
                "config/dev.yaml",
                "docker-compose.yml",
                "migrations/001-fixtures.sql",
                "sqli/templates/errors/50x.jinja2",
            },
        )


class TestGatekeeper(unittest.TestCase):
    def test_unescape_and_syntax_rejection(self) -> None:
        cleaned = clean_patched_code("def ok():\\n    return 1")
        self.assertIn("\n    return 1", cleaned)

        unclosed = clean_patched_code("```python\ndef ok():\n    return 1")
        self.assertEqual(unclosed, "def ok():\n    return 1")

        res_bad = evaluate_patch("CWE-918", "def broken(:\n  pass")
        self.assertEqual(res_bad.patch_status, "rejected")
        self.assertIn("syntax_error", res_bad.reasons)

    def test_cwe89_requires_percent_s(self) -> None:
        orig = "async def create(conn, name):\n    await cur.execute(f'INSERT {name}')"
        bad_patch = "async def create(conn, name):\n    await cur.execute('INSERT VALUES (?)', (name,))"
        res_bad = evaluate_patch("CWE-89", bad_patch, original_code=orig)
        self.assertEqual(res_bad.patch_status, "manual_review")
        self.assertFalse(res_bad.uses_percent_s)
        self.assertIn("missing_percent_s_for_aiopg", res_bad.reasons)

        good_patch = "async def create(conn, name):\n    await cur.execute('INSERT VALUES (%s)', (name,))"
        res_good = evaluate_patch("CWE-89", good_patch, original_code=orig)
        self.assertEqual(res_good.patch_status, "ready_for_review")
        self.assertTrue(res_good.uses_percent_s)

    def test_cwe328_blocks_weak_hash_and_missing_kdf(self) -> None:
        orig = "def check(self, pw):\n    return self.h == md5(pw.encode()).hexdigest()"
        weak_patch = "def check(self, pw):\n    return self.h == hashlib.sha256(pw.encode()).hexdigest()"
        res_weak = evaluate_patch("CWE-328", weak_patch, original_code=orig)
        self.assertEqual(res_weak.patch_status, "manual_review")
        self.assertIn("weak_or_unsalted_hash_in_patch", res_weak.reasons)

        no_kdf_patch = "def check(self, pw):\n    return self.h == pw"
        res_no_kdf = evaluate_patch("CWE-328", no_kdf_patch, original_code=orig)
        self.assertEqual(res_no_kdf.patch_status, "manual_review")
        self.assertIn("missing_kdf_in_crypto_patch", res_no_kdf.reasons)

        res_cwe327 = evaluate_patch("CWE-327", weak_patch, original_code=orig)
        self.assertEqual(res_cwe327.patch_status, "manual_review")
        self.assertIn("weak_or_unsalted_hash_in_patch", res_cwe327.reasons)

        res_bandit_unfixed = evaluate_patch(
            "CWE-78",
            "def run(x):\n    return os.system(x)\n",
            original_code="def run(x):\n    os.system(x)\n",
            bandit_before=1,
            bandit_after=1,
        )
        self.assertEqual(res_bandit_unfixed.patch_status, "manual_review")
        self.assertIn("bandit_issue_not_resolved", res_bandit_unfixed.reasons)

        kdf_patch = "def check(self, pw):\n    return bcrypt.checkpw(pw.encode(), self.h)"
        res_ok = evaluate_patch("CWE-328", kdf_patch, original_code=orig)
        self.assertEqual(res_ok.patch_status, "ready_for_review")

    def test_noop_detection_downgrades_to_manual_review(self) -> None:
        orig = "async def courses(request):\n    await Course.create(conn, 'a', 'b')\n"
        comment_only_patch = (
            "async def courses(request):\n"
            "    # Validate and sanitize input data here\n"
            "    await Course.create(conn, 'a', 'b')\n"
        )
        self.assertTrue(is_noop_patch(orig, comment_only_patch))
        res = evaluate_patch("CWE-89", "async def f():\n    q = '%s'\n", original_code="async def f():\n    q = '%s'\n")
        self.assertTrue(res.is_noop)
        self.assertEqual(res.patch_status, "manual_review")
        self.assertIn("noop_patch", res.reasons)


class TestReportsAndCli(unittest.TestCase):
    def test_report_renders_all_formats_standalone(self) -> None:
        html_out = render_report(SAMPLE_REPORT_DATA, "html")
        self.assertIn("filter-source", html_out)
        self.assertIn("filter-gate", html_out)
        self.assertIn("filter-severity", html_out)
        self.assertIn("theme-toggle", html_out)
        self.assertIn('data-theme="light"', html_out)
        self.assertIn("Student.create", html_out)
        self.assertIn("diff-add", html_out)

        md_out = render_report(SAMPLE_REPORT_DATA, "md")
        self.assertIn("Student.create", md_out)
        self.assertIn("config/dev.yaml", md_out)

        sarif_out = json.loads(render_report(SAMPLE_REPORT_DATA, "sarif"))
        self.assertEqual(sarif_out["version"], "2.1.0")
        self.assertEqual(len(sarif_out["runs"][0]["results"]), 2)

    @unittest.skipUnless(REF_REPORT.is_file(), "Requires local dvpwa reference JSON")
    def test_report_renders_all_formats_from_reference_json(self) -> None:
        data = load_report_json(REF_REPORT)
        html_out = render_report(data, "html")
        self.assertIn("filter-source", html_out)
        self.assertIn("Student.create", html_out)
        sarif_out = json.loads(render_report(data, "sarif"))
        self.assertEqual(len(sarif_out["runs"][0]["results"]), 18)

    def test_fail_on_exit_codes(self) -> None:
        self.assertEqual(compute_exit_code(SAMPLE_REPORT_DATA, "none"), 0)
        self.assertEqual(compute_exit_code(SAMPLE_REPORT_DATA, "high"), 1)
        self.assertEqual(compute_exit_code(SAMPLE_REPORT_DATA, "critical"), 1)

        low_only = {
            "llm_findings": [],
            "deterministic_findings": [{"severity": "Low"}],
        }
        self.assertEqual(compute_exit_code(low_only, "high"), 0)
        self.assertEqual(compute_exit_code(low_only, "low"), 1)

    @unittest.skipUnless(DVPWA_DIR.is_dir(), "Requires local dvpwa fixture")
    def test_cli_audit_skip_llm_on_dvpwa(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "out.json"
            code = main(["audit", str(DVPWA_DIR), "--skip-llm", "--fail-on", "high", "-o", str(out_file), "-q"])
            self.assertEqual(code, 1)
            payload = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(len(payload["deterministic_findings"]), 7)

    def test_parse_git_diff_and_cli_diff_staged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)

            cfg = repo / "dev.yaml"
            cfg.write_text("password: changeme\n", encoding="utf-8")
            py_f = repo / "app.py"
            py_f.write_text("def safe():\n    return 1\n", encoding="utf-8")
            subprocess.run(["git", "add", "dev.yaml", "app.py"], cwd=repo, check=True)

            out_file = repo / "diff.json"
            with patch("tamizcode_cli.core.runner.OllamaClient.audit_unit") as mock_audit:
                from tamizcode_cli.core.ollama_client import OllamaAuditResult

                mock_audit.return_value = OllamaAuditResult(
                    raw_content="{}",
                    parsed={"is_vulnerable": False},
                    json_valid=True,
                    is_vulnerable=False,
                    category="NONE",
                    severity="None",
                    technical_analysis="ok",
                    plain_explanation="ok",
                    raw_patched_code="",
                    elapsed_s=0.1,
                    tok_per_s=10.0,
                )
                code = main(["diff", "--repo", str(repo), "--staged", "--fail-on", "high", "-o", str(out_file), "-q"])

            self.assertEqual(code, 1)
            report = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(len(report["llm_findings"]), 1)
            self.assertEqual(len(report["deterministic_findings"]), 1)
            self.assertEqual(report["deterministic_findings"][0]["category"], "CWE-798")

    def test_parse_git_diff_lines_helper(self) -> None:
        sample = "+++ b/sqli/views.py\n@@ -10,0 +15,3 @@\n"
        parsed = parse_git_diff_lines(sample, Path("/tmp/repo"))
        key = (Path("/tmp/repo") / "sqli/views.py").resolve()
        self.assertEqual(parsed[key], {15, 16, 17})


@unittest.skipUnless(tree_sitter_available(), "Requires tree-sitter and tree-sitter-language-pack")
class TestMultiLanguageSupport(unittest.TestCase):
    def test_typescript_and_javascript_extraction(self) -> None:
        ts_code = (
            "import express from 'express';\n\n"
            "export const login = async (req: any, res: any) => {\n"
            "  return res.send(req.query.name);\n"
            "};\n\n"
            "class UserRepo {\n"
            "  async getById(id: string) {\n"
            "    return db.query('SELECT * FROM users WHERE id = ' + id);\n"
            "  }\n"
            "}\n"
        )
        imports, units = extract_units_for_language(ts_code, "typescript")
        self.assertIn("import express", imports)
        self.assertEqual([u.name for u in units], ["login", "UserRepo.getById"])
        self.assertTrue(all(u.language == "typescript" for u in units))

    def test_csharp_java_go_extraction(self) -> None:
        cs_code = (
            "using System;\n"
            "namespace App {\n"
            "  public class AuthService {\n"
            "    public bool Check(string pwd) {\n"
            "      return pwd == \"admin\";\n"
            "    }\n"
            "  }\n"
            "}\n"
        )
        java_code = (
            "import java.sql.*;\n"
            "public class UserDao {\n"
            "  public User find(String id) {\n"
            "    return null;\n"
            "  }\n"
            "}\n"
        )
        go_code = (
            "package auth\n"
            "import \"database/sql\"\n"
            "func (r *Repo) GetUser(db *sql.DB, id string) error {\n"
            "  _, err := db.Query(\"SELECT * FROM u WHERE id = \" + id)\n"
            "  return err\n"
            "}\n"
            "func Health() string { return \"ok\" }\n"
        )
        _, cs_units = extract_units_for_language(cs_code, "csharp")
        _, java_units = extract_units_for_language(java_code, "java")
        _, go_units = extract_units_for_language(go_code, "go")

        self.assertEqual([u.name for u in cs_units], ["App.AuthService.Check"])
        self.assertEqual([u.name for u in java_units], ["UserDao.find"])
        self.assertEqual([u.name for u in go_units], ["Repo.GetUser", "Health"])

    def test_multilang_gatekeeper_syntax_sqli_crypto_and_noop(self) -> None:
        # Broken TypeScript syntax is rejected
        bad_ts = evaluate_patch("CWE-79", "function broken( { return 1;", lang="typescript")
        self.assertEqual(bad_ts.patch_status, "rejected")
        self.assertIn("syntax_error", bad_ts.reasons)

        # Standalone class method in C# parses cleanly and checks parameterized SQL
        orig_cs = 'public void Get(string id) { var q = "SELECT * FROM u WHERE id=" + id; }'
        good_cs = (
            'public void Get(string id) { var cmd = new SqlCommand("SELECT * FROM u WHERE id=@id"); '
            'cmd.Parameters.AddWithValue("@id", id); }'
        )
        res_cs_ok = evaluate_patch("CWE-89", good_cs, original_code=orig_cs, lang="csharp")
        self.assertEqual(res_cs_ok.patch_status, "ready_for_review")

        bad_cs = 'public void Get(string id) { var q = "SELECT * FROM u WHERE id=" + id.Trim(); }'
        res_cs_bad = evaluate_patch("CWE-89", bad_cs, original_code=orig_cs, lang="csharp")
        self.assertEqual(res_cs_bad.patch_status, "manual_review")
        self.assertIn("missing_parameterized_query_in_patch", res_cs_bad.reasons)

        # Weak hash in JS blocked, bcrypt allowed
        weak_js = "function hashPwd(p) { return crypto.createHash('md5').update(p).digest('hex'); }"
        res_js_weak = evaluate_patch("CWE-328", weak_js, original_code="function hashPwd(p) { return p; }", lang="javascript")
        self.assertEqual(res_js_weak.patch_status, "manual_review")
        self.assertIn("weak_or_unsalted_hash_in_patch", res_js_weak.reasons)

        good_go = "func HashPwd(p []byte) ([]byte, error) { return bcrypt.GenerateFromPassword(p, 12) }"
        res_go_ok = evaluate_patch("CWE-328", good_go, original_code="func HashPwd(p []byte) []byte { return p }", lang="go")
        self.assertEqual(res_go_ok.patch_status, "ready_for_review")

        # Comment-only patch in Java detected as noop_patch
        orig_java = "public int run(int x) { return x + 1; }"
        comment_java = "public int run(int x) {\n  // TODO sanitize\n  return x + 1;\n}"
        self.assertTrue(is_noop_patch(orig_java, comment_java, lang="java"))

    def test_multilang_prompt_and_runner_end_to_end(self) -> None:
        prompt = build_audit_prompt("func A() {}", language="go")
        self.assertIn("Audita el siguiente fragmento en go:", prompt)
        self.assertIn("```go\nfunc A() {}\n```", prompt)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
            (root / "api.ts").write_text("export function ping(): string { return 'pong'; }\n", encoding="utf-8")
            (root / "Svc.cs").write_text("public class Svc { public int Run() { return 1; } }\n", encoding="utf-8")
            (root / "node_modules").mkdir()
            (root / "node_modules" / "ignored.js").write_text("function skip() {}\n", encoding="utf-8")

            found = iter_source_files(root)
            self.assertEqual({p.name for p in found}, {"app.py", "api.ts", "Svc.cs"})

            with patch("tamizcode_cli.core.runner.OllamaClient.audit_unit") as mock_audit:
                from tamizcode_cli.core.ollama_client import OllamaAuditResult

                mock_audit.return_value = OllamaAuditResult(
                    raw_content="{}",
                    parsed={"is_vulnerable": False},
                    json_valid=True,
                    is_vulnerable=False,
                    category="NONE",
                    severity="None",
                    technical_analysis="ok",
                    plain_explanation="ok",
                    raw_patched_code="",
                    elapsed_s=0.1,
                    tok_per_s=15.0,
                )
                report = run_audit(root, model="tamizcode-v3")

            self.assertEqual(len(report["llm_findings"]), 3)
            self.assertEqual({f["language"] for f in report["llm_findings"]}, {"python", "typescript", "csharp"})
            self.assertTrue(report["metadata"]["tools_available"]["tree_sitter"])


if __name__ == "__main__":
    unittest.main()
