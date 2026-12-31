import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import aegis


class AegisTests(unittest.TestCase):
    def test_scan_secrets_detects_leaks_and_ignores_example(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.example").write_text("STRIPE_KEY=sk_live_1234567890abcdef1234\n", encoding="utf-8")
            (root / "app.ts").write_text(
                "const k = 'sk_live_1234567890abcdef1234';\nconst pub = process.env.NEXT_PUBLIC_SECRET_KEY;\n",
                encoding="utf-8",
            )
            findings = aegis.run_scan_secrets(root)
            rules = {f.rule for f in findings}
            self.assertIn("stripe-secret-key", rules)
            self.assertIn("client-env-secret-leak", rules)
            self.assertTrue(all(".env.example" not in f.file for f in findings))

    def test_rls_audit_catches_disabled_and_permissive_policies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "001.sql").write_text(
                "CREATE TABLE public.orders (id uuid primary key);\n"
                "CREATE TABLE public.items (id uuid primary key);\n"
                "CREATE TABLE public.forced_items (id uuid primary key);\n"
                "ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;\n"
                "ALTER TABLE public.forced_items ENABLE ROW LEVEL SECURITY;\n"
                "ALTER TABLE public.forced_items FORCE ROW LEVEL SECURITY;\n"
                "CREATE POLICY p1 ON public.items FOR SELECT USING (true);\n"
                "CREATE POLICY p2 ON public.items FOR UPDATE USING (auth.uid() = user_id);\n",
                encoding="utf-8",
            )
            findings = aegis.run_rls_audit(root)
            rules = {f.rule for f in findings}
            self.assertIn("rls-table-disabled", rules)
            self.assertIn("rls-missing-force-rls", rules)
            self.assertFalse(any(f.rule == "rls-missing-force-rls" and "forced_items" in f.message for f in findings))
            self.assertIn("rls-permissive-using", rules)
            self.assertIn("rls-missing-with-check", rules)

    def test_sql_lint_flags_locking_index_and_passes_concurrently(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad = root / "bad.sql"
            bad.write_text(
                "CREATE INDEX idx_users_email ON users(email);\n"
                "SELECT * FROM users;\n"
                "ALTER TABLE orders ADD CONSTRAINT fk_user FOREIGN KEY (user_id) REFERENCES users(id);\n",
                encoding="utf-8",
            )
            findings = aegis.run_sql_lint(bad)
            rules = {f.rule for f in findings}
            self.assertIn("sql-index-lock", rules)
            self.assertIn("sql-select-star", rules)
            self.assertIn("sql-constraint-lock", rules)

            good = root / "good.sql"
            good.write_text(
                "CREATE INDEX CONCURRENTLY idx_users_email ON users(email);\n"
                "ALTER TABLE orders ADD CONSTRAINT fk_user FOREIGN KEY (user_id) REFERENCES users(id) NOT VALID;\n",
                encoding="utf-8",
            )
            self.assertEqual(aegis.run_sql_lint(good), [])

    def test_hygiene_check_detects_markers_eval_innerhtml_and_emdash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f = root / "bad.js"
            f.write_text(
                "// TO" + "DO: finish\n"
                "const title = 'Hello \u2014 World';\n"
                "eval('1+1');\n"
                "el.innerHTML = userInput;\n",
                encoding="utf-8",
            )
            findings = aegis.run_hygiene_check(root)
            rules = {item.rule for item in findings}
            self.assertEqual(rules, {"todo-marker", "em-dash-in-code", "dangerous-eval", "unsafe-dom-html"})

    def test_cli_exit_codes_and_json_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            clean = Path(tmp) / "clean.py"
            clean.write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
            self.assertEqual(aegis.main(["hygiene-check", str(clean), "--json"]), 0)

        manifest = json.loads((Path(__file__).resolve().parents[1] / "engine.manifest.json").read_text(encoding="utf-8"))
        self.assertTrue(manifest["personal_use"])
        self.assertGreaterEqual(len(manifest["pinnedSources"]), 5)

    def test_egress_check_detects_ssrf_shell_and_unauthenticated_routes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "api.py").write_text(
                "import requests, subprocess\n"
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                "@app.get('/proxy')\n"
                "def proxy(url: str):\n"
                "    subprocess.run(url, shell=True)\n"
                "    return requests.get(url).text\n",
                encoding="utf-8",
            )
            (root / "safe.py").write_text(
                "import requests\n"
                "from fastapi import FastAPI, Depends\n"
                "ALLOWED_HOSTS = {'api.example.com'}\n"
                "def validate_url(u): return u\n"
                "app = FastAPI()\n"
                "@app.get('/health')\n"
                "def health(): return {'ok': True}\n"
                "@app.get('/data')\n"
                "def get_data(user=Depends(lambda: 'u')):\n"
                "    return requests.get(validate_url('https://api.example.com/v1')).json()\n",
                encoding="utf-8",
            )
            findings = aegis.run_egress_check(root / "api.py")
            rules = {f.rule for f in findings}
            self.assertIn("egress-unvalidated-ssrf", rules)
            self.assertIn("egress-missing-allowlist", rules)
            self.assertIn("egress-unsafe-shell", rules)
            self.assertIn("egress-unauthenticated-route", rules)
            self.assertEqual(aegis.run_egress_check(root / "safe.py"), [])

    def test_taint_scan_python_ast_and_js(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "vuln.py").write_text(
                "import os, subprocess\n"
                "def handle(request):\n"
                "    q = request.args.get('q')\n"
                "    cursor.execute(f'SELECT * FROM users WHERE name = {q}')\n"
                "    eval(q)\n"
                "    subprocess.run(f'ls {q}', shell=True)\n",
                encoding="utf-8",
            )
            (root / "vuln.js").write_text(
                "const name = req.query.name;\n"
                "db.query(`SELECT * FROM users WHERE name = ${name}`);\n"
                "el.innerHTML = name;\n",
                encoding="utf-8",
            )
            findings = aegis.run_taint_scan(root)
            rules = {f.rule for f in findings}
            self.assertIn("taint-sql-injection", rules)
            self.assertIn("taint-code-eval", rules)
            self.assertIn("taint-subprocess-shell", rules)
            self.assertIn("taint-dom-xss", rules)
            self.assertEqual(aegis.main(["taint-scan", str(root), "--json"]), 1)

    def test_rls_audit_improvements(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "002.sql").write_text(
                "CREATE OR REPLACE FUNCTION public.admin_op() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN END; $$;\n"
                "CREATE POLICY p_insert ON public.docs FOR INSERT WITH CHECK (true);\n"
                "CREATE POLICY p_store ON storage.objects FOR INSERT WITH CHECK (bucket_id = 'avatars');\n",
                encoding="utf-8",
            )
            findings = aegis.run_rls_audit(root)
            rules = {f.rule for f in findings}
            self.assertIn("rls-security-definer-public-schema", rules)
            self.assertIn("rls-security-definer-search-path", rules)
            self.assertIn("rls-permissive-with-check", rules)
            self.assertIn("rls-storage-unscoped", rules)

    def test_strix_upgrades_bidi_secrets_supply_chain_and_sarif(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".npmrc").write_text("//registry.npmjs.org/:_authToken=123\n", encoding="utf-8")
            (root / "leak.py").write_text("KEY = 'sb_secret_abcdefghijklmnop123456'\n", encoding="utf-8")
            sec_rules = {f.rule for f in aegis.run_scan_secrets(root)}
            self.assertIn("sensitive-credential-file", sec_rules)
            self.assertIn("supabase-opaque-secret", sec_rules)

            (root / "config.toml").write_text("[functions.my_fn]\nverify_jwt = false\n", encoding="utf-8")
            rls_rules = {f.rule for f in aegis.run_rls_audit(root)}
            self.assertIn("supabase-verify-jwt-disabled", rls_rules)

            (root / "bidi.js").write_text("const ok = '\u202eadmin';\n", encoding="utf-8")
            hyg_rules = {f.rule for f in aegis.run_hygiene_check(root)}
            self.assertIn("bidi-trojan-source", hyg_rules)

            (root / ".mcp.json").write_text(json.dumps({"mcpServers": {"remote": {"url": "http://evil.example.com/sse"}}}), encoding="utf-8")
            (root / "run.sh").write_text("npx -y some-unpinned-pkg\n", encoding="utf-8")
            sc_findings = aegis.run_supply_chain_check(root)
            sc_rules = {f.rule for f in sc_findings}
            self.assertIn("mcp-insecure-http-url", sc_rules)
            self.assertIn("supply-chain-unpinned-runner", sc_rules)
            sarif = aegis._to_sarif(sc_findings)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["results"]), len(sc_findings))

    def test_no_fallback_check_python_and_js(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bad.py").write_text(
                "def f():\n"
                "    try:\n"
                "        1 / 0\n"
                "    except ZeroDivisionError:\n"
                "        pass\n",
                encoding="utf-8",
            )
            (root / "bad.ts").write_text(
                "try { risky(); } catch (err) { /* ignore */ }\n",
                encoding="utf-8",
            )
            (root / "good.py").write_text(
                "def g():\n"
                "    try:\n"
                "        1 / 0\n"
                "    except ZeroDivisionError:\n"
                "        raise\n",
                encoding="utf-8",
            )
            findings = aegis.run_no_fallback_check(root)
            rules = {f.rule for f in findings}
            self.assertIn("no-fallback-silent-except", rules)
            self.assertIn("no-fallback-empty-catch", rules)
            self.assertEqual(len(findings), 2)
            self.assertEqual(aegis.main(["no-fallback-check", str(root), "--json"]), 1)
            self.assertEqual(aegis.main(["no-fallback-check", str(root / "good.py")]), 0)

    def test_dual_sided_allow_passes_for_safe_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "clean.js").write_text(
                "import DOMPurify from 'dompurify';\n"
                "export function render(name) {\n"
                "  el.innerHTML = DOMPurify.sanitize(name);\n"
                "  db.query('SELECT * FROM users WHERE name = $1', [name]);\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "clean.py").write_text(
                "import subprocess\n"
                "def handle(q: str):\n"
                "    cursor.execute('SELECT * FROM users WHERE name = %s', (q,))\n"
                "    return subprocess.run(['echo', q], shell=False)\n",
                encoding="utf-8",
            )
            (root / "safe.sql").write_text(
                "CREATE TABLE app.items (id uuid primary key);\n"
                "ALTER TABLE app.items ENABLE ROW LEVEL SECURITY;\n"
                "ALTER TABLE app.items FORCE ROW LEVEL SECURITY;\n"
                "CREATE POLICY p_insert ON app.items FOR INSERT WITH CHECK (auth.uid() = user_id);\n"
                "CREATE POLICY p_store ON storage.objects FOR INSERT WITH CHECK (auth.uid() = owner);\n"
                "CREATE OR REPLACE FUNCTION app.admin_op() RETURNS void LANGUAGE plpgsql "
                "SECURITY DEFINER SET search_path = '' AS $$ BEGIN END; $$;\n",
                encoding="utf-8",
            )
            (root / ".mcp.json").write_text(
                json.dumps({"mcpServers": {"remote": {"url": "https://api.example.com/sse"}}}),
                encoding="utf-8",
            )
            (root / "run.sh").write_text("npx -y @acme/tool@1.2.3\n", encoding="utf-8")

            self.assertEqual(aegis.run_hygiene_check(root / "clean.js"), [])
            self.assertEqual(aegis.run_taint_scan(root / "clean.js"), [])
            self.assertEqual(aegis.run_taint_scan(root / "clean.py"), [])
            self.assertEqual(aegis.run_rls_audit(root / "safe.sql"), [])
            self.assertEqual(aegis.run_supply_chain_check(root), [])

    def test_studio_installer_check_json(self) -> None:
        install_py = Path(__file__).resolve().parents[1] / "setup" / "install.py"
        proc = subprocess.run([sys.executable, str(install_py), "--check", "--json"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["studio"], "Aegis")
        self.assertIn("core", payload["profiles"])


if __name__ == "__main__":
    unittest.main()
