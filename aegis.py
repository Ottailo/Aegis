#!/usr/bin/env python3
"""Aegis CLI: deterministic security, RLS, SQL migration, and hygiene gate."""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

SKIP_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".next",
    ".turbo",
    "coverage",
    "vendor",
    ".openbot-build",
}

BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2",
    ".ttf", ".eot", ".pdf", ".zip", ".tar", ".gz", ".exe", ".dll", ".so",
    ".dylib", ".pyc", ".mp4", ".mp3", ".wav", ".sqlite", ".db",
}

CODE_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".html"}

SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("critical", "stripe-secret-key", re.compile(r"\b[sr]k_(live|test)_[0-9a-zA-Z]{16,}\b")),
    ("critical", "aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("critical", "github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("critical", "gitlab-token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("critical", "slack-token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("critical", "supabase-opaque-secret", re.compile(r"\bsb_secret_[A-Za-z0-9_-]{20,}\b")),
    ("high", "google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("critical", "private-key-block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("critical", "db-url-credentials", re.compile(r"\b(?:postgres|postgresql|mysql|mongodb|redis)://[^:\s'\"]+:[^@\s'\"]+@[^\s'\"]+")),
    ("high", "client-env-secret-leak", re.compile(r"\b(?:NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_)[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|TOKEN)[A-Z0-9_]*\b")),
    ("high", "hardcoded-secret-assign", re.compile(r"""\b(?:API_SECRET|SECRET_KEY|SERVICE_ROLE_KEY|JWT_SECRET|PRIVATE_KEY|STRIPE_SECRET_KEY)\b\s*[:=]\s*['"][^'"\s${}]{10,}['"]""")),
]

PLACEHOLDER_HINTS = ("example", "placeholder", "changeme", "your_", "dummy", "user:password@", "username:password@", "localhost")

# Build marker tokens dynamically so Aegis does not self-flag on its own source.
_TODO_WORD = "TO" + "DO"
_FIXME_WORD = "FIX" + "ME"
_PLACEHOLDER_WORD = "PLACE" + "HOLDER"
_EM_DASH = "\u2014"

SENSITIVE_FILENAMES = {".npmrc", ".pypirc", ".netrc", ".git-credentials", "service-account.json"}
SENSITIVE_FILE_EXTS = {".p12", ".pfx", ".jks"}

HYGIENE_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("medium", "todo-marker", re.compile(rf"\b(?:{_TODO_WORD}|{_FIXME_WORD}|{_PLACEHOLDER_WORD})\b")),
    ("low", "em-dash-in-code", re.compile(_EM_DASH)),
    ("high", "dangerous-eval", re.compile(r"\b(?:eval|exec)\s*\(|new\s+Function\s*\(")),
    ("high", "unsafe-dom-html", re.compile(r"\.innerHTML\s*=|dangerouslySetInnerHTML")),
    ("critical", "bidi-trojan-source", re.compile(r"[\u202a-\u202e\u2066-\u2069\u200b-\u200f\u2060-\u2065]")),
]


@dataclass
class Finding:
    rule: str
    severity: str
    file: str
    line: int
    message: str


def iter_files(target: Path, exts: set[str] | None = None) -> Iterable[Path]:
    if target.is_file():
        yield target
        return
    if not target.exists():
        return
    for root, dirnames, filenames in os.walk(target):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS
            and not d.startswith(("dist-", ".venv", "venv"))
            and d != "site-packages"
        )
        root_path = Path(root)
        for name in sorted(filenames):
            if name.endswith((".min.js", ".min.css")):
                continue
            item = root_path / name
            if item.suffix.lower() in BINARY_EXTS:
                continue
            if exts is not None and item.suffix.lower() not in exts:
                continue
            yield item


def _read_lines(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


def _is_example_env(path: Path) -> bool:
    name = path.name.lower()
    return name.endswith((".example", ".sample", ".template"))


def run_scan_secrets(target: Path) -> list[Finding]:
    findings: list[Finding] = []
    for file_path in iter_files(target):
        if _is_example_env(file_path):
            continue
        if file_path.name.lower() in SENSITIVE_FILENAMES or file_path.suffix.lower() in SENSITIVE_FILE_EXTS:
            findings.append(
                Finding(
                    rule="sensitive-credential-file",
                    severity="high",
                    file=str(file_path),
                    line=1,
                    message=f"Sensitive credential/keystore file present ({file_path.name})",
                )
            )
            continue
        for lineno, line in enumerate(_read_lines(file_path), start=1):
            lower = line.lower()
            if "aegis:ignore" in lower:
                continue
            for severity, rule, pattern in SECRET_PATTERNS:
                match = pattern.search(line)
                if not match:
                    continue
                snippet = match.group(0).lower()
                if rule in ("db-url-credentials", "hardcoded-secret-assign") and any(h in snippet for h in PLACEHOLDER_HINTS):
                    continue
                findings.append(
                    Finding(
                        rule=rule,
                        severity=severity,
                        file=str(file_path),
                        line=lineno,
                        message=f"Potential secret pattern matched ({rule})",
                    )
                )
    return findings


def run_rls_audit(target: Path) -> list[Finding]:
    findings: list[Finding] = []
    created_tables: list[tuple[str, str, int]] = []
    rls_enabled_tables: set[str] = set()
    rls_forced_tables: set[str] = set()

    create_re = re.compile(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:[a-zA-Z_][a-zA-Z0-9_]*\.)?([a-zA-Z_][a-zA-Z0-9_]*)", re.IGNORECASE)
    enable_re = re.compile(r"ALTER\s+TABLE\s+(?:[a-zA-Z_][a-zA-Z0-9_]*\.)?([a-zA-Z_][a-zA-Z0-9_]*)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY", re.IGNORECASE)
    force_re = re.compile(r"ALTER\s+TABLE\s+(?:[a-zA-Z_][a-zA-Z0-9_]*\.)?([a-zA-Z_][a-zA-Z0-9_]*)\s+FORCE\s+ROW\s+LEVEL\s+SECURITY", re.IGNORECASE)
    permissive_re = re.compile(r"USING\s*\(\s*(?:true|auth\.uid\(\)\s+IS\s+NOT\s+NULL)\s*\)", re.IGNORECASE)
    policy_start_re = re.compile(r"CREATE\s+POLICY\b", re.IGNORECASE)
    write_policy_re = re.compile(r"\bFOR\s+(?:INSERT|UPDATE)\b", re.IGNORECASE)
    sec_definer_re = re.compile(r"\bSECURITY\s+DEFINER\b", re.IGNORECASE)

    for file_path in iter_files(target, {".sql"}):
        lines = _read_lines(file_path)
        full_text = "\n".join(lines)
        for m in enable_re.finditer(full_text):
            rls_enabled_tables.add(m.group(1).lower())
        for m in force_re.finditer(full_text):
            rls_forced_tables.add(m.group(1).lower())

        for lineno, line in enumerate(lines, start=1):
            for m in create_re.finditer(line):
                created_tables.append((m.group(1).lower(), str(file_path), lineno))
            if permissive_re.search(line):
                findings.append(
                    Finding(
                        rule="rls-permissive-using",
                        severity="critical",
                        file=str(file_path),
                        line=lineno,
                        message="Permissive RLS USING(true) or USING(auth.uid() IS NOT NULL) exposes all rows",
                    )
                )

        # Check multi-line CREATE POLICY blocks for missing WITH CHECK on INSERT/UPDATE
        for match in policy_start_re.finditer(full_text):
            stmt_end = full_text.find(";", match.start())
            stmt = full_text[match.start(): stmt_end if stmt_end != -1 else len(full_text)]
            lineno = full_text[:match.start()].count("\n") + 1
            if write_policy_re.search(stmt) and "WITH CHECK" not in stmt.upper():
                findings.append(
                    Finding(
                        rule="rls-missing-with-check",
                        severity="high",
                        file=str(file_path),
                        line=lineno,
                        message="INSERT/UPDATE RLS policy is missing WITH CHECK clause",
                    )
                )
            if re.search(r"WITH\s+CHECK\s*\(\s*true\s*\)", stmt, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule="rls-permissive-with-check",
                        severity="critical",
                        file=str(file_path),
                        line=lineno,
                        message="Permissive RLS WITH CHECK(true) allows arbitrary writes",
                    )
                )
            if re.search(r"\bON\s+storage\.objects\b", stmt, re.IGNORECASE):
                if "auth.uid()" not in stmt.lower() and "storage.foldername" not in stmt.lower():
                    findings.append(
                        Finding(
                            rule="rls-storage-unscoped",
                            severity="high",
                            file=str(file_path),
                            line=lineno,
                            message="storage.objects policy lacks auth.uid() or storage.foldername scoping",
                        )
                    )

        for match in sec_definer_re.finditer(full_text):
            lineno = full_text[:match.start()].count("\n") + 1
            window = full_text[match.start(): match.start() + 300].upper()
            if "SEARCH_PATH" not in window:
                findings.append(
                    Finding(
                        rule="rls-security-definer-search-path",
                        severity="high",
                        file=str(file_path),
                        line=lineno,
                        message="SECURITY DEFINER function without explicit SET search_path",
                    )
                )
            prefix = full_text[max(0, match.start() - 250): match.start()].lower()
            if "create or replace function public." in prefix or "create function public." in prefix:
                findings.append(
                    Finding(
                        rule="rls-security-definer-public-schema",
                        severity="high",
                        file=str(file_path),
                        line=lineno,
                        message="SECURITY DEFINER function in public schema is exposed via PostgREST; move to private schema",
                    )
                )

    for table_name, fpath, lineno in created_tables:
        if table_name not in rls_enabled_tables:
            findings.append(
                Finding(
                    rule="rls-table-disabled",
                    severity="critical",
                    file=fpath,
                    line=lineno,
                    message=f"Table '{table_name}' created without ENABLE ROW LEVEL SECURITY",
                )
            )
        elif table_name not in rls_forced_tables:
            findings.append(
                Finding(
                    rule="rls-missing-force-rls",
                    severity="medium",
                    file=fpath,
                    line=lineno,
                    message=f"Table '{table_name}' enables RLS without FORCE ROW LEVEL SECURITY",
                )
            )

    for cfg_path in iter_files(target, {".toml"}):
        if cfg_path.name.lower() == "config.toml":
            for lineno, line in enumerate(_read_lines(cfg_path), start=1):
                if re.search(r"\bverify_jwt\s*=\s*false\b", line, re.IGNORECASE):
                    findings.append(
                        Finding(
                            rule="supabase-verify-jwt-disabled",
                            severity="high",
                            file=str(cfg_path),
                            line=lineno,
                            message="Supabase Edge Function has verify_jwt = false",
                        )
                    )
    return findings


def run_sql_lint(target: Path) -> list[Finding]:
    findings: list[Finding] = []
    index_re = re.compile(r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+(?!CONCURRENTLY\b)", re.IGNORECASE)
    drop_re = re.compile(r"\bDROP\s+(?:TABLE|COLUMN)\b", re.IGNORECASE)
    select_star_re = re.compile(r"\bSELECT\s+\*\s+FROM\b", re.IGNORECASE)
    deep_offset_re = re.compile(r"\bOFFSET\s+\d{3,}\b", re.IGNORECASE)
    fk_check_re = re.compile(r"\bADD\s+CONSTRAINT\b.*\b(?:FOREIGN\s+KEY|CHECK)\b", re.IGNORECASE)

    for file_path in iter_files(target, {".sql"}):
        for lineno, line in enumerate(_read_lines(file_path), start=1):
            lower = line.lower()
            if "aegis:allow" in lower:
                continue
            if index_re.search(line):
                findings.append(Finding("sql-index-lock", "high", str(file_path), lineno, "Use CREATE INDEX CONCURRENTLY to avoid table locks"))
            if drop_re.search(line):
                findings.append(Finding("sql-destructive-drop", "medium", str(file_path), lineno, "Destructive DROP TABLE/COLUMN requires expand-contract verification"))
            if select_star_re.search(line):
                findings.append(Finding("sql-select-star", "low", str(file_path), lineno, "Avoid SELECT * in production queries"))
            if deep_offset_re.search(line):
                findings.append(Finding("sql-deep-offset", "medium", str(file_path), lineno, "Deep OFFSET pagination degrades performance; use keyset/cursor pagination"))
            if fk_check_re.search(line) and "NOT VALID" not in line.upper():
                findings.append(Finding("sql-constraint-lock", "high", str(file_path), lineno, "Add constraint with NOT VALID then VALIDATE CONSTRAINT"))
    return findings


def run_hygiene_check(target: Path) -> list[Finding]:
    findings = run_scan_secrets(target)
    for file_path in iter_files(target, CODE_EXTS):
        lines = _read_lines(file_path)
        full_text = "\n".join(lines)
        has_dompurify = "dompurify" in full_text.lower()
        for lineno, line in enumerate(lines, start=1):
            if "aegis:ignore" in line.lower():
                continue
            for severity, rule, pattern in HYGIENE_PATTERNS:
                if pattern.search(line):
                    if rule == "unsafe-dom-html" and has_dompurify:
                        continue
                    findings.append(
                        Finding(
                            rule=rule,
                            severity=severity,
                            file=str(file_path),
                            line=lineno,
                            message=f"Code hygiene violation ({rule})",
                        )
                    )
    return findings


def _is_silent_python_handler(handler: ast.ExceptHandler) -> bool:
    """Return True if an except handler silently swallows errors without raising or logging."""
    if not handler.body:
        return True
    if len(handler.body) == 1:
        stmt = handler.body[0]
        if isinstance(stmt, ast.Pass):
            return True
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is ...:
            return True
    return False


def _find_empty_js_catches(text: str) -> list[int]:
    """Return 1-based line numbers of JS/TS catch blocks whose body has only whitespace/comments."""
    catch_open_re = re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*\{")
    lines: list[int] = []
    n = len(text)
    for m in catch_open_re.finditer(text):
        i = m.end()
        while i < n:
            ch = text[i]
            if ch.isspace():
                i += 1
            elif text.startswith("//", i):
                nl = text.find("\n", i)
                i = n if nl == -1 else nl + 1
            elif text.startswith("/*", i):
                end_c = text.find("*/", i + 2)
                if end_c == -1:
                    break
                i = end_c + 2
            elif ch == "}":
                lines.append(text[: m.start()].count("\n") + 1)
                break
            else:
                break
    return lines


def run_no_fallback_check(target: Path) -> list[Finding]:
    """Flag silent exception-swallowing and empty catch fallbacks across Python and JS/TS."""
    findings: list[Finding] = []

    for file_path in iter_files(target, {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}):
        text = "\n".join(_read_lines(file_path))
        lines = text.splitlines()
        if file_path.suffix == ".py":
            try:
                tree = ast.parse(text, filename=str(file_path))
            except SyntaxError:
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.ExceptHandler) and _is_silent_python_handler(node):
                    line_txt = lines[node.lineno - 1] if 0 < node.lineno <= len(lines) else ""
                    if "aegis:ignore" in line_txt.lower():
                        continue
                    findings.append(
                        Finding(
                            rule="no-fallback-silent-except",
                            severity="high",
                            file=str(file_path),
                            line=node.lineno,
                            message="Silent except handler swallows errors instead of throwing/handling explicitly",
                        )
                    )
        else:
            for lineno in _find_empty_js_catches(text):
                line_txt = lines[lineno - 1] if 0 < lineno <= len(lines) else ""
                if "aegis:ignore" in line_txt.lower():
                    continue
                findings.append(
                    Finding(
                        rule="no-fallback-empty-catch",
                        severity="high",
                        file=str(file_path),
                        line=lineno,
                        message="Empty catch block silently swallows errors instead of throwing/handling explicitly",
                    )
                )
    return findings


def run_egress_check(target: Path) -> list[Finding]:
    """Static check for SSRF URLs, missing outbound allowlists, unsafe shell/exec, and unauthenticated routes."""
    findings: list[Finding] = []
    http_call_re = re.compile(
        r"\b(?:requests\.(?:get|post|put|delete|patch|request)|"
        r"httpx\.(?:get|post|put|delete|request)|"
        r"urllib\.request\.urlopen|"
        r"fetch|axios\.(?:get|post|put|delete|request))\s*\(([^)\n]+)"
    )
    static_url_re = re.compile(r"""^\s*['"]https?://[^'"${}]+['"]\s*(?:,|$)""")
    metadata_re = re.compile(r"169\.254\.169\.254|metadata\.google\.internal")
    obfuscated_url_re = re.compile(r"https?://(?:0x[0-9a-fA-F]+|[^/\s'\"]+:[^/\s'\"]+@)")
    allowlist_hint_re = re.compile(
        r"\b(?:allowlist|whitelist|allowed_hosts|allowed_domains|validate_url|is_allowed_host|ipaddress|ssrf)\b",
        re.IGNORECASE,
    )
    unsafe_shell_re = re.compile(
        r"subprocess\.(?:run|Popen|call|check_output|check_call)\([^)]*shell\s*=\s*True|"
        r"\bos\.(?:system|popen)\s*\(|"
        r"\bchild_process\.(?:exec|execSync)\s*\("
    )
    fastapi_route_re = re.compile(r"@(?:app|router)\.(get|post|put|delete|patch)\s*\(\s*['\"]([^'\"]+)['\"]")
    express_route_re = re.compile(r"\b(?:app|router)\.(get|post|put|delete|patch)\s*\(\s*['\"]([^'\"]+)['\"]\s*,([^\n;]+)")
    public_route_re = re.compile(r"^/(?:healthz?|ready|live|metrics|login|auth|signin|signup|public|docs|openapi\.json)\b", re.IGNORECASE)
    auth_hint_re = re.compile(
        r"\b(?:Depends|auth|require_?auth|verify_?token|authenticate|current_user|get_current_user|jwt|api_key|guard|protect|session)\b",
        re.IGNORECASE,
    )

    for file_path in iter_files(target, CODE_EXTS):
        lines = _read_lines(file_path)
        full_text = "\n".join(lines)
        has_allowlist = bool(allowlist_hint_re.search(full_text))
        dynamic_egress_lines: list[int] = []

        for lineno, line in enumerate(lines, start=1):
            if "aegis:ignore" in line.lower():
                continue

            if metadata_re.search(line):
                findings.append(
                    Finding("egress-cloud-metadata", "critical", str(file_path), lineno, "Cloud metadata endpoint reference (SSRF target)")
                )
            if obfuscated_url_re.search(line):
                findings.append(
                    Finding("egress-obfuscated-or-cred-url", "high", str(file_path), lineno, "Obfuscated hex IP or embedded credentials in URL")
                )

            http_match = http_call_re.search(line)
            if http_match:
                arg_text = http_match.group(1).strip()
                if not static_url_re.match(arg_text):
                    dynamic_egress_lines.append(lineno)
                    if not has_allowlist:
                        findings.append(
                            Finding(
                                "egress-unvalidated-ssrf",
                                "high",
                                str(file_path),
                                lineno,
                                "Dynamic outbound HTTP URL without host allowlist or URL validation",
                            )
                        )

            if unsafe_shell_re.search(line):
                findings.append(
                    Finding(
                        "egress-unsafe-shell",
                        "critical",
                        str(file_path),
                        lineno,
                        "Unsafe shell execution (shell=True, os.system/popen, or child_process.exec)",
                    )
                )

            fastapi_match = fastapi_route_re.search(line)
            if fastapi_match:
                route_path = fastapi_match.group(2)
                if not public_route_re.match(route_path):
                    window = "\n".join(lines[lineno - 1: min(len(lines), lineno + 5)])
                    if not auth_hint_re.search(window):
                        findings.append(
                            Finding(
                                "egress-unauthenticated-route",
                                "high",
                                str(file_path),
                                lineno,
                                f"FastAPI route '{route_path}' lacks authentication dependency",
                            )
                        )

            express_match = express_route_re.search(line)
            if express_match:
                route_path = express_match.group(2)
                rest = express_match.group(3)
                if not public_route_re.match(route_path) and not auth_hint_re.search(rest):
                    findings.append(
                        Finding(
                            "egress-unauthenticated-route",
                            "high",
                            str(file_path),
                            lineno,
                            f"Express route '{route_path}' lacks auth middleware",
                        )
                    )

        if dynamic_egress_lines and not has_allowlist:
            findings.append(
                Finding(
                    "egress-missing-allowlist",
                    "medium",
                    str(file_path),
                    dynamic_egress_lines[0],
                    "Outbound HTTP client calls present without an explicit host/domain allowlist",
                )
            )
    return findings


_PY_SOURCE_ATTRS = {"args", "form", "json", "data", "values", "headers", "cookies", "query_params", "path_params", "environ", "argv"}
_PY_SOURCE_NAMES = {"request", "req", "input"}


def _py_expr_has_source(node: ast.AST, tainted: set[str]) -> bool:
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and (child.id in tainted or child.id in _PY_SOURCE_NAMES):
            return True
        if isinstance(child, ast.Attribute) and child.attr in _PY_SOURCE_ATTRS:
            return True
        if isinstance(child, ast.Call) and isinstance(child.func, ast.Name) and child.func.id == "input":
            return True
    return False


def _py_expr_is_interpolated(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


def _scan_python_taint(file_path: Path, text: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        tree = ast.parse(text, filename=str(file_path))
    except SyntaxError:
        return findings

    tainted: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            if any(
                isinstance(dec, ast.Call)
                and isinstance(dec.func, ast.Attribute)
                and dec.func.attr in {"get", "post", "put", "delete", "patch", "route"}
                for dec in node.decorator_list
            ):
                for arg in node.args.args:
                    if arg.arg not in {"self", "cls", "db", "session", "current_user"}:
                        tainted.add(arg.arg)
        elif isinstance(node, ast.Assign):
            if _py_expr_has_source(node.value, tainted):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        tainted.add(target.id)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        lineno = getattr(node, "lineno", 1)
        func = node.func
        func_name = func.id if isinstance(func, ast.Name) else (func.attr if isinstance(func, ast.Attribute) else "")
        obj_name = func.value.id if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) else ""

        if func_name == "execute" and node.args:
            sql_arg = node.args[0]
            if _py_expr_is_interpolated(sql_arg) or _py_expr_has_source(sql_arg, tainted):
                findings.append(Finding("taint-sql-injection", "critical", str(file_path), lineno, "Tainted or interpolated SQL passed to execute()"))

        elif func_name in {"eval", "exec"} and node.args:
            if _py_expr_has_source(node.args[0], tainted) or _py_expr_is_interpolated(node.args[0]):
                findings.append(Finding("taint-code-eval", "critical", str(file_path), lineno, f"Tainted input reaches {func_name}()"))

        elif obj_name == "subprocess" and func_name in {"run", "Popen", "call", "check_output", "check_call"}:
            has_shell = any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in node.keywords)
            if has_shell and node.args and (_py_expr_has_source(node.args[0], tainted) or _py_expr_is_interpolated(node.args[0])):
                findings.append(Finding("taint-subprocess-shell", "critical", str(file_path), lineno, "Tainted/interpolated command in subprocess(..., shell=True)"))

        elif obj_name == "os" and func_name in {"system", "popen"} and node.args:
            if _py_expr_has_source(node.args[0], tainted) or _py_expr_is_interpolated(node.args[0]):
                findings.append(Finding("taint-subprocess-shell", "critical", str(file_path), lineno, f"Tainted/interpolated command in os.{func_name}()"))

    return findings


def _scan_js_taint(file_path: Path, lines: list[str], full_text: str) -> list[Finding]:
    findings: list[Finding] = []
    has_dompurify = "dompurify" in full_text.lower()
    js_source_re = re.compile(r"\b(?:req\.(?:query|body|params|headers)|request\.(?:json|query)|location\.search|searchParams\.get)\b")
    assign_re = re.compile(r"\b(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(.+)")
    tainted_vars: set[str] = set()

    for lineno, line in enumerate(lines, start=1):
        if "aegis:ignore" in line.lower():
            continue
        m = assign_re.search(line)
        if m and (js_source_re.search(m.group(2)) or any(v in m.group(2) for v in tainted_vars)):
            tainted_vars.add(m.group(1))

        taint_hit = bool(js_source_re.search(line)) or any(re.search(rf"\b{re.escape(v)}\b", line) for v in tainted_vars)

        if re.search(r"\.(?:query|raw)\s*\(", line) and (re.search(r"`[^`]*\$\{", line) or "+" in line) and taint_hit:
            findings.append(Finding("taint-sql-injection", "critical", str(file_path), lineno, "Tainted SQL interpolation in query()/raw()"))
        elif re.search(r"\b(?:SELECT|INSERT|UPDATE|DELETE)\b", line, re.IGNORECASE) and re.search(r"\$\{", line) and taint_hit:
            findings.append(Finding("taint-sql-injection", "critical", str(file_path), lineno, "Tainted SQL template interpolation"))

        if re.search(r"\b(?:eval|Function)\s*\(", line) and taint_hit:
            findings.append(Finding("taint-code-eval", "critical", str(file_path), lineno, "Tainted input reaches eval/Function"))

        if re.search(r"\.innerHTML\s*=|dangerouslySetInnerHTML", line) and not has_dompurify and taint_hit:
            findings.append(Finding("taint-dom-xss", "high", str(file_path), lineno, "Tainted input reaches innerHTML/dangerouslySetInnerHTML without DOMPurify"))

        if re.search(r"\b(?:exec|execSync)\s*\(", line) and (taint_hit or re.search(r"`[^`]*\$\{", line)):
            findings.append(Finding("taint-subprocess-shell", "critical", str(file_path), lineno, "Tainted/interpolated command in child_process exec/execSync"))

    return findings


def run_taint_scan(target: Path) -> list[Finding]:
    """Source-to-sink taint scan for Python (AST) and JS/TS (dataflow regex)."""
    findings: list[Finding] = []
    for file_path in iter_files(target, {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}):
        lines = _read_lines(file_path)
        full_text = "\n".join(lines)
        if file_path.suffix.lower() == ".py":
            findings.extend(_scan_python_taint(file_path, full_text))
        else:
            findings.extend(_scan_js_taint(file_path, lines, full_text))
    return findings


def run_supply_chain_check(target: Path) -> list[Finding]:
    """Flag unpinned npx/dlx auto-fetch runners and insecure/duplicate MCP server configs."""
    findings: list[Finding] = []
    unpinned_npx_re = re.compile(r"\b(?:npx\s+-y|bunx|pnpm\s+dlx|yarn\s+dlx|deno\s+run\s+npm:)\s+(@?[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)?)(?=$|[\s\"'`;|&])")

    for file_path in iter_files(target, {".json", ".sh", ".ps1", ".yml", ".yaml", ".mjs", ".js", ".ts", ".py"}):
        lines = _read_lines(file_path)
        for lineno, line in enumerate(lines, start=1):
            if "aegis:ignore" in line.lower():
                continue
            m = unpinned_npx_re.search(line)
            if m:
                pkg = m.group(1)
                if "@" not in pkg.lstrip("@"):
                    findings.append(
                        Finding("supply-chain-unpinned-runner", "high", str(file_path), lineno, f"Unpinned auto-fetch runner for '{pkg}'; pin exact @version")
                    )

        if file_path.name.lower() in {".mcp.json", "mcp-servers.json"}:
            try:
                data = json.loads("\n".join(lines))
            except json.JSONDecodeError:
                continue
            servers = data.get("mcpServers") if isinstance(data, dict) else None
            if isinstance(servers, dict):
                for sname, cfg in servers.items():
                    if not isinstance(cfg, dict):
                        continue
                    url = str(cfg.get("url", ""))
                    if url.startswith("http://") and not url.startswith(("http://127.0.0.1", "http://localhost")):
                        findings.append(
                            Finding("mcp-insecure-http-url", "high", str(file_path), 1, f"MCP server '{sname}' uses non-loopback http:// URL")
                        )
    return findings


def _to_sarif(findings: list[Finding]) -> dict:
    level_map = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "Aegis", "version": "1.0.0"}},
            "results": [
                {
                    "ruleId": f.rule,
                    "level": level_map.get(f.severity, "warning"),
                    "message": {"text": f.message},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": Path(f.file).as_posix()},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }],
                }
                for f in findings
            ],
        }],
    }


def _emit(findings: list[Finding], as_json: bool, as_sarif: bool = False) -> int:
    if as_sarif:
        print(json.dumps(_to_sarif(findings), indent=2))
    elif as_json:
        print(json.dumps({"passed": len(findings) == 0, "count": len(findings), "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        if not findings:
            print("PASS: 0 findings")
        else:
            for f in findings:
                print(f"[{f.severity.upper()}] {f.file}:{f.line} ({f.rule}) {f.message}")
            print(f"FAIL: {len(findings)} finding(s)")
    return 0 if not findings else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aegis", description="Aegis security, RLS, SQL, and hygiene CLI")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, help_text in [
        ("scan-secrets", "Scan files for hardcoded secrets and client-env leaks"),
        ("rls-audit", "Audit SQL migrations for missing RLS or unsafe policies"),
        ("sql-lint", "Lint SQL migrations for locking and query hazards"),
        ("hygiene-check", "Check code for placeholders, em-dashes, bidi spoofing, eval, innerHTML, and secrets"),
        ("egress-check", "Check for unvalidated SSRF URLs, missing allowlists, unsafe shell, and unauthenticated routes"),
        ("taint-scan", "Run Python/JS source-to-sink taint analysis for SQLi, eval, XSS, and shell injection"),
        ("supply-chain-check", "Check for unpinned npx/dlx runners and insecure MCP server URLs"),
        ("no-fallback-check", "Flag silent except/catch fallbacks that swallow errors instead of failing hard"),
    ]:
        p = sub.add_parser(name, help=help_text)
        p.add_argument("path", nargs="?", default=".", help="Target file or directory (default: .)")
        p.add_argument("--json", action="store_true", help="Output JSON report")
        p.add_argument("--sarif", action="store_true", help="Output SARIF 2.1.0 JSON report")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    target = Path(args.path)
    if not target.exists():
        print(f"ERROR: path not found: {target}", file=sys.stderr)
        return 2
    dispatch = {
        "scan-secrets": run_scan_secrets,
        "rls-audit": run_rls_audit,
        "sql-lint": run_sql_lint,
        "hygiene-check": run_hygiene_check,
        "egress-check": run_egress_check,
        "taint-scan": run_taint_scan,
        "supply-chain-check": run_supply_chain_check,
        "no-fallback-check": run_no_fallback_check,
    }
    findings = dispatch[args.command](target)
    return _emit(findings, args.json, as_sarif=args.sarif)


if __name__ == "__main__":
    raise SystemExit(main())
