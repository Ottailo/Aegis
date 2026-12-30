# Aegis

Static security, taint, egress, and code hygiene CLI for catching real failure modes before code ships.

## What It Does

* `scan-secrets`: Flags hardcoded API keys, private keys, and client-side secret leaks across a codebase.
* `egress-check`: Detects unvalidated SSRF URLs, cloud metadata targets, missing host allowlists, `shell=True` calls, and unauthenticated API routes.
* `taint-scan`: Traces user-controlled inputs to SQL interpolation, `eval`, `exec`, `innerHTML`, `dangerouslySetInnerHTML`, and shell sinks.
* `rls-audit`: Audits PostgreSQL Row-Level Security policies for missing `WITH CHECK` clauses, unscoped storage rules, and unsafe `SECURITY DEFINER` functions.
* `sql-lint`: Checks migrations and queries for unindexed filters, `SELECT *`, and destructive statements.
* `hygiene-check`: Catches unresolved placeholders, em-dashes, bidi Trojan-Source spoofing, and dead stubs.
* `supply-chain-check`: Flags unpinned `npx -y` / `dlx` runners and non-loopback `http://` MCP server URLs (supports `--sarif` export).

## Usage

```bash
python aegis.py scan-secrets ./src --json
python aegis.py egress-check ./src
python aegis.py taint-scan ./src
python aegis.py rls-audit ./supabase/migrations
```

## Tests

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```
