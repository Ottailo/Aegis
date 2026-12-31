<p align="center">
  <img src="assets/banner.svg" alt="Aegis AppSec Studio Banner" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-2.0.0-ef4444?style=flat-square" alt="Version 2.0.0" />
  <img src="https://img.shields.io/badge/tier-audit--studio-f87171?style=flat-square" alt="Audit Studio" />
  <img src="https://img.shields.io/badge/license-MIT-10b981?style=flat-square" alt="MIT License" />
</p>

# Aegis

**Catch leaked secrets, open Postgres RLS policies, and tainted sinks before the PR merges.**

AI-assisted codebases move fast and break security invariants silently: `USING (true)` policies in Supabase migrations, raw string interpolation in SQL, `eval()`, or unpinned `npx` MCP commands. **Aegis** gives your coding agent a zero-dependency static AppSec studio with evidence-bounded `file:line` findings and SARIF 2.1.0 output.

## Quickstart

```bash
git clone https://github.com/Ottailo/Aegis.git
cd Aegis
python setup/install.py --check
python setup/install.py core
```

## Deterministic Gates (`aegis.py`)

* `scan-secrets`: Flags hardcoded keys, client-exposed env prefixes, and sensitive credential files.
* `rls-audit` / `sql-lint`: Catches missing `ENABLE ROW LEVEL SECURITY`, missing `FORCE ROW LEVEL SECURITY`, and permissive `USING (true)` rules.
* `taint-scan`: Traces source-to-sink SQLi, SSRF, DOM XSS, `eval()`, and `shell=True` injection paths.
* `supply-chain-check` / `hygiene-check`: Flags unpinned `npx`/`MCP` packages, bidi unicode spoofing, and silent `except`/`catch` blocks.

## Works Anywhere

Runs on stdlib Python with zero external runtime dependencies. Clone into `~/Downloads/Aegis` or any CI runner and scan immediately.

## Tests

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```
