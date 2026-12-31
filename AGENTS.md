# AGENTS.md — Aegis AppSec, Taint & RLS Audit Studio

You are working inside **Aegis**, a static security, egress, taint, RLS/SQL migration, supply-chain pinning, and SARIF 2.1.0 audit studio.

## Golden Rules

1. **Run deterministic gates before shipping.** Scan secrets, taint, RLS policies, and supply-chain pins with `aegis.py`.
2. **Never vendor upstream repositories.** Upstream security references are pinned in `engine.manifest.json`.
3. **Report evidence-bounded findings.** Every finding includes `file:line`, rule ID, and severity.

## Task-to-Tool Routing

| What you need | Primary Tool(s) | Skill |
| --- | --- | --- |
| Secrets, egress, supply-chain & SARIF export | `aegis.py` | `skills/appsec-audit/SKILL.md` |
| Source-to-sink taint & Postgres/Supabase RLS | `aegis.py` | `skills/taint-and-rls/SKILL.md` |
