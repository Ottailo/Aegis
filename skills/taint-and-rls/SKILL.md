---
name: taint-and-rls
description: Trace SQLi/SSRF/XSS/shell taint flows and audit PostgreSQL/Supabase RLS policies with aegis.py.
---

# Taint & RLS Skill

## Workflow
1. Run `python aegis.py taint-scan <target_dir>` across backend routes and handlers.
2. Run `python aegis.py rls-audit <migrations_dir>` to verify `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`, and non-permissive policies.
