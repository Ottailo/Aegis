---
name: appsec-audit
description: Run static secrets, egress, supply-chain pinning, code hygiene, and SARIF 2.1.0 audits with aegis.py.
---

# AppSec Audit Skill

## Workflow
1. Run `python aegis.py scan <target_dir>` (or `supply-chain-check`, `hygiene-check`) before merging or deploying.
2. Export SARIF 2.1.0 reports for CI integration when needed.
