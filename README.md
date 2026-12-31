# Aegis

Deterministic AppSec, taint, egress, supply-chain pinning, PostgreSQL/Supabase RLS, and SARIF 2.1.0 audit studio (`aegis.py`).

## Quickstart

```bash
python setup/install.py --check
python setup/install.py core
```

## Tests

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```
