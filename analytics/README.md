# analytics: k-anonymity transform (WP 4.1)

Turns the Admin stats export (WP 4.4) into an anonymised file for the Campus stats page (WP 4.2).
Standard library only, Python 3.8+.

```
python analytics/k_anonymity.py export.csv --k 5 --out stats_anonymised.csv
python -m unittest discover analytics/tests
```

## What it does

1. **Checks the export.** Columns must be exactly `age, faculty, year, gender, role`. Anything extra
   (an email, an id) makes it refuse the whole file. Admin rows and under-18s are refused too.
   Error messages give the line number, never the value.
2. **Generalises** the quasi-identifiers: age → `18-20` / `21-23` / `24+`, year → `Y1-2` / `Y3-4` /
   `Y5+`, any faculty with fewer than k students → `Other`.
3. **Suppresses** every group still smaller than k.
4. **Prints** rows in, k before, k after generalising, rows and groups suppressed, rows and groups
   out, k after. If no group reaches k it writes nothing: we never lower k just to fill the page.

Quasi-identifiers: age, faculty, year, gender. Sensitive value: **role** (a group where everyone is a
Spiller tells you each of them posts gossip). Post counts are never used, because counting posts per
student would link posts to people (rule A1).

## Limits

- k-anonymity alone does not stop a **homogeneity attack**: if everyone in a group has the same
  role, the role leaks even with k ≥ 5. WP 4.4 adds a check for that here. **l-diversity** (each
  group must hold at least l different roles) is discussed in the report, not built.
- With tens of real students, expect heavy suppression. The printed numbers show that trade-off.

## Files

- `k_anonymity.py`: the transform.
- `tests/fixture_10.csv`: 10 hand-written rows, test input only. Never exported, loaded or shown.
- `tests/test_k_anonymity.py`: unit tests.

The real export and the anonymised output hold or come from real student data, so they are
git-ignored and the export is deleted once the anonymised file is loaded (WP 4.2).
