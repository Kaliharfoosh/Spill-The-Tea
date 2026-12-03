"""k-anonymity transform for the Campus stats page (WP 4.1).

Reads the Admin stats export (WP 4.4), generalises the quasi-identifiers, suppresses
every group that still has fewer than k rows, and writes the anonymised file that
scripts/load-stats.js loads (WP 4.2).

Usage:
    python analytics/k_anonymity.py export.csv --k 5 [--out stats_anonymised.csv]

Only the Python standard library is used, so there is nothing extra to install or audit.
"""

import argparse
import csv
import sys
from collections import Counter

# Quasi-identifiers: none of them names anyone alone, but together they can (Sweeney 2002).
QUASI = ("age", "faculty", "year", "gender")
# Sensitive value: knowing someone is a Spiller tells you they post gossip.
SENSITIVE = "role"
ALLOWED_COLUMNS = set(QUASI) | {SENSITIVE}
# Admins are never in the export (WP 4.4), so "admin" is refused, not just ignored.
STUDENT_ROLES = {"sipper", "spiller", "witness", "verifier", "moderator"}


class ExportError(Exception):
    """The input file breaks a privacy rule or has bad values. Nothing is written."""


def read_export(path):
    """Read and check the export. Refuse anything that shouldn't be in it."""
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        columns = set(reader.fieldnames or [])
        # Data minimisation: refuse a file with extra columns (an email, an id...) instead of
        # silently dropping them, so a wrong export is noticed and deleted.
        if columns != ALLOWED_COLUMNS:
            raise ExportError(
                "columns must be exactly " + ", ".join(sorted(ALLOWED_COLUMNS))
                + ". Extra: " + (", ".join(sorted(columns - ALLOWED_COLUMNS)) or "none")
                + ". Missing: " + (", ".join(sorted(ALLOWED_COLUMNS - columns)) or "none")
            )
        rows = []
        # Error messages name the line, never the value: the value is real student data.
        for line, raw in enumerate(reader, start=2):
            try:
                age = int(raw["age"])
                year = int(raw["year"])
            except ValueError:
                raise ExportError(f"line {line}: age and year must be whole numbers") from None
            if age < 18:
                raise ExportError(f"line {line}: under-18s are refused at sign-up and can't be in the export")
            if not 1 <= year <= 7:
                raise ExportError(f"line {line}: year must be between 1 and 7")
            role = raw["role"].strip().lower()
            if role not in STUDENT_ROLES:
                raise ExportError(f"line {line}: role must be a student role (Admins are never exported)")
            rows.append({
                "age": age,
                "faculty": raw["faculty"].strip(),
                "year": year,
                "gender": raw["gender"].strip(),
                "role": role,
            })
    return rows


def group_key(row):
    return tuple(row[q] for q in QUASI)


def k_of(rows):
    """k = size of the smallest group of rows that share all quasi-identifiers."""
    if not rows:
        return 0
    return min(Counter(group_key(r) for r in rows).values())


def age_band(age):
    if age <= 20:
        return "18-20"
    if age <= 23:
        return "21-23"
    return "24+"


def year_band(year):
    if year <= 2:
        return "Y1-2"
    if year <= 4:
        return "Y3-4"
    return "Y5+"


def generalise(rows, k):
    """Make values less precise. A faculty with fewer than k students becomes 'Other'."""
    faculty_counts = Counter(r["faculty"] for r in rows)
    return [
        {
            "age": age_band(r["age"]),
            "faculty": r["faculty"] if faculty_counts[r["faculty"]] >= k else "Other",
            "year": year_band(r["year"]),
            "gender": r["gender"],
            "role": r["role"],
        }
        for r in rows
    ]


def suppress(rows, k):
    """Drop every group still smaller than k. Returns kept rows and how many groups were dropped."""
    sizes = Counter(group_key(r) for r in rows)
    kept = [r for r in rows if sizes[group_key(r)] >= k]
    dropped_groups = sum(1 for size in sizes.values() if size < k)
    return kept, dropped_groups


def anonymise(rows, k):
    """Run the whole transform and return the result plus the numbers we print."""
    general = generalise(rows, k)
    kept, dropped_groups = suppress(general, k)
    return kept, {
        "rows_in": len(rows),
        "k_before": k_of(rows),
        "k_generalised": k_of(general),
        "rows_dropped": len(general) - len(kept),
        "groups_dropped": dropped_groups,
        "rows_out": len(kept),
        "groups_out": len(set(group_key(r) for r in kept)),
        "k_after": k_of(kept),
    }


def write_csv(rows, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(QUASI) + [SENSITIVE])
        writer.writeheader()
        writer.writerows(rows)


def main(argv=None):
    parser = argparse.ArgumentParser(description="k-anonymity transform for Campus stats (WP 4.1)")
    parser.add_argument("export", help="CSV from the Admin stats export (WP 4.4)")
    parser.add_argument("--k", type=int, default=5, help="minimum group size (default 5)")
    parser.add_argument("--out", default="stats_anonymised.csv", help="anonymised CSV to write")
    args = parser.parse_args(argv)

    if args.k < 2:
        print("Refusing: k must be at least 2 (k = 1 protects no one).", file=sys.stderr)
        return 2

    try:
        rows = read_export(args.export)
    except ExportError as e:
        print(f"Refusing {args.export}: {e}", file=sys.stderr)
        return 2

    kept, s = anonymise(rows, args.k)
    print(f"Rows in:               {s['rows_in']}")
    print(f"k before:              {s['k_before']}")
    print(f"k after generalising:  {s['k_generalised']}")
    print(f"Suppressed:            {s['rows_dropped']} rows in {s['groups_dropped']} groups")
    print(f"Rows out:              {s['rows_out']} in {s['groups_out']} groups")

    if not kept:
        # Never lower k just to fill the page (plan, delivery risks). Write nothing.
        print(f"No group reached k = {args.k}, so there is nothing safe to publish. Nothing written.")
        return 1

    write_csv(kept, args.out)
    print(f"k after:               {s['k_after']} (target {args.k}) OK")
    print(f"Wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
