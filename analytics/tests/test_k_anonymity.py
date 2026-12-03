"""Tests for analytics/k_anonymity.py. Run: python -m unittest discover analytics/tests

fixture_10.csv is hand-written test input. It is never exported, loaded or shown in the app.
"""

import csv
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import k_anonymity as ka  # noqa: E402

FIXTURE = os.path.join(HERE, "fixture_10.csv")


def write_temp_csv(header, rows):
    f = tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, newline="", encoding="utf-8")
    writer = csv.writer(f)
    writer.writerow(header)
    writer.writerows(rows)
    f.close()
    return f.name


class TransformTests(unittest.TestCase):
    def test_fixture_reaches_k5(self):
        rows = ka.read_export(FIXTURE)
        kept, s = ka.anonymise(rows, 5)
        self.assertEqual(s["rows_in"], 10)
        self.assertEqual(s["k_before"], 1)  # every raw row is unique
        self.assertGreaterEqual(s["k_after"], 5)
        self.assertEqual(s["rows_out"], 5)
        self.assertEqual(s["groups_out"], 1)

    def test_small_faculties_become_other(self):
        rows = ka.read_export(FIXTURE)
        general = ka.generalise(rows, 5)
        self.assertEqual({r["faculty"] for r in general}, {"Computer Science", "Other"})

    def test_output_has_no_exact_ages_or_years(self):
        kept, _ = ka.anonymise(ka.read_export(FIXTURE), 5)
        for r in kept:
            self.assertIn(r["age"], {"18-20", "21-23", "24+"})
            self.assertIn(r["year"], {"Y1-2", "Y3-4", "Y5+"})

    def test_nothing_published_when_no_group_reaches_k(self):
        out = os.path.join(tempfile.mkdtemp(), "out.csv")
        code = ka.main([FIXTURE, "--k", "11", "--out", out])
        self.assertEqual(code, 1)
        self.assertFalse(os.path.exists(out))

    def test_k_below_2_refused(self):
        self.assertEqual(ka.main([FIXTURE, "--k", "1"]), 2)


class RefusalTests(unittest.TestCase):
    header = ["age", "faculty", "year", "gender", "role"]

    def test_refuses_extra_column(self):
        path = write_temp_csv(self.header + ["email"], [[19, "CS", 1, "Female", "sipper", "a@b.c"]])
        with self.assertRaises(ka.ExportError):
            ka.read_export(path)

    def test_refuses_admin_row(self):
        path = write_temp_csv(self.header, [[30, "CS", 1, "Male", "admin"]])
        with self.assertRaises(ka.ExportError):
            ka.read_export(path)

    def test_refuses_under_18(self):
        path = write_temp_csv(self.header, [[17, "CS", 1, "Female", "sipper"]])
        with self.assertRaises(ka.ExportError):
            ka.read_export(path)

    def test_error_never_echoes_the_value(self):
        path = write_temp_csv(self.header, [["nineteen", "CS", 1, "Female", "sipper"]])
        with self.assertRaises(ka.ExportError) as ctx:
            ka.read_export(path)
        self.assertNotIn("nineteen", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
