#!/usr/bin/env python3
"""check_found.py on real code: functions hidden from the catalogue have to come back as
new, and wrong starts have to be rejected.  RAC4_REPO=<port> python test_check_found.py"""
import os
import random
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

import check_found as c

REPO = Path(os.environ.get("RAC4_REPO", "."))


class HoldOut(unittest.TestCase):
    def run_check(self, ours, rows):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d) / "us"
            folder.mkdir()
            (folder / "functions_main.tsv").write_text(
                "".join(f"FUN\t{a:08x}\t{a + z - 1:08x}\t{z}\ts{a}\t\n" for a, z in rows), encoding="utf-8")
            with mock.patch.object(c, "catalogue", return_value={"main": ours}):
                c.check(REPO, Path(d), "us")
            found = [r.split("\t") for r in (folder / "check" / "found.tsv").read_text().splitlines()]
            return {int(r[2], 16): (r[0], r[5]) for r in found}

    def setUp(self):
        self.ours = c.catalogue(REPO, "us")["main"]
        real = [a for a, f in self.ours.items() if not f[2] and f[0] >= 32]
        self.some = random.Random(4).sample(real, 400)

    def test_hidden_functions_are_new(self):
        rest = {a: f for a, f in self.ours.items() if a not in self.some}
        got = self.run_check(rest, [(a, self.ours[a][0]) for a in self.some])
        print("hidden:", Counter(got[a] for a in self.some))
        self.assertGreater(sum(got[a][0] == "new" for a in self.some), 380)

    def test_wrong_starts_are_rejected(self):
        # inside a known function, and inside a hidden one, where only the code itself can tell
        inside = [(a + 8, self.ours[a][0] - 8) for a in self.some]
        got = self.run_check(self.ours, inside)
        self.assertTrue(all(got[a][0] == "rejected" for a, _ in inside))
        rest = {a: f for a, f in self.ours.items() if a not in self.some}
        got = self.run_check(rest, inside)
        print("wrong starts:", Counter(got[a] for a, _ in inside))
        self.assertGreater(sum(got[a][0] == "rejected" for a, _ in inside), 380)


if __name__ == "__main__":
    unittest.main()
