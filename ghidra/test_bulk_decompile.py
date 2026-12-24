#!/usr/bin/env python3
"""bulk_decompile.py's summary counts only functions the catalogue still has."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import bulk_decompile as b


class Summary(unittest.TestCase):
    def test_a_start_no_longer_listed_is_not_counted(self):
        with tempfile.TemporaryDirectory() as d:
            c = Path(d) / "us" / "c"
            c.mkdir(parents=True)
            (c / "main.tsv").write_text("# stamp 3\n00100000\ta\t8\tok\n00100008\tb\t8\tok\n00100010\tc\t8\tbad\n")
            (c / "01_x.tsv").write_text("# stamp 1\n00200000\td\t8\tok\n")
            with mock.patch.object(b, "wanted", return_value={"main": ["00100000", "00100010", "00100020"], "01": ["00200000"]}):
                text = b.summary(Path("."), Path(d), "us")
            self.assertEqual((c / "summary.txt").read_text().split(), ["2", "1", "4"])
            self.assertTrue(text.endswith("1 without"))


if __name__ == "__main__":
    unittest.main()
