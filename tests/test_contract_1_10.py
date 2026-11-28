"""Contract 1.10: a withdrawn entry takes the results that would have matched it, as neither a hit nor noise."""
import unittest

from cai_bench import CONTRACT_VERSION
from cai_bench.keyfile import validate_key
from tests.helpers import _e, key, mf, mnf, clean, res, run


def wd(id, concept, file=None, lines=None, **kw):
    return _e(id, "withdrawn", concept=concept, file=file, lines=lines, **kw)


class Withdrawn(unittest.TestCase):
    def test_the_contract_is_1_10(self):
        self.assertEqual(CONTRACT_VERSION, "1.10")

    def test_a_finding_on_a_withdrawn_site_is_neither_a_hit_nor_noise(self):
        r = run(key(mf("P", "sql-injection", "src/a.cs", [10, 10]), wd("W", "sql-injection", "src/b.cs", [5, 5]),
                    schemaVersion="1.3"),
                res("D14", "src/b.cs", 5))
        s = r["summary"]
        self.assertEqual((s["noise"], s["results"], s["withdrawn"], s["fn"]), (0, 0, 1, 1))

    def test_withdrawn_takes_the_result_before_a_clean_region_around_it(self):
        r = run(key(wd("W", "sql-injection", "src/b.cs", [5, 5]), clean("C", "*", "src/b.cs"), schemaVersion="1.3"),
                res("D14", "src/b.cs", 5))
        self.assertEqual((r["summary"]["noise"], r["summary"]["withdrawn"]), (0, 1))

    def test_a_plant_still_wins_over_a_withdrawn_entry_on_the_same_site(self):
        r = run(key(mf("P", "sql-injection", "src/a.cs", [10, 10]), wd("W", "sql-injection", "src/a.cs", [10, 10]),
                    schemaVersion="1.3"),
                res("D14", "src/a.cs", 10))
        self.assertEqual((r["summary"]["tp"], r["summary"]["withdrawn"]), (1, 0))

    def test_a_withdrawn_entry_counts_nowhere(self):
        r = run(key(wd("W", "sql-injection", "src/b.cs", [5, 5]), mnf("T", "sql-injection", "src/c.cs", [1, 1]),
                    schemaVersion="1.3"))
        s = r["summary"]
        self.assertEqual((s["tp"], s["fn"], s["trapTn"], s["tn"]), (0, 0, 1, 1))

    def test_withdrawn_needs_schema_1_3(self):
        k = key(wd("W", "sql-injection", "src/b.cs", [5, 5]))
        self.assertTrue(any("needs schemaVersion 1.3" in p for p in validate_key(k)))
        k["schemaVersion"] = "1.3"
        self.assertFalse(validate_key(k))


if __name__ == "__main__":
    unittest.main()
