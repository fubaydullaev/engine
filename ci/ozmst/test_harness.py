# SPDX-License-Identifier: Apache-2.0
import json
from pathlib import Path
import sys
import tempfile
import unittest
import os
import run as harness


class HarnessFailureTest(unittest.TestCase):
    def test_empty_or_wrong_inventory_is_rejected(self):
        for names in ([], ["test_other" + str(i) for i in range(22)], ["test_ozmst_same"] * 22):
            with self.assertRaises(ValueError):
                harness.inventory(json.dumps({"tests": [{"name": n} for n in names]}))

    def test_plausible_count_without_required_domain_tests_is_rejected(self):
        names = ["test_ozmst_fake_"+str(i) for i in range(25)]
        with self.assertRaises(ValueError):
            harness.inventory(json.dumps({"tests": [{"name": n} for n in names]}))
    def test_missing_secure_heap_case_is_rejected(self):
        names = ["test_ozmst_fake_" + str(i) for i in range(23)] + [
            "test_ozmst286_alg2_domains-with-ozmst-provider",
            "test_ozmst286_alg2_domain_rejections",
            "test_ozmst286_alg2_lifecycle-with-ozmst-provider"]
        with self.assertRaises(ValueError):
            harness.inventory(json.dumps({"tests": [{"name": n} for n in names]}))

    def test_missing_failed_or_skipped_execution_is_rejected(self):
        names = ["test_ozmst_" + str(i) for i in range(22)]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.xml"
            for cases in ("", '<testcase name="test_ozmst_0"/>',
                          ''.join('<testcase name="'+n+'"><skipped/></testcase>' for n in names),
                          ''.join('<testcase name="'+n+'"><failure/></testcase>' for n in names)):
                path.write_text('<testsuite>' + cases + '</testsuite>')
                with self.assertRaises(ValueError):
                    harness.executed(path, names)
            path.write_text('<testsuite>' + ''.join('<testcase name="'+n+'" status="run"/>' for n in names) + '</testsuite>')
            self.assertEqual(22, harness.executed(path, names))

    def test_same_count_different_test_selection_is_rejected(self):
        names = ["test_ozmst_" + str(i) for i in range(22)]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.xml"
            path.write_text('<testsuite>' + ''.join('<testcase name="'+n+'changed"/>' for n in names) + '</testsuite>')
            with self.assertRaises(ValueError):
                harness.executed(path, names)

    def test_real_failed_child_cannot_hide_behind_success_text(self):
        with tempfile.TemporaryDirectory() as directory:
            output, records = Path(directory), []
            with self.assertRaises(RuntimeError):
                harness.run([sys.executable, "-c", 'print("100% tests passed"); raise SystemExit(3)'],
                            output, output, "bad-child", records, os.environ.copy())
            self.assertEqual(3, records[0]["exit_code"])


if __name__ == "__main__":
    unittest.main()
