import tempfile, unittest
from pathlib import Path
from evaluate import evaluate

class VeilCheckEvaluationTests(unittest.TestCase):
    def test_labelled_corpus_produces_rule_level_fp_fn_counts(self):
        root=Path(__file__).parent/"evaluation-corpus"
        report=evaluate(root,root/"manifest.json")
        self.assertEqual(report["case_count"],6)
        self.assertEqual(report["metrics_by_rule"]["TLS_VERIFY_DISABLED"]["tp"],1)
        self.assertEqual(report["metrics_by_rule"]["DEBUG_ENABLED"]["tp"],1)
        self.assertEqual(report["metrics_by_rule"]["SHELL_TRUE"]["tp"],1)
        self.assertEqual(report["metrics_by_rule"]["HARDCODED_SECRET_LIKE"]["tp"],1)
        self.assertEqual(report["metrics_by_rule"]["PRIVATE_KEY_BLOCK"]["tp"],1)

    def test_rejects_path_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"manifest.json").write_text('{"cases":[{"id":"bad","path":"../","expected":[]}]}')
            with self.assertRaises(ValueError):
                evaluate(root,root/"manifest.json")

if __name__=="__main__": unittest.main()
