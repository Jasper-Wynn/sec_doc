import tempfile
import unittest
from pathlib import Path

from openpyxl import load_workbook

from file_dispatcher import process_file
from scanner.engine import create_default_engine


class RedactionBehaviorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.repo_root = Path(__file__).resolve().parents[1]
        cls.fixtures = cls.repo_root / "tests" / "fixtures"
        cls.engine = create_default_engine()

    def test_yaml_structured_values_are_fully_redacted(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path, report = process_file(
                self.fixtures / "test.yaml",
                self.engine,
                "mask",
                Path(tmpdir),
            )
            self.assertIsNotNone(output_path)
            self.assertFalse(report.get("error"))

            content = Path(output_path).read_text(encoding="utf-8")
            self.assertIn("password: ***************", content)
            self.assertIn("jwt_secret: ***********************", content)
            self.assertIn("api_key: *******************", content)
            self.assertIn("phone: ***********", content)

    def test_xlsx_both_id_cards_are_redacted(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path, report = process_file(
                self.fixtures / "test.xlsx",
                self.engine,
                "mask",
                Path(tmpdir),
            )
            self.assertIsNotNone(output_path)
            self.assertFalse(report.get("error"))

            workbook = load_workbook(output_path, data_only=False)
            sheet = workbook.active
            self.assertEqual(sheet["D2"].value, "110***********0014")
            self.assertEqual(sheet["D3"].value, "320***********2345")


if __name__ == "__main__":
    unittest.main()
