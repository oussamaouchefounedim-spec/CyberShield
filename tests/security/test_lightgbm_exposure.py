"""Static exposure checks for the LightGBM SHAP/model-loading advisory."""

from __future__ import annotations

import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class LightGBMExposureTests(unittest.TestCase):
    def test_lightgbm_is_not_in_runtime_or_windows_distribution(self):
        runtime_files = (
            ROOT / "requirements.txt",
            ROOT / "advanced2" / "requirements.txt",
            ROOT / "windows.lock",
        )
        for path in runtime_files:
            self.assertNotRegex(path.read_text(encoding="utf-8"), r"(?im)^\s*lightgbm\s*[=<>!~]")
        spec = (ROOT / "CyberShield.spec").read_text(encoding="utf-8")
        self.assertRegex(spec, r"excludes=.*['\"]lightgbm['\"]")

    def test_vulnerable_training_pin_is_explicit_and_separate(self):
        for path in (
            ROOT / "training-requirements.txt",
            ROOT / "advanced2" / "training-requirements.txt",
        ):
            requirements = path.read_text(encoding="utf-8").casefold()
            self.assertIn("lightgbm==4.7.0", requirements)

    def test_no_external_lightgbm_model_load_or_shap_call_exists(self):
        source_roots = (ROOT, ROOT / "advanced2", ROOT / "suite3", ROOT / "CYBERSHIELD_4_PHASE25" / "app")
        files = {
            path
            for source_root in source_roots
            for path in source_root.glob("*.py")
        }
        files.update(
            path
            for source_root in source_roots[1:]
            for path in source_root.rglob("*.py")
        )
        forbidden_calls = {"load_model", "predict_contrib", "pred_contrib"}
        findings = []
        for path in files:
            try:
                tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            except (OSError, UnicodeError, SyntaxError):
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    if any(alias.name == "shap" or alias.name.startswith("shap.") for alias in node.names):
                        findings.append(f"{path}: import shap")
                elif isinstance(node, ast.ImportFrom) and (node.module or "").startswith("shap"):
                    findings.append(f"{path}: import from shap")
                elif isinstance(node, ast.Call):
                    name = node.func.attr if isinstance(node.func, ast.Attribute) else (
                        node.func.id if isinstance(node.func, ast.Name) else ""
                    )
                    if name in forbidden_calls:
                        findings.append(f"{path}:{node.lineno}: {name}")
                    if name == "Booster" and any(keyword.arg == "model_file" for keyword in node.keywords):
                        findings.append(f"{path}:{node.lineno}: Booster(model_file=...) ")
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
