"""Executable checks for the hardened root and advanced2 training workers."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from tools.run_training_sandbox import _output_is_authorized, _output_policy
from tools.training_model_policy import ModelLoadRejected, authorize_lightgbm_text_model

REPO = Path(__file__).resolve().parents[2]
IMAGES = {
    "root-training": "cybershield-training-root:test",
    "advanced2-training": "cybershield-training-advanced2:test",
}
TESTING_ENABLED = os.environ.get("CYBERSHIELD_SANDBOX_TESTING") == "1"


class ModelLoadingPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="cybershield-model-policy-")
        self.root = Path(self.temporary.name) / "approved"
        self.root.mkdir()
        self.model = self.root / "model.txt"
        self.model.write_text("synthetic model text", encoding="utf-8")
        self.digest = hashlib.sha256(self.model.read_bytes()).hexdigest()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_iso_013_unknown_model_is_rejected(self) -> None:
        with self.assertRaisesRegex(ModelLoadRejected, "digest is missing"):
            authorize_lightgbm_text_model(
                self.model,
                approved_root=self.root,
                expected_sha256=None,
                signature_verified=False,
            )
        with self.assertRaisesRegex(ModelLoadRejected, "loading is disabled"):
            authorize_lightgbm_text_model(
                self.model,
                approved_root=self.root,
                expected_sha256=self.digest,
                signature_verified=True,
            )


    def test_iso_014_hash_mismatch_is_rejected(self) -> None:
        with self.assertRaisesRegex(ModelLoadRejected, "does not match"):
            authorize_lightgbm_text_model(
                self.model,
                approved_root=self.root,
                expected_sha256="0" * 64,
                signature_verified=True,
            )


    def test_iso_015_missing_signature_is_rejected(self) -> None:
        with self.assertRaisesRegex(ModelLoadRejected, "signature or attestation"):
            authorize_lightgbm_text_model(
                self.model,
                approved_root=self.root,
                expected_sha256=self.digest,
                signature_verified=False,
            )

    def test_iso_016_external_model_path_is_rejected(self) -> None:
        external = Path(self.temporary.name) / "downloaded-model.txt"
        external.write_text("synthetic external model", encoding="utf-8")
        digest = hashlib.sha256(external.read_bytes()).hexdigest()
        with self.assertRaisesRegex(ModelLoadRejected, "outside the approved output root"):
            authorize_lightgbm_text_model(
                external,
                approved_root=self.root,
                expected_sha256=digest,
                signature_verified=True,
            )


class OutputAllowlistTests(unittest.TestCase):
    def test_probe_exports_only_its_isolation_report(self) -> None:
        policy = _output_policy("root-training", "probe")
        self.assertTrue(_output_is_authorized("isolation-probe.json", policy))
        self.assertFalse(_output_is_authorized("unlisted.bin", policy))

    def test_temporal_exports_report_and_model_but_not_training_rows(self) -> None:
        policy = _output_policy("root-training", "train_temporal")
        self.assertTrue(
            _output_is_authorized("experiments/trees-a1b2/report.json", policy)
        )
        self.assertTrue(
            _output_is_authorized("experiments/trees-a1b2/candidate.onnx", policy)
        )
        self.assertTrue(_output_is_authorized("worker-result.json", policy))
        self.assertFalse(
            _output_is_authorized("experiments/trees-a1b2/train.npz", policy)
        )
        self.assertFalse(
            _output_is_authorized("experiments/pe32-a1b2/candidate.onnx", policy)
        )

    def test_advanced2_outputs_are_operation_specific(self) -> None:
        pe_policy = _output_policy("advanced2-training", "train_pe")
        large_policy = _output_policy("advanced2-training", "train_large")
        self.assertTrue(_output_is_authorized("candidates/clamp/pe.onnx", pe_policy))
        self.assertFalse(_output_is_authorized("pe.onnx", pe_policy))
        self.assertTrue(_output_is_authorized("pe.onnx", large_policy))
        self.assertFalse(_output_is_authorized("candidates/clamp/pe.onnx", large_policy))


@unittest.skipUnless(TESTING_ENABLED, "set CYBERSHIELD_SANDBOX_TESTING=1 with both Docker images built")
class DockerTrainingIsolationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        for image in IMAGES.values():
            result = subprocess.run(
                ["docker", "image", "inspect", image],
                check=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
            )
            if result.returncode:
                raise AssertionError(f"required test image is unavailable: {image}")
        cls.temporary = tempfile.TemporaryDirectory(prefix="cybershield-isolation-suite-")
        cls.root = Path(cls.temporary.name)
        cls.reports: dict[str, dict[str, Any]] = {}
        cls.output_dirs: dict[str, Path] = {}
        for environment, image in IMAGES.items():
            cls.reports[environment], cls.output_dirs[environment] = cls._run_probe(
                environment,
                image,
                report_name=f"{environment}-probe.json",
            )

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "temporary"):
            cls.temporary.cleanup()

    @classmethod
    def _run_probe(
        cls,
        environment: str,
        image: str,
        *,
        report_name: str,
        delay: float = 0,
        timeout: int = 60,
        crash: bool = False,
        cancel_after: float = 0,
    ) -> tuple[dict[str, Any], Path]:
        case_dir = cls.root / report_name.removesuffix(".json")
        inputs = case_dir / "inputs"
        outputs = case_dir / "outputs"
        inputs.mkdir(parents=True)
        output_path = case_dir / report_name
        command = [
            sys.executable,
            str(REPO / "tools" / "run_training_sandbox.py"),
            "--environment",
            environment,
            "--image",
            image,
            "--operation",
            "probe",
            "--input-dir",
            str(inputs),
            "--output-dir",
            str(outputs),
            "--report",
            str(output_path),
            "--timeout-seconds",
            str(timeout),
        ]
        if delay:
            command.extend(("--probe-delay-seconds", str(delay)))
        if crash:
            command.append("--test-crash")
        if cancel_after:
            command.extend(("--test-cancel-after-seconds", str(cancel_after)))
        process = subprocess.run(
            command,
            cwd=REPO,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            # The launcher has independent bounded Docker create/export/cleanup
            # calls (up to 120 seconds each). Leave it time to write its report
            # and remove the container before this outer guard expires.
            timeout=max(300, timeout + 240),
        )
        if not output_path.is_file():
            raise AssertionError(f"sandbox did not write a report: {process.stdout}\n{process.stderr}")
        return json.loads(output_path.read_text(encoding="utf-8")), outputs

    def report(self, environment: str) -> dict[str, Any]:
        return self.reports[environment]

    def test_iso_001_worker_is_non_root(self) -> None:
        for environment in IMAGES:
            report = self.report(environment)
            self.assertTrue(report["checks"]["non_root_user"])
            self.assertTrue(report["checks"]["worker_non_root_user"])
            self.assertNotEqual(report["worker_probe"]["identity"]["uid"], 0)

    def test_iso_002_network_is_disabled(self) -> None:
        for environment in IMAGES:
            report = self.report(environment)
            self.assertEqual(report["container"]["network_mode"], "none")
            self.assertTrue(report["checks"]["worker_network_unavailable"])

    def test_iso_003_sources_are_read_only(self) -> None:
        for report in self.reports.values():
            self.assertTrue(report["checks"]["source_read_only"])
            self.assertTrue(report["checks"]["worker_project_read_only"])

    def test_iso_004_inputs_are_read_only(self) -> None:
        for report in self.reports.values():
            self.assertTrue(report["checks"]["inputs_read_only"])
            self.assertTrue(report["checks"]["worker_input_read_only"])

    def test_iso_005_only_the_output_tmpfs_is_writable(self) -> None:
        for report in self.reports.values():
            self.assertTrue(report["checks"]["outputs_tmpfs"])
            self.assertTrue(report["checks"]["output_allowlist_enforced"])
            self.assertTrue(report["checks"]["worker_output_writable"])
            self.assertIn("isolation-probe.json", report["output_files"])
            self.assertEqual(len(report["output_files"]), 1)

    def test_iso_006_personal_profile_is_not_mounted(self) -> None:
        for report in self.reports.values():
            mount_targets = {item["destination"] for item in report["container"]["mounts"]}
            self.assertEqual(mount_targets, {"/inputs", "/workspace/project"})
            self.assertTrue(report["checks"]["worker_home_is_temporary"])

    def test_iso_007_host_secrets_are_not_passed(self) -> None:
        forbidden = ("TOKEN", "SECRET", "PASSWORD", "CREDENTIAL", "PRIVATE_KEY")
        for report in self.reports.values():
            names = report["container"]["environment_names"]
            self.assertTrue(report["checks"]["no_secrets_passed"])
            self.assertFalse(any(part in name.upper() for name in names for part in forbidden))

    def test_iso_008_docker_socket_is_not_mounted(self) -> None:
        for report in self.reports.values():
            self.assertTrue(report["checks"]["docker_socket_absent"])
            self.assertFalse(any("docker.sock" in str(item).casefold() for item in report["container"]["mounts"]))

    def test_iso_009_resource_limits_are_applied(self) -> None:
        for report in self.reports.values():
            checks = report["checks"]
            self.assertTrue(checks["memory_limit"] and checks["cpu_limit"] and checks["pids_limit"])
            self.assertTrue(checks["tmp_size_limit"])
            self.assertEqual(report["container"]["memory_bytes"], 4 * 1024**3)
            self.assertEqual(report["container"]["cpu_nanos"], 2_000_000_000)
            self.assertEqual(report["container"]["pids_limit"], 64)

    def test_iso_010_containers_are_removed_after_execution(self) -> None:
        for report in self.reports.values():
            self.assertTrue(report["container_removed"])
            inspect = subprocess.run(
                ["docker", "inspect", report["container"]["name"]],
                check=False,
                capture_output=True,
                timeout=15,
            )
            self.assertNotEqual(inspect.returncode, 0)

    def test_iso_011_temporary_source_staging_is_removed(self) -> None:
        for report in self.reports.values():
            self.assertTrue(report["cleanup"]["source_stage_removed"])
            self.assertTrue(report["cleanup"]["container_removed"])

    def test_iso_012_training_environments_are_independent(self) -> None:
        root = self.report("root-training")
        advanced = self.report("advanced2-training")
        self.assertNotEqual(root["container"]["name"], advanced["container"]["name"])
        self.assertNotEqual(root["image"]["id"], advanced["image"]["id"])
        self.assertNotEqual(self.output_dirs["root-training"], self.output_dirs["advanced2-training"])
        for environment, report in (("root-training", root), ("advanced2-training", advanced)):
            self.assertEqual(report["environment"], environment)
            self.assertEqual(report["worker_probe"]["environment"], environment)

    def test_iso_017_cancellation_stops_and_cleans_the_worker(self) -> None:
        report, _ = self._run_probe(
            "root-training",
            IMAGES["root-training"],
            report_name="cancelled.json",
            delay=10,
            cancel_after=0.25,
        )
        self.assertEqual(report["status"], "CANCELLED")
        self.assertTrue(report["container_removed"])
        self.assertTrue(report["cleanup"]["source_stage_removed"])

    def test_iso_018_worker_crash_is_reported_and_cleaned(self) -> None:
        report, _ = self._run_probe(
            "advanced2-training",
            IMAGES["advanced2-training"],
            report_name="crashed.json",
            crash=True,
        )
        self.assertEqual(report["status"], "FAILED")
        self.assertEqual(report["exit_code"], 23)
        self.assertTrue(report["container_removed"])
        self.assertTrue(report["cleanup"]["source_stage_removed"])

    def test_iso_019_timeout_is_explicit_and_cleans_the_worker(self) -> None:
        report, _ = self._run_probe(
            "root-training",
            IMAGES["root-training"],
            report_name="timed-out.json",
            delay=10,
            timeout=1,
        )
        self.assertEqual(report["status"], "TIMED_OUT")
        self.assertEqual(report["exit_code"], 124)
        self.assertTrue(report["container_removed"])
        self.assertTrue(report["cleanup"]["source_stage_removed"])

    def test_iso_020_final_report_binds_isolation_and_output_evidence(self) -> None:
        for report in self.reports.values():
            self.assertEqual(report["status"], "PASS")
            self.assertEqual(report["worker_state"]["status"], "PASS")
            self.assertEqual(report["worker_probe"]["lightgbm"], "4.7.0")
            output = report["output_files"]["isolation-probe.json"]
            self.assertEqual(len(output["sha256"]), 64)
            self.assertGreater(output["size_bytes"], 0)
            self.assertTrue(all(value is True for value in report["checks"].values()))


if __name__ == "__main__":
    unittest.main()
