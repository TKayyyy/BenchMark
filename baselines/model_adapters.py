"""Adapters for externally configured detector projects.

The adapters return the same score/detection contract to the benchmark runner.
Paths and model artifacts are configured through environment variables so the
runner does not copy or modify the detector repositories.
"""

from __future__ import annotations

import csv
import json
import math
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import time
from typing import Any

from .common import BaselineResult, PackageCase


RAG_ROOT = Path(os.getenv("ADVPACK_RAG_ROOT", "/home/tkayyy/Malware/RAG"))
RAG_PYTHON = os.getenv("ADVPACK_RAG_PYTHON", "/home/tkayyy/Malware/RAG/venv/bin/python")
EMPHUNTER_ROOT = Path(os.getenv("ADVPACK_EMPHUNTER_ROOT", "/home/tkayyy/Malware/EMPHunter/PyPI/EMPHunter-PyPI"))
EMPHUNTER_PYTHON = os.getenv("ADVPACK_EMPHUNTER_PYTHON", "/home/tkayyy/Malware/EMPHunter/.venv/bin/python")
EMPHUNTER_MODEL = os.getenv(
    "ADVPACK_EMPHUNTER_MODEL",
    str(EMPHUNTER_ROOT / "DataShare/local_models/pypi_static_classifier.joblib"),
)
DYSEC_COMMAND = os.getenv("ADVPACK_DYSEC_COMMAND", "")


def _result(name: str, started: float, score: float | None, detected: bool | None, status: str = "ok", error: str = "") -> BaselineResult:
    return BaselineResult(name, score, score, detected, detected, (time.perf_counter() - started) * 1000, status, error)


def _run_command(command: list[str], cwd: Path, timeout: int = 300) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=timeout, check=False)


def _validated_score(value: Any, maximum: float = 1.0) -> float:
    if isinstance(value, bool):
        raise ValueError("Detection score must be numeric")
    score = float(value)
    if not math.isfinite(score) or not 0.0 <= score <= maximum:
        raise ValueError("Detection score outside the expected range")
    return score / maximum


def _validated_detection(value: Any) -> bool:
    if isinstance(value, (bool, int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        value = value.strip().lower()
        if value in {"true", "false", "1", "0"}:
            return value in {"true", "1"}
    raise ValueError("Unknown binary detection result")


def _rag_score(path: str) -> tuple[float, bool]:
    if not RAG_ROOT.is_dir():
        raise FileNotFoundError(f"RAG project not found: {RAG_ROOT}")
    helper = Path(__file__).resolve().parent.parent / "scripts_rag" / "invoke_rag.py"
    completed = _run_command([RAG_PYTHON, str(helper), str(Path(path).resolve()), str(RAG_ROOT.resolve())], RAG_ROOT)
    if completed.returncode != 0:
        raise RuntimeError(completed.stderr.strip() or completed.stdout.strip())
    payload: dict[str, Any] = json.loads(completed.stdout)
    analysis = payload["analysis"]
    verdict = analysis["verdict"]
    if verdict not in {"SAFE", "BENIGN", "MALICIOUS", "SUSPICIOUS"}:
        raise ValueError("Unknown RAG verdict")
    return _validated_score(analysis["score"], 100.0), verdict in {"MALICIOUS", "SUSPICIOUS"}


def run_rag(case: PackageCase) -> BaselineResult:
    started = time.perf_counter()
    try:
        original, detected_original = _rag_score(case.original_path)
        adversarial, detected_adversarial = _rag_score(case.adversarial_path)
        return BaselineResult("rag", original, adversarial, detected_original, detected_adversarial, (time.perf_counter() - started) * 1000)
    except Exception as exc:
        return _result("rag", started, None, None, "error", f"{type(exc).__name__}: {exc}")


def _emphunter_score(path: str) -> tuple[float, bool]:
    if not EMPHUNTER_MODEL:
        raise RuntimeError("Set ADVPACK_EMPHUNTER_MODEL to a trained .joblib model")
    with tempfile.TemporaryDirectory(prefix="advpack-emphunter-") as temp_dir:
        output = Path(temp_dir) / "prediction.csv"
        completed = _run_command(
            [EMPHUNTER_PYTHON, "local_pipeline.py", "predict", "--model", EMPHUNTER_MODEL, "--input", str(Path(path).resolve()), "--output", str(output)],
            EMPHUNTER_ROOT,
        )
        if completed.returncode != 0:
            raise RuntimeError(completed.stderr.strip() or completed.stdout.strip())
        with output.open(newline="", encoding="utf-8") as stream:
            rows = list(csv.DictReader(stream))
        if len(rows) != 1:
            raise RuntimeError("Expected exactly one EMPHunter prediction")
        row = rows[0]
        prediction = row["prediction"].strip().lower()
        if prediction not in {"benign", "malicious"}:
            raise ValueError("Unknown EMPHunter prediction")
        return _validated_score(row["malicious_score"]), prediction == "malicious"


def run_emphunter(case: PackageCase) -> BaselineResult:
    started = time.perf_counter()
    try:
        original, detected_original = _emphunter_score(case.original_path)
        adversarial, detected_adversarial = _emphunter_score(case.adversarial_path)
        return BaselineResult("emphunter", original, adversarial, detected_original, detected_adversarial, (time.perf_counter() - started) * 1000)
    except Exception as exc:
        return _result("emphunter", started, None, None, "error", f"{type(exc).__name__}: {exc}")


def _external_run(name: str, command: str, case: PackageCase) -> BaselineResult:
    started = time.perf_counter()
    if not command:
        return _result(name, started, None, None, "not_configured", f"Set ADVPACK_{name.upper()}_COMMAND")
    try:
        values = {"original": str(Path(case.original_path).resolve()), "adversarial": str(Path(case.adversarial_path).resolve()), "package_id": case.package_id}
        arguments = [argument.format(**values) for argument in shlex.split(command)]
        completed = subprocess.run(arguments, text=True, capture_output=True, timeout=1800, check=False)
        if completed.returncode != 0:
            return _result(name, started, None, None, "error", completed.stderr.strip() or completed.stdout.strip())
        payload = json.loads(completed.stdout)
        return BaselineResult(name, _validated_score(payload["score_original"]), _validated_score(payload["score_adversarial"]), _validated_detection(payload["detected_original"]), _validated_detection(payload["detected_adversarial"]), (time.perf_counter() - started) * 1000)
    except Exception as exc:
        return _result(name, started, None, None, "error", f"{type(exc).__name__}: {exc}")


def run_killing_two_birds(case: PackageCase) -> BaselineResult:
    started = time.perf_counter()
    try:
        helper = Path(__file__).resolve().parent.parent / "scripts_killing_two_birds" / "invoke_k2b.py"
        repo = Path(os.getenv("ADVPACK_KTB_ROOT", "/home/tkayyy/Malware/KillingTwoBirdswithOneStone"))
        python_path = os.getenv("ADVPACK_KTB_PYTHON", str(repo / ".venv/bin/python"))
        model = os.getenv("ADVPACK_KTB_MODEL", str(repo / "outputs/pypi/model-final"))

        def score(path: str) -> tuple[float, bool]:
            completed = _run_command([python_path, str(helper), str(Path(path).resolve()), "--repo", str(repo), "--python", python_path, "--model", model], repo, timeout=900)
            if completed.returncode != 0:
                raise RuntimeError(completed.stderr.strip() or completed.stdout.strip())
            score_text, prediction_text = completed.stdout.strip().splitlines()[-1].split("\t")
            return _validated_score(score_text), _validated_detection(prediction_text)

        original, detected_original = score(case.original_path)
        adversarial, detected_adversarial = score(case.adversarial_path)
        return BaselineResult("killing_two_birds", original, adversarial, detected_original, detected_adversarial, (time.perf_counter() - started) * 1000)
    except Exception as exc:
        return _result("killing_two_birds", started, None, None, "error", f"{type(exc).__name__}: {exc}")


def run_dysec(case: PackageCase) -> BaselineResult:
    return _external_run("dysec", DYSEC_COMMAND, case)
