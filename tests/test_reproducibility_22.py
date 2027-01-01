import base64
import json
import os
import subprocess
import sys

from titan_decoder.config import Config
from titan_decoder.core.engine import TitanEngine
from titan_decoder.core.intelligence import IntelligenceEngine
from titan_decoder.core.risk_scoring import RiskScoringEngine
from titan_decoder.core.scoring import ScoringEngine
from tools.eval_detections import evaluate


def test_stable_cli_bytes_across_processes(tmp_path):
    sample = tmp_path / "sample"
    sample.write_bytes(base64.b64encode(b"https://one.test and https://two.test"))
    command = [
        sys.executable,
        "-m",
        "titan_decoder.cli",
        "--file",
        str(sample),
        "--offline",
        "--enable-detections",
        "--trace",
        "--deterministic-report",
        "--config",
        str(tmp_path / "defaults.json"),
    ]
    first, second = [
        subprocess.check_output(command, env=dict(os.environ, PYTHONHASHSEED=seed))
        for seed in ("17", "43")
    ]
    assert first == second
    report = json.loads(first)
    assert report["meta"]["deterministic"]
    assert "started_at" not in report["meta"] and "finished_at" not in report["meta"]
    assert report["decision_trace"] and b'"duration_ms"' not in first


def test_content_identity_and_normal_telemetry(tmp_path):
    config = Config(tmp_path / "defaults.json")
    engine = TitanEngine(config)
    normal = engine.run_analysis(b"hello")["meta"]
    assert "started_at" in normal and "duration_ms" in normal
    config.set("deterministic_report", True)
    first = engine.run_analysis(b"hello")
    assert first == engine.run_analysis(b"hello")
    assert (
        first["meta"]["analysis_id"]
        != engine.run_analysis(b"other")["meta"]["analysis_id"]
    )


def test_real_scores_prune_expansion_only_when_requested(tmp_path, monkeypatch):
    config = Config(tmp_path / "defaults.json")
    config.set("include_decision_trace", True)
    data = base64.b64encode(b"https://sample.test/resource")
    monkeypatch.setattr(
        ScoringEngine, "calculate_decode_score", staticmethod(lambda *args: 0.025)
    )
    assert (
        TitanEngine(config).run_analysis(data)["nodes"][1]["analysis_state"] != "pruned"
    )
    config.set("intelligent_pruning", True)
    report = TitanEngine(config).run_analysis(data)
    child = report["nodes"][1]
    assert child["pruned"] and "low_quality" in child["termination_reason"]
    assert child["parent"] == 0 and child["sha256"]
    assert report["analysis_outcome"]["complete"] is False
    assert any(
        item.get("score") == 0.025 and item["type"] == "pruning"
        for item in report["decision_trace"]
    )
    config.set("enable_quality_pruning", False)
    assert (
        TitanEngine(config).run_analysis(data)["nodes"][1]["analysis_state"] != "pruned"
    )


def test_deep_entropy_counts_once_in_both_layers():
    report = {"nodes": [{"id": i, "entropy": 7.5 if i > 2 else 1} for i in range(6)]}
    risk = RiskScoringEngine().compute_risk_score(report, {}, [])
    assert risk["breakdown"]["entropy"] == RiskScoringEngine.WEIGHT_HIGH_ENTROPY
    signals = IntelligenceEngine().analyze(report)["signals"]
    assert next(item for item in signals if item["code"] == "high_entropy")[
        "evidence"
    ] == [3, 4, 5]


def test_confidence_measures_support_not_severity():
    intel = IntelligenceEngine()
    low, high = [
        intel.analyze({}, detections=[{"severity": level}])
        for level in ("low", "critical")
    ]
    assert low["confidence"] == high["confidence"] > 0
    assert low["intelligence_score"] < high["intelligence_score"]
    assert intel.analyze({}, risk={"risk_level": "HIGH"})["confidence"] == 0
    complete = intel.analyze({"iocs": {"urls": ["a"]}})
    partial = intel.analyze(
        {
            "iocs": {"urls": ["a"], "domains": ["b"]},
            "analysis_outcome": {"complete": False},
        }
    )
    assert partial["confidence"] < complete["confidence"]


def test_optional_pruning_preserves_labeled_detection_quality():
    full = evaluate()
    pruned = evaluate(intelligent_pruning=True)
    assert pruned["per_rule"] == full["per_rule"]


def test_depth_budget_counts_only_expansions_at_this_depth(tmp_path):
    config = Config(tmp_path / "defaults.json")
    config.set("intelligent_pruning", True)
    engine = TitanEngine(config)
    policy = engine.pruning_engine
    assert policy.prune_reason(None, 5, 12, 64, "Binary", nodes_at_depth=1) is None
    assert (
        policy.prune_reason(None, 5, 12, 64, "Binary", nodes_at_depth=3)
        == "depth_budget"
    )
    assert (
        policy.prune_reason(None, 4, 5, 2**21, "Binary", nodes_at_depth=1)
        == "resource_budget"
    )
