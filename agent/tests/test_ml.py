from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pytest

from aegis_agent.flows import extract_pcap_flows
from aegis_agent.ml import (
    ModelError,
    ModelNotFoundError,
    flow_feature_matrix,
    flow_feature_vector,
    load_anomaly_detector,
    metadata_path_for,
    train_isolation_forest,
)
from aegis_agent.replay import analyze_pcap
from aegis_contracts import (
    ML_ANOMALY_RULE_ID,
    ML_FEATURE_NAMES,
    FlowRecord,
)

SAMPLES = Path(__file__).resolve().parents[2] / "samples" / "pcap"


def _trained(tmp_path: Path, **kwargs):
    return train_isolation_forest(
        SAMPLES / "benign-baseline.pcap",
        tmp_path / "models" / "isolation_forest.joblib",
        **kwargs,
    )


def test_train_persist_and_reload_from_disk(tmp_path: Path) -> None:
    result = _trained(tmp_path)

    assert result.model_path.is_file()
    assert result.metadata_path == metadata_path_for(result.model_path)
    assert result.metadata_path.is_file()
    assert result.metadata.feature_names == list(ML_FEATURE_NAMES)
    assert result.metadata.feature_schema_version == 1
    assert result.metadata.training_flow_count == 320
    assert result.metadata.training_source.endswith("samples/pcap/benign-baseline.pcap")
    assert result.metadata.pipeline_steps == ["scaler", "isolation_forest"]
    assert "synthetic" in result.metadata.notes.lower()
    assert 0 <= result.metadata.training_anomaly_count <= result.metadata.training_flow_count

    # A completely new detector object loads from disk, as after a restart.
    first = load_anomaly_detector(result.model_path)
    second = load_anomaly_detector(result.model_path)
    flows = extract_pcap_flows(SAMPLES / "port-scan.pcap").flows
    assert np.array_equal(
        first.score_decision_function(flows), second.score_decision_function(flows)
    )
    assert first.metadata.model_dump(mode="json") == json.loads(
        result.metadata_path.read_text(encoding="utf-8")
    )
    assert second.metadata == first.metadata


def test_inference_uses_same_feature_schema_and_preprocessing_as_training(
    tmp_path: Path,
) -> None:
    result = _trained(tmp_path)
    detector = load_anomaly_detector(result.model_path)
    flows: list[FlowRecord] = extract_pcap_flows(SAMPLES / "port-scan.pcap").flows

    # Feature vectors follow ML_FEATURE_NAMES in exact order.
    vector = flow_feature_vector(flows[0])
    assert vector == [float(getattr(flows[0], name)) for name in ML_FEATURE_NAMES]
    matrix = flow_feature_matrix(flows)
    assert matrix.shape == (len(flows), len(ML_FEATURE_NAMES))
    assert matrix.dtype == np.float64
    assert matrix[0].tolist() == vector

    # Inference decision scores equal the manual scaler -> forest path using
    # the exact same feature matrix helper used for training.
    pipeline = detector._pipeline
    scaler = pipeline.named_steps["scaler"]
    forest = pipeline.named_steps["isolation_forest"]
    scaled = scaler.transform(matrix)
    manual_scores = forest.decision_function(scaled)
    assert np.allclose(detector.score_decision_function(flows), manual_scores)

    # Training metadata records the scaler's learned input dimension.
    assert scaler.n_features_in_ == len(ML_FEATURE_NAMES)
    assert forest.n_features_in_ == len(ML_FEATURE_NAMES)


def test_ml_alerts_are_informational_and_rule_detection_remains_independent(
    tmp_path: Path,
) -> None:
    result = _trained(tmp_path)
    detector = load_anomaly_detector(result.model_path)

    with_ml = analyze_pcap(SAMPLES / "port-scan.pcap", anomaly_detector=detector)
    rules_only = analyze_pcap(SAMPLES / "port-scan.pcap")

    assert [d.rule_id for d in rules_only.rule_detections] == ["port_scan"]
    assert rules_only.ml_detections == []
    assert [d.rule_id for d in with_ml.rule_detections] == ["port_scan"]
    assert with_ml.rule_detections[0].engine.value == "rule"
    assert with_ml.rule_detections[0].informational is False

    assert len(with_ml.ml_detections) == len(with_ml.flows)
    for detection in with_ml.ml_detections:
        assert detection.engine.value == "ml"
        assert detection.rule_id == ML_ANOMALY_RULE_ID
        assert detection.severity.value == "info"
        assert detection.informational is True
        assert len(detection.evidence) == 1
        assert detection.details["decision_score"] < 0
        assert detection.details["informational_only"] is True
        assert "informational" in detection.explanation.lower()
        assert "not" in detection.explanation.lower()
        assert "confidence" not in detection.model_dump()
    assert len({d.detection_id for d in with_ml.ml_detections}) == len(
        with_ml.ml_detections
    )


def test_model_flags_at_least_one_flow_in_each_synthetic_attack_capture(
    tmp_path: Path,
) -> None:
    result = _trained(tmp_path)
    detector = load_anomaly_detector(result.model_path)

    for name in (
        "port-scan.pcap",
        "syn-scan.pcap",
        "ssh-bruteforce.pcap",
        "high-connection-rate.pcap",
    ):
        analysis = analyze_pcap(SAMPLES / name, anomaly_detector=detector)
        assert analysis.rule_detections, name
        assert analysis.ml_detections, name

    # Held-out benign traffic should mostly not be flagged. This is a sanity
    # bound on synthetic data, not a claim of real-world false-positive rate.
    holdout = analyze_pcap(SAMPLES / "benign-holdout.pcap", anomaly_detector=detector)
    assert len(holdout.rule_detections) == 0
    assert 0 <= len(holdout.ml_detections) < len(holdout.flows)


def test_model_loading_rejects_missing_or_tampered_artifacts(tmp_path: Path) -> None:
    with pytest.raises(ModelNotFoundError):
        load_anomaly_detector(tmp_path / "absent.joblib")

    result = _trained(tmp_path)
    metadata = json.loads(result.metadata_path.read_text(encoding="utf-8"))
    metadata["feature_names"] = list(reversed(metadata["feature_names"]))
    result.metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
    with pytest.raises(ModelError, match="feature schema"):
        load_anomaly_detector(result.model_path)

    metadata = json.loads(result.metadata_path.read_text(encoding="utf-8"))
    metadata["feature_names"] = list(ML_FEATURE_NAMES)
    metadata["feature_schema_version"] = 999
    result.metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
    with pytest.raises(ModelError, match="metadata is invalid"):
        load_anomaly_detector(result.model_path)

    result.metadata_path.unlink()
    with pytest.raises(ModelNotFoundError, match="metadata"):
        load_anomaly_detector(result.model_path)
