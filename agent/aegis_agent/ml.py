"""Informational Isolation Forest anomaly scoring over the M2 flow schema.

Training and inference both call :func:`flow_feature_vector`, which reads the
fields in :data:`aegis_contracts.ML_FEATURE_NAMES` in that exact order. The
persisted scikit-learn ``Pipeline`` owns both preprocessing (``StandardScaler``)
and the ``IsolationForest``, so there is no separate scaler state that could
drift between training and replay.

ML output is deliberately informational: every report has ``engine=ml``,
``rule_id=isolation_forest_anomaly``, ``severity=info`` and
``informational=True``. Later sharing/blocking stages must not treat an ML
anomaly as an actionable rule detection.
"""

from __future__ import annotations

import json
import os
import tempfile
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

import joblib
import numpy as np
import sklearn
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from aegis_contracts import (
    FLOW_SCHEMA_VERSION,
    ML_ANOMALY_RULE_ID,
    ML_FEATURE_NAMES,
    DetectionEngine,
    DetectionReport,
    DetectionSeverity,
    FlowRecord,
)

from aegis_agent.flows import extract_pcap_flows

MODEL_KIND = "isolation_forest"
MODEL_SCHEMA_VERSION = 1
PIPELINE_STEPS = ("scaler", "isolation_forest")
DEFAULT_MODEL_PATH = Path("runtime/models/isolation_forest.joblib")
DEFAULT_DECISION_THRESHOLD = 0.0

_ML_TRAINING_NOTE = (
    "Trained only on the documented synthetic benign PCAP fixture. "
    "Results on real network traffic are unproven."
)


class ModelError(ValueError):
    """The anomaly model could not be trained, loaded, validated or used."""


class ModelNotFoundError(ModelError):
    """The persisted model or its metadata sidecar is missing."""


class ModelMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = MODEL_SCHEMA_VERSION
    model_kind: Literal["isolation_forest"] = MODEL_KIND
    sklearn_version: str
    feature_schema_version: Literal[1] = FLOW_SCHEMA_VERSION
    feature_names: list[str]
    pipeline_steps: list[str]
    n_estimators: int = Field(ge=1)
    contamination: float = Field(gt=0, le=0.5)
    random_state: int
    decision_threshold: float
    training_source: str
    training_flow_count: int = Field(ge=1)
    training_anomaly_count: int = Field(ge=0)
    training_anomaly_rate: float = Field(ge=0, le=1)
    trained_at: datetime
    notes: str


@dataclass(frozen=True)
class TrainingResult:
    model_path: Path
    metadata_path: Path
    metadata: ModelMetadata


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def metadata_path_for(model_path: Path | str) -> Path:
    return Path(model_path).with_suffix(".metadata.json")


def flow_feature_vector(flow: FlowRecord) -> list[float]:
    """Return the fixed-order numeric feature vector for one flow."""

    return [float(getattr(flow, name)) for name in ML_FEATURE_NAMES]


def flow_feature_matrix(flows: list[FlowRecord]) -> np.ndarray:
    """Return a float64 matrix with columns in ``ML_FEATURE_NAMES`` order."""

    if not flows:
        return np.empty((0, len(ML_FEATURE_NAMES)), dtype=np.float64)
    return np.asarray([flow_feature_vector(flow) for flow in flows], dtype=np.float64)


def _atomic_joblib_dump(value: object, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    os.close(descriptor)
    temporary_path = Path(temporary_name)
    try:
        joblib.dump(value, temporary_path)
        os.replace(temporary_path, path)
    finally:
        if temporary_path.exists():
            temporary_path.unlink(missing_ok=True)


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    file_descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", dir=path.parent
    )
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(file_descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        os.replace(temporary_path, path)
    finally:
        if temporary_path.exists():
            temporary_path.unlink(missing_ok=True)


def train_isolation_forest(
    benign_pcap: Path | str,
    model_path: Path | str = DEFAULT_MODEL_PATH,
    *,
    n_estimators: int = 100,
    contamination: float = 0.05,
    random_state: int = 42,
) -> TrainingResult:
    """Fit the scaler + IsolationForest pipeline on benign flows and persist it."""

    if n_estimators < 1:
        raise ModelError("n_estimators must be at least 1.")
    if not 0.0 < contamination <= 0.5:
        raise ModelError("contamination must be greater than 0 and at most 0.5.")

    try:
        extracted = extract_pcap_flows(benign_pcap)
    except ValueError:
        raise
    flows = extracted.flows
    if not flows:
        raise ModelError("Benign training capture contains no TCP/UDP flows.")

    features = flow_feature_matrix(flows)
    pipeline = Pipeline(
        steps=[
            ("scaler", StandardScaler()),
            (
                "isolation_forest",
                IsolationForest(
                    n_estimators=n_estimators,
                    contamination=contamination,
                    random_state=random_state,
                ),
            ),
        ]
    )
    pipeline.fit(features)
    scores = np.asarray(pipeline.decision_function(features), dtype=np.float64)
    anomaly_count = int(np.count_nonzero(scores < DEFAULT_DECISION_THRESHOLD))

    metadata = ModelMetadata(
        sklearn_version=sklearn.__version__,
        feature_names=list(ML_FEATURE_NAMES),
        pipeline_steps=[name for name, _step in pipeline.steps],
        n_estimators=n_estimators,
        contamination=contamination,
        random_state=random_state,
        decision_threshold=DEFAULT_DECISION_THRESHOLD,
        training_source=str(benign_pcap).replace("\\", "/"),
        training_flow_count=len(flows),
        training_anomaly_count=anomaly_count,
        training_anomaly_rate=round(anomaly_count / len(flows), 6),
        trained_at=_utcnow(),
        notes=_ML_TRAINING_NOTE,
    )

    target = Path(model_path)
    metadata_path = metadata_path_for(target)
    _atomic_joblib_dump(pipeline, target)
    _atomic_write_text(
        metadata_path,
        json.dumps(metadata.model_dump(mode="json"), indent=2, sort_keys=True) + "\n",
    )
    return TrainingResult(
        model_path=target, metadata_path=metadata_path, metadata=metadata
    )


class MlAnomalyDetector:
    """Loaded Isolation Forest pipeline plus validated metadata."""

    def __init__(
        self, pipeline: Pipeline, metadata: ModelMetadata, model_path: Path
    ) -> None:
        self._pipeline = pipeline
        self.metadata = metadata
        self.model_path = model_path

    def score_decision_function(self, flows: list[FlowRecord]) -> np.ndarray:
        """Return Isolation Forest decision scores (negative = anomaly)."""

        features = flow_feature_matrix(flows)
        try:
            scores = np.asarray(
                self._pipeline.decision_function(features), dtype=np.float64
            ).reshape(-1)
        except Exception as exc:
            raise ModelError(f"Model inference failed: {exc}") from exc
        if len(scores) != len(flows):
            raise ModelError("Model returned an unexpected number of anomaly scores.")
        return scores

    def detect(
        self,
        flows: list[FlowRecord],
        *,
        clock: Callable[[], datetime] = _utcnow,
    ) -> list[DetectionReport]:
        """Return one informational anomaly report per flagged flow."""

        if not flows:
            return []
        scores = self.score_decision_function(flows)
        threshold = float(self.metadata.decision_threshold)
        timestamp = clock()
        detections: list[DetectionReport] = []
        for flow, raw_score in zip(flows, scores, strict=True):
            score = float(raw_score)
            if score >= threshold:
                continue
            detections.append(
                DetectionReport(
                    detection_id=uuid.uuid4(),
                    engine=DetectionEngine.ML,
                    rule_id=ML_ANOMALY_RULE_ID,
                    title="ML anomaly (informational)",
                    explanation=(
                        f"Isolation Forest assigned flow {flow.flow_id} "
                        f"({flow.protocol} {flow.source_ip}:{flow.source_port} -> "
                        f"{flow.destination_ip}:{flow.destination_port}) a decision score of "
                        f"{score:.4f}, below the anomaly threshold of {threshold:.4f}. "
                        "This is an informational anomaly alert only: it is not a rule-based "
                        "detection and must not independently trigger threat sharing or "
                        "simulated blocking."
                    ),
                    severity=DetectionSeverity.INFO,
                    informational=True,
                    source_ip=flow.source_ip,
                    destination_ip=flow.destination_ip,
                    detected_at=timestamp,
                    evidence=[flow],
                    details={
                        "decision_score": round(score, 6),
                        "decision_threshold": threshold,
                        "model_kind": self.metadata.model_kind,
                        "model_schema_version": self.metadata.schema_version,
                        "training_flow_count": self.metadata.training_flow_count,
                        "source_flow_id": flow.flow_id,
                        "informational_only": True,
                    },
                )
            )
        return detections


def load_anomaly_detector(
    model_path: Path | str = DEFAULT_MODEL_PATH,
) -> MlAnomalyDetector:
    """Load and validate persisted model + metadata before any inference."""

    path = Path(model_path)
    metadata_path = metadata_path_for(path)
    if not path.is_file():
        raise ModelNotFoundError(f"Model file not found: {path}")
    if not metadata_path.is_file():
        raise ModelNotFoundError(f"Model metadata file not found: {metadata_path}")

    try:
        metadata = ModelMetadata.model_validate_json(
            metadata_path.read_text(encoding="utf-8")
        )
    except (OSError, ValidationError) as exc:
        raise ModelError(f"Model metadata is invalid: {metadata_path}") from exc

    if metadata.feature_names != list(ML_FEATURE_NAMES):
        raise ModelError(
            "Model metadata feature schema does not match the current flow feature schema; "
            "retrain the model."
        )
    if metadata.feature_schema_version != FLOW_SCHEMA_VERSION:
        raise ModelError(
            "Model metadata feature schema version does not match this runtime; retrain."
        )
    if metadata.sklearn_version != sklearn.__version__:
        raise ModelError(
            f"Model was trained with scikit-learn {metadata.sklearn_version} but this "
            f"runtime uses {sklearn.__version__}; retrain the model."
        )

    try:
        pipeline = joblib.load(path)
    except Exception as exc:
        raise ModelError(f"Model file could not be loaded: {path}") from exc
    if not isinstance(pipeline, Pipeline):
        raise ModelError("Model artifact is not a scikit-learn Pipeline.")
    actual_steps = [name for name, _step in pipeline.steps]
    if actual_steps != list(PIPELINE_STEPS) or metadata.pipeline_steps != actual_steps:
        raise ModelError(
            "Model pipeline steps do not match the expected scaler + isolation_forest pipeline."
        )
    try:
        input_features = int(pipeline.n_features_in_)
    except Exception as exc:
        raise ModelError("Model pipeline is not fitted.") from exc
    if input_features != len(ML_FEATURE_NAMES):
        raise ModelError(
            f"Model expects {input_features} features but the flow schema has "
            f"{len(ML_FEATURE_NAMES)}; retrain the model."
        )
    scaler = pipeline.named_steps["scaler"]
    forest = pipeline.named_steps["isolation_forest"]
    if not isinstance(scaler, StandardScaler) or not hasattr(scaler, "mean_"):
        raise ModelError("Model preprocessing step is not a fitted StandardScaler.")
    if not isinstance(forest, IsolationForest) or len(forest.estimators_) != metadata.n_estimators:
        raise ModelError("Model IsolationForest does not match its metadata.")
    return MlAnomalyDetector(pipeline=pipeline, metadata=metadata, model_path=path)
