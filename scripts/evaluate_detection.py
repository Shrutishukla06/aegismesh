"""Actual rule and ML evaluation on the synthetic sample captures.

Prerequisites:
    .\\.venv\\Scripts\\python.exe scripts\\generate_demo_pcaps.py
    .\\.venv\\Scripts\\python.exe -m aegis_agent train-ml

Usage:
    .\\.venv\\Scripts\\python.exe scripts\\evaluate_detection.py

The model is trained only on benign-baseline.pcap. benign-holdout.pcap is
evaluated separately and was not used for fitting. Attack captures are
synthetic demonstrations, not a benchmark of real-world detection quality.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from aegis_agent.ml import DEFAULT_MODEL_PATH, load_anomaly_detector
from aegis_agent.replay import analyze_pcap

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SAMPLES_DIR = ROOT / "samples" / "pcap"
CAPTURE_ORDER = (
    "benign-baseline.pcap",
    "benign-holdout.pcap",
    "port-scan.pcap",
    "syn-scan.pcap",
    "ssh-bruteforce.pcap",
    "high-connection-rate.pcap",
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model-path", default=str(ROOT / DEFAULT_MODEL_PATH))
    parser.add_argument("--samples-dir", default=str(DEFAULT_SAMPLES_DIR))
    args = parser.parse_args()

    detector = load_anomaly_detector(args.model_path)
    samples_dir = Path(args.samples_dir)
    print(
        f"Model: {args.model_path} | schema v{detector.metadata.feature_schema_version} | "
        f"{len(detector.metadata.feature_names)} features | "
        f"threshold={detector.metadata.decision_threshold}"
    )
    print(
        f"Training capture: {detector.metadata.training_source} "
        f"({detector.metadata.training_flow_count} flows)"
    )
    print()
    header = (
        f"{'CAPTURE':<28} {'FLOWS':>5} {'RULE DETECTIONS':<24} "
        f"{'ML FLAGGED':>10} {'ML RATE':>8}"
    )
    print(header)
    print("-" * len(header))
    for name in CAPTURE_ORDER:
        path = samples_dir / name
        if not path.exists():
            print(f"{name:<28} MISSING")
            continue
        analysis = analyze_pcap(path, anomaly_detector=detector)
        flagged = len(analysis.ml_detections)
        rules = ",".join(detection.rule_id for detection in analysis.rule_detections) or "none"
        print(
            f"{name:<28} {len(analysis.flows):>5} {rules:<24} "
            f"{flagged:>10} {flagged / len(analysis.flows):>7.1%}"
        )
    print()
    print(
        "Reminder: benign-baseline.pcap is synthetic training data; benign-holdout.pcap "
        "and the attack captures are synthetic test data. These numbers do not establish "
        "real-world detection performance."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
