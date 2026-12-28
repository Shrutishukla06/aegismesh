"""Minimal logging configuration for backend processes."""

from __future__ import annotations

import logging
import sys


def configure_logging(level: str = "INFO") -> None:
    numeric = getattr(logging, level.upper(), None)
    if not isinstance(numeric, int):
        numeric = logging.INFO

    root = logging.getLogger()
    if not root.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(
            logging.Formatter(
                fmt="%(asctime)s %(levelname)s %(name)s: %(message)s",
                datefmt="%Y-%m-%dT%H:%M:%SZ",
            )
        )
        # LogRecord timestamps are local by default; use UTC explicitly.
        handler.formatter.converter = __import__("time").gmtime  # type: ignore[union-attr]
        root.addHandler(handler)
    root.setLevel(numeric)
