from __future__ import annotations

import json
from pathlib import Path
from typing import Iterator

import pytest
from fastapi.testclient import TestClient

from aegis_backend.config import Settings
from aegis_backend.main import create_app
from aegis_backend.services.nodes import seed_demo_nodes


@pytest.fixture
def backend(tmp_path: Path) -> Iterator[tuple[TestClient, Settings, dict[str, dict[str, object]]]]:
    """A real FastAPI app with seeded nodes, backed by a temporary database."""

    settings = Settings(
        _env_file=None,
        database_url=f"sqlite:///{tmp_path / 'backend.db'}",
        runtime_dir=tmp_path / "backend-runtime",
        agent_backend_url="http://testserver",
        heartbeat_interval_seconds=3,
        offline_after_seconds=15,
        log_level="WARNING",
        operator_token="test-operator-token",
    )
    app = create_app(settings)
    with TestClient(app) as client:
        with app.state.session_factory() as session:
            results = seed_demo_nodes(session, settings.seed_dir, settings.agent_backend_url)
            session.commit()
        seeds: dict[str, dict[str, object]] = {}
        for result in results:
            document = json.loads(result.seed_file.read_text(encoding="utf-8"))
            seeds[result.name] = {
                "seed_file": result.seed_file,
                "api_key": document["api_key"],
                "node_id": document["node_id"],
            }
        yield client, settings, seeds
