from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from aegis_backend.config import Settings
from aegis_backend.main import create_app
from aegis_backend.services.nodes import seed_demo_nodes


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        _env_file=None,
        database_url=f"sqlite:///{tmp_path / 'test.db'}",
        runtime_dir=tmp_path / "runtime",
        agent_backend_url="http://testserver",
        heartbeat_interval_seconds=3,
        offline_after_seconds=15,
        log_level="WARNING",
        operator_token="test-operator-token",
    )


@pytest.fixture
def client(settings: Settings) -> TestClient:
    app = create_app(settings)
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def seeded(client: TestClient, settings: Settings) -> dict[str, dict[str, object]]:
    """Seed node-a/node-b/node-c and return each node's local-only credentials."""

    with client.app.state.session_factory() as session:
        results = seed_demo_nodes(session, settings.seed_dir, settings.agent_backend_url)
        session.commit()
        return {
            result.name: {
                "node_id": str(result.node_id),
                "seed_file": result.seed_file,
                "api_key": json.loads(result.seed_file.read_text(encoding="utf-8"))["api_key"],
            }
            for result in results
        }
