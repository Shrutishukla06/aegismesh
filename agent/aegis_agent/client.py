"""Authenticated HTTP client for the AegisMesh backend."""

from __future__ import annotations

import httpx
from pydantic import ValidationError

from aegis_contracts import (
    AgentRegisterRequest,
    AgentRegisterResponse,
    DetectionIngestResponse,
    DetectionReport,
    HeartbeatRequest,
    HeartbeatResponse,
)


class BackendClientError(Exception):
    """Base class for backend communication failures."""


class TransientBackendError(BackendClientError):
    """The backend could not be reached or is temporarily unavailable."""


class BackendProtocolError(BackendClientError):
    """The backend replied with an unexpected or invalid response."""


class BackendHTTPError(BackendClientError):
    """A structured non-2xx response from the backend."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(f"HTTP {status_code} {code}: {message}")
        self.status_code = status_code
        self.code = code
        self.message = message


def _extract_error(response: httpx.Response) -> tuple[str, str]:
    code = "http_error"
    message = f"Backend returned HTTP {response.status_code}."
    try:
        body = response.json()
    except ValueError:
        return code, message
    if isinstance(body, dict) and isinstance(body.get("error"), dict):
        error = body["error"]
        if isinstance(error.get("code"), str) and error["code"]:
            code = error["code"]
        if isinstance(error.get("message"), str) and error["message"]:
            message = error["message"]
    return code, message


class BackendClient:
    """Synchronous backend client. One instance belongs to one agent."""

    def __init__(
        self,
        backend_url: str,
        api_key: str,
        *,
        timeout: float = 5.0,
        http_client: httpx.Client | None = None,
    ) -> None:
        self._api_key = api_key
        if http_client is None:
            self._client = httpx.Client(base_url=backend_url.rstrip("/"), timeout=timeout)
            self._absolute_base: str | None = None
            self._owns_client = True
        else:
            # Injected clients (tests) already have a transport/base URL.
            self._client = http_client
            self._absolute_base = backend_url.rstrip("/")
            self._owns_client = False

    def _url(self, path: str) -> str:
        if self._absolute_base is None:
            return path
        return f"{self._absolute_base}{path}"

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._api_key}",
            "Accept": "application/json",
        }

    def _post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
        try:
            response = self._client.post(self._url(path), headers=self._headers(), json=payload)
        except httpx.HTTPError as exc:
            # Never include request headers or the API key in the error.
            raise TransientBackendError(
                f"Backend transport error ({type(exc).__name__})."
            ) from exc

        if response.status_code >= 500 or response.status_code in (408, 429):
            code, _message = _extract_error(response)
            raise TransientBackendError(
                f"Backend temporarily unavailable (HTTP {response.status_code} {code})."
            )
        if response.status_code >= 400:
            code, message = _extract_error(response)
            raise BackendHTTPError(response.status_code, code, message)
        if not response.is_success:
            raise BackendProtocolError(
                f"Backend returned unexpected HTTP {response.status_code}."
            )
        try:
            body = response.json()
        except ValueError as exc:
            raise BackendProtocolError("Backend returned a non-JSON response.") from exc
        if not isinstance(body, dict):
            raise BackendProtocolError("Backend returned a non-object JSON response.")
        return body

    def register(self, payload: AgentRegisterRequest) -> AgentRegisterResponse:
        body = self._post_json(
            "/api/v1/agent/register", payload.model_dump(mode="json")
        )
        try:
            return AgentRegisterResponse.model_validate(body)
        except ValidationError as exc:
            raise BackendProtocolError("Backend register response failed validation.") from exc

    def heartbeat(self, payload: HeartbeatRequest) -> HeartbeatResponse:
        body = self._post_json(
            "/api/v1/agent/heartbeat", payload.model_dump(mode="json")
        )
        try:
            return HeartbeatResponse.model_validate(body)
        except ValidationError as exc:
            raise BackendProtocolError("Backend heartbeat response failed validation.") from exc

    def submit_detection(self, payload: DetectionReport) -> DetectionIngestResponse:
        body = self._post_json(
            "/api/v1/agent/detections", payload.model_dump(mode="json")
        )
        try:
            return DetectionIngestResponse.model_validate(body)
        except ValidationError as exc:
            raise BackendProtocolError("Backend detection response failed validation.") from exc

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> BackendClient:
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()
