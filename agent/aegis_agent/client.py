"""Authenticated HTTP client for the AegisMesh backend."""

from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import quote
from uuid import UUID

import httpx
from pydantic import ValidationError

from aegis_contracts import (
    AgentRegisterRequest,
    AgentRegisterResponse,
    ApprovalIngestResponse,
    ApprovalRecord,
    ApprovalRequestCreate,
    ApprovalStatus,
    DetectionIngestResponse,
    DetectionRecord,
    DetectionReport,
    HeartbeatRequest,
    HeartbeatResponse,
    MitigationAuditEventCreate,
    MitigationAuditIngestResponse,
    NodePublicIdentity,
    PolicySnapshot,
    SignedThreatReport,
    ThreatReportIngestResponse,
    ThreatReportRecord,
)


def _utc_iso(value: datetime) -> str:
    """Format a cursor timestamp in UTC; naive values are treated as UTC."""

    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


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

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, object] | None = None,
        params: dict[str, object] | None = None,
    ) -> object:
        request_kwargs: dict[str, object] = {
            "headers": self._headers(),
            "params": params,
        }
        if payload is not None:
            request_kwargs["json"] = payload
        try:
            response = self._client.request(method, self._url(path), **request_kwargs)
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
        return body

    def _post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
        body = self._request_json("POST", path, payload=payload)
        if not isinstance(body, dict):
            raise BackendProtocolError("Backend returned a non-object JSON response.")
        return body

    def _get_json(
        self, path: str, *, params: dict[str, object] | None = None
    ) -> object:
        return self._request_json("GET", path, params=params)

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

    def submit_threat_report(
        self, payload: SignedThreatReport
    ) -> ThreatReportIngestResponse:
        body = self._post_json(
            "/api/v1/agent/threat-reports", payload.model_dump(mode="json")
        )
        try:
            return ThreatReportIngestResponse.model_validate(body)
        except ValidationError as exc:
            raise BackendProtocolError(
                "Backend threat report response failed validation."
            ) from exc

    def list_detections(
        self,
        *,
        node: str | None = None,
        engine: str | None = None,
        rule_id: str | None = None,
        limit: int = 100,
    ) -> list[DetectionRecord]:
        params: dict[str, object] = {"limit": limit}
        if node is not None:
            params["node"] = node
        if engine is not None:
            params["engine"] = engine
        if rule_id is not None:
            params["rule_id"] = rule_id
        body = self._get_json("/api/v1/detections", params=params)
        if not isinstance(body, list):
            raise BackendProtocolError("Backend returned a non-list JSON response.")
        try:
            return [DetectionRecord.model_validate(item) for item in body]
        except ValidationError as exc:
            raise BackendProtocolError("Backend detection list failed validation.") from exc

    def list_threat_reports(
        self,
        *,
        node: str | None = None,
        detection_id: object | None = None,
        threat_indicator: str | None = None,
        limit: int = 100,
    ) -> list[ThreatReportRecord]:
        params: dict[str, object] = {"limit": limit}
        if node is not None:
            params["node"] = node
        if detection_id is not None:
            params["detection_id"] = str(detection_id)
        if threat_indicator is not None:
            params["threat_indicator"] = threat_indicator
        body = self._get_json("/api/v1/threat-reports", params=params)
        if not isinstance(body, list):
            raise BackendProtocolError("Backend returned a non-list JSON response.")
        try:
            return [ThreatReportRecord.model_validate(item) for item in body]
        except ValidationError as exc:
            raise BackendProtocolError(
                "Backend threat report list failed validation."
            ) from exc

    def list_shared_threat_reports_raw(
        self,
        *,
        after_received_at: datetime | None = None,
        after_id: UUID | None = None,
        limit: int = 100,
    ) -> list[object]:
        """Fetch one page of shared reports without validating individual items.

        The synchronization layer validates every record independently so a
        single malformed item can be quarantined instead of blocking the page.
        """

        params: dict[str, object] = {"limit": limit}
        if after_received_at is not None:
            params["after_received_at"] = _utc_iso(after_received_at)
        if after_id is not None:
            params["after_id"] = str(after_id)
        body = self._get_json("/api/v1/agent/threat-reports", params=params)
        if not isinstance(body, list):
            raise BackendProtocolError("Backend returned a non-list JSON response.")
        return body

    def list_shared_threat_reports(
        self,
        *,
        after_received_at: datetime | None = None,
        after_id: UUID | None = None,
        limit: int = 100,
    ) -> list[ThreatReportRecord]:
        body = self.list_shared_threat_reports_raw(
            after_received_at=after_received_at,
            after_id=after_id,
            limit=limit,
        )
        try:
            return [ThreatReportRecord.model_validate(item) for item in body]
        except ValidationError as exc:
            raise BackendProtocolError(
                "Backend shared threat report list failed validation."
            ) from exc

    def get_node_public_identity(self, name: str) -> NodePublicIdentity:
        body = self._get_json(f"/api/v1/agent/nodes/{quote(name, safe='')}/identity")
        if not isinstance(body, dict):
            raise BackendProtocolError("Backend returned a non-object JSON response.")
        try:
            return NodePublicIdentity.model_validate(body)
        except ValidationError as exc:
            raise BackendProtocolError(
                "Backend node identity response failed validation."
            ) from exc

    def get_policy(self) -> PolicySnapshot:
        body = self._get_json("/api/v1/agent/policy")
        if not isinstance(body, dict):
            raise BackendProtocolError("Backend returned a non-object JSON response.")
        try:
            return PolicySnapshot.model_validate(body)
        except ValidationError as exc:
            raise BackendProtocolError(
                "Backend policy response failed validation."
            ) from exc

    def create_approval_request(
        self, payload: ApprovalRequestCreate
    ) -> ApprovalIngestResponse:
        body = self._post_json(
            "/api/v1/agent/mitigation/approval-requests",
            payload.model_dump(mode="json"),
        )
        try:
            return ApprovalIngestResponse.model_validate(body)
        except ValidationError as exc:
            raise BackendProtocolError(
                "Backend approval response failed validation."
            ) from exc

    def list_approvals(
        self,
        *,
        status: ApprovalStatus | None = None,
        limit: int = 500,
    ) -> list[ApprovalRecord]:
        params: dict[str, object] = {"limit": limit}
        if status is not None:
            params["status"] = status.value
        body = self._get_json("/api/v1/agent/mitigation/approvals", params=params)
        if not isinstance(body, list):
            raise BackendProtocolError("Backend returned a non-list JSON response.")
        try:
            return [ApprovalRecord.model_validate(item) for item in body]
        except ValidationError as exc:
            raise BackendProtocolError(
                "Backend approval list failed validation."
            ) from exc

    def submit_mitigation_event(
        self, payload: MitigationAuditEventCreate
    ) -> MitigationAuditIngestResponse:
        body = self._post_json(
            "/api/v1/agent/mitigation/events",
            payload.model_dump(mode="json"),
        )
        try:
            return MitigationAuditIngestResponse.model_validate(body)
        except ValidationError as exc:
            raise BackendProtocolError(
                "Backend mitigation audit response failed validation."
            ) from exc

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> BackendClient:
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()
