"""HTTP client for the external approval protocol (v1).

The transport is deliberately policy-free: it carries the host's immutable,
redacted :class:`~hermes_cli.approval_transport.ApprovalRequest` to the
operator's approval service and returns the service's correlated decision via
``request.respond(choice)``. The pending state lives in the service, so a
decision may arrive minutes after the request; ``present`` long-polls inside
the host-enforced deadline (``request.timeout_seconds``).

Anything that is not a valid correlated decision — HTTP error, malformed body,
request-id/digest mismatch, a choice the host did not offer, expiry, deadline —
raises :class:`TransportUnavailable`. The host records a transport failure and
denies. The transport never answers "deny" itself: a service failure is not a
human refusal, and the audit trail keeps the two distinct.

Protocol (the service is any HTTP service; Hermes is the client):

- ``POST {endpoint}/v1/approval-requests`` with the request JSON → ``202``
  (stored as pending) or ``200`` with an immediate decision body.
- ``GET {endpoint}/v1/approval-requests/{request_id}`` →
  ``{request_id, request_digest, status: pending|decided|expired,
  choice (when decided), decided_by (when decided)}``.

Configuration lives in this plugin's settings
(``plugins.entries.external-approval.settings``): ``endpoint`` (base URL;
https anywhere, http only for loopback), ``token_env`` (name of the secret
holding the bearer token, default ``EXTERNAL_APPROVAL_TOKEN``) and
``poll_interval_seconds`` (default 1).
"""

from __future__ import annotations

import ipaddress
import json
import logging
import time
import urllib.error
import urllib.parse
import urllib.request

from agent.secret_scope import get_secret

logger = logging.getLogger(__name__)

_SCHEMA_VERSION = 1
_DEFAULT_TOKEN_ENV = "EXTERNAL_APPROVAL_TOKEN"
_DEFAULT_POLL_INTERVAL_SECONDS = 1.0
_MAX_CALL_SECONDS = 10.0  # per HTTP call; the poll loop owns the overall deadline


class TransportUnavailable(RuntimeError):
    """The approval service could not produce a valid correlated decision."""


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _validate_endpoint(endpoint: str) -> str:
    """Normalize and vet the configured base URL: https anywhere, http only
    for loopback (a local approval service on the same host)."""
    parsed = urllib.parse.urlparse(endpoint)
    if parsed.scheme == "https" and parsed.hostname:
        return endpoint
    if parsed.scheme == "http" and parsed.hostname and _is_loopback(parsed.hostname):
        return endpoint
    raise TransportUnavailable(
        "external approval endpoint must be an https URL (http is allowed only for loopback)")


def _settings(ctx) -> tuple[str, str | None, float]:
    """(endpoint, token, poll_interval_seconds) from plugin settings + secret scope."""
    raw_endpoint = str(ctx.get_config("endpoint", "") or "").strip().rstrip("/")
    endpoint = _validate_endpoint(raw_endpoint) if raw_endpoint else ""
    token_env = str(ctx.get_config("token_env", _DEFAULT_TOKEN_ENV) or "").strip()
    token = (get_secret(token_env, "") or None) if token_env else None
    try:
        poll = float(ctx.get_config("poll_interval_seconds", _DEFAULT_POLL_INTERVAL_SECONDS))
    except (TypeError, ValueError):
        poll = _DEFAULT_POLL_INTERVAL_SECONDS
    return endpoint, token, min(max(poll, 0.05), 30.0)


def _request_body(request) -> dict:
    return {
        "schema_version": _SCHEMA_VERSION,
        "request_id": request.request_id,
        "request_digest": request.digest,
        "command": request.command,
        "description": request.description,
        "pattern_key": request.pattern_key,
        "pattern_keys": list(request.pattern_keys),
        "surface": request.surface,
        "allowed_choices": list(request.allowed_choices),
        "timeout_seconds": request.timeout_seconds,
    }


def _call(method: str, url: str, *, token: str | None, body: dict | None, deadline: float) -> dict:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TransportUnavailable("approval deadline exceeded before the service answered")
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=min(_MAX_CALL_SECONDS, remaining)) as resp:
            raw = resp.read()
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise TransportUnavailable(f"approval service call failed: {exc}") from exc
    if not raw:
        return {}
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise TransportUnavailable("approval service returned a malformed body") from exc
    if not isinstance(payload, dict):
        raise TransportUnavailable("approval service returned a malformed body")
    return payload


def _decision_from(payload: dict, request):
    """A validated decision for *payload*, None while pending. Raises on any
    binding failure: the echoed request id and digest must match the request
    exactly and the choice must be one the host offered."""
    for field, expected in (("request_id", request.request_id), ("request_digest", request.digest)):
        if field in payload and payload[field] != expected:
            raise TransportUnavailable(f"approval service decision is not bound to this request ({field})")
    status = payload.get("status")
    if status == "pending":
        return None
    if status == "expired":
        raise TransportUnavailable("approval service expired the request")
    if status != "decided":
        raise TransportUnavailable(f"approval service returned unknown status {status!r}")
    if payload.get("request_id") != request.request_id or payload.get("request_digest") != request.digest:
        raise TransportUnavailable("approval service decision is not bound to this request")
    choice = payload.get("choice")
    if choice not in request.allowed_choices:
        raise TransportUnavailable("approval service returned a choice the host did not offer")
    if payload.get("decided_by"):
        logger.info("External approval %s decided by %s: %s",
                    request.request_id, payload["decided_by"], choice)
    return request.respond(choice)


def make_present(ctx):
    """Build the ``present`` callable registered as the ``external-http`` transport.

    Settings are read per request, so config edits apply without a reload.
    With no endpoint configured the transport raises immediately — the host
    records a transport failure and denies; nothing is ever auto-approved.
    """

    def present(request):
        endpoint, token, poll_interval = _settings(ctx)
        if not endpoint:
            raise TransportUnavailable("external approval endpoint is not configured")
        # Finish inside the host deadline: a result the host has already
        # discarded cannot authorize anything, so stop polling just short of it.
        margin = max(0.25, min(2.0, request.timeout_seconds * 0.1))
        deadline = time.monotonic() + max(request.timeout_seconds - margin, 0.1)
        payload = _call("POST", f"{endpoint}/v1/approval-requests",
                        token=token, body=_request_body(request), deadline=deadline)
        decision = _decision_from(payload, request)
        while decision is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TransportUnavailable("approval service did not decide before the deadline")
            time.sleep(min(poll_interval, remaining))
            payload = _call("GET", f"{endpoint}/v1/approval-requests/{request.request_id}",
                            token=token, body=None, deadline=deadline)
            decision = _decision_from(payload, request)
        return decision

    return present
