"""Behaviour tests for the bundled ``external-approval`` plugin.

The plugin is loaded through real plugin discovery (temp ``HERMES_HOME``,
config-file enablement) and its ``external-http`` transport is driven through
the host's ``invoke_approval_transport`` validator against a scripted approval
service on 127.0.0.1. Every failure mode must fail closed: the host records a
transport failure and the decision is deny — never an approval.
"""
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import hermes_yaml as yaml
import pytest

import hermes_cli.config as hc
from hermes_cli.approval_transport import (
    ApprovalRequest,
    invoke_approval_transport,
)
from hermes_cli.plugins import PluginManager


class _ServiceState:
    def __init__(self):
        self.mode = "approve"
        self.posts = []
        self.authorizations = []
        self.get_counts = {}


def _make_handler(state):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # keep test output clean
            pass

        def _send_json(self, code, payload):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            state.authorizations.append(self.headers.get("Authorization"))
            try:
                body = json.loads(raw.decode("utf-8"))
            except Exception:
                body = {}
            state.posts.append(body)
            self._send_json(202, {
                "request_id": body.get("request_id"),
                "request_digest": body.get("request_digest"),
                "status": "pending",
            })

        def do_GET(self):
            request_id = self.path.rsplit("/", 1)[-1]
            count = state.get_counts.get(request_id, 0) + 1
            state.get_counts[request_id] = count
            posted = next(
                (p for p in state.posts if p.get("request_id") == request_id), {}
            )
            base = {
                "request_id": request_id,
                "request_digest": posted.get("request_digest"),
            }
            mode = state.mode
            if mode == "always_pending" or (
                mode == "pending_then_approve" and count < 3
            ):
                self._send_json(200, {**base, "status": "pending"})
            elif mode == "expired":
                self._send_json(200, {**base, "status": "expired"})
            elif mode == "wrong_digest":
                self._send_json(200, {
                    **base, "status": "decided", "choice": "once",
                    "request_digest": "f" * 64, "decided_by": "test-authority",
                })
            elif mode == "wrong_id":
                self._send_json(200, {
                    **base, "status": "decided", "choice": "once",
                    "request_id": "not-the-request", "decided_by": "test-authority",
                })
            elif mode == "disallowed":
                self._send_json(200, {
                    **base, "status": "decided", "choice": "always",
                    "decided_by": "test-authority",
                })
            elif mode == "deny":
                self._send_json(200, {
                    **base, "status": "decided", "choice": "deny",
                    "decided_by": "test-authority",
                })
            else:  # approve / pending_then_approve (count >= 3)
                self._send_json(200, {
                    **base, "status": "decided", "choice": "once",
                    "decided_by": "test-authority",
                })

    return Handler


@pytest.fixture
def service():
    state = _ServiceState()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield state, f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


@pytest.fixture
def plugin_home(tmp_path, monkeypatch):
    home = tmp_path / "hermes"
    home.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))
    yield home
    hc._LOAD_CONFIG_CACHE.clear()


def _write_config(home, settings=None, enabled=True):
    entries = {}
    if settings is not None:
        entries["external-approval"] = {"settings": settings}
    config = {
        "plugins": {
            "enabled": ["external-approval"] if enabled else [],
            "entries": entries,
        }
    }
    (home / "config.yaml").write_text(yaml.safe_dump(config))
    hc._LOAD_CONFIG_CACHE.clear()


def _load_transport(home, settings, enabled=True):
    _write_config(home, settings=settings, enabled=enabled)
    manager = PluginManager()
    manager.discover_and_load()
    return manager.get_approval_transport("external-http")


def _request(**overrides):
    kwargs = dict(
        command="rm -rf /tmp/hermes-external-approval-test",
        description="recursive delete",
        pattern_key="recursive delete",
        pattern_keys=("recursive delete",),
        session_key="session-a",
        surface="cli",
        allow_session=True,
        allow_permanent=True,
        timeout_seconds=5,
    )
    kwargs.update(overrides)
    return ApprovalRequest.create(**kwargs)


def _settings(endpoint):
    return {"endpoint": endpoint, "poll_interval_seconds": 0.05}


def test_transport_registers_through_real_discovery(service, plugin_home):
    _state, endpoint = service
    registered = _load_transport(plugin_home, _settings(endpoint))
    assert registered is not None
    assert registered.name == "external-http"


def test_plugin_not_enabled_registers_nothing(service, plugin_home):
    _state, endpoint = service
    registered = _load_transport(plugin_home, _settings(endpoint), enabled=False)
    assert registered is None


def test_service_approve_approves_and_binds_identity(service, plugin_home, monkeypatch):
    state, endpoint = service
    monkeypatch.setenv("EXTERNAL_APPROVAL_TOKEN", "test-token")
    registered = _load_transport(plugin_home, _settings(endpoint))
    request = _request()
    result = invoke_approval_transport(registered.present, request, timeout_seconds=5)

    assert result.choice == "once"
    assert result.failure is None
    assert len(state.posts) == 1
    posted = state.posts[0]
    assert posted["schema_version"] == 1
    assert posted["request_id"] == request.request_id
    assert posted["request_digest"] == request.digest
    assert posted["command"] == request.command
    assert posted["pattern_keys"] == ["recursive delete"]
    assert posted["allowed_choices"] == list(request.allowed_choices)
    assert state.authorizations == ["Bearer test-token"]


def test_service_deny_denies(service, plugin_home):
    state, endpoint = service
    state.mode = "deny"
    registered = _load_transport(plugin_home, _settings(endpoint))
    result = invoke_approval_transport(
        registered.present, _request(), timeout_seconds=5
    )
    assert result.choice == "deny"
    assert result.failure is None


def test_pending_then_approve_within_window(service, plugin_home):
    state, endpoint = service
    state.mode = "pending_then_approve"
    registered = _load_transport(plugin_home, _settings(endpoint))
    request = _request()
    result = invoke_approval_transport(registered.present, request, timeout_seconds=5)
    assert result.choice == "once"
    assert result.failure is None
    assert state.get_counts[request.request_id] >= 3


def test_unreachable_endpoint_fails_closed(plugin_home):
    # Port 1 on loopback is closed; the transport must raise, and the host
    # validator must turn that into a deny with a recorded failure.
    registered = _load_transport(plugin_home, _settings("http://127.0.0.1:1"))
    result = invoke_approval_transport(
        registered.present, _request(), timeout_seconds=5
    )
    assert result.choice == "deny"
    assert result.failure == "error"


def test_wrong_digest_decision_is_rejected(service, plugin_home):
    state, endpoint = service
    state.mode = "wrong_digest"
    registered = _load_transport(plugin_home, _settings(endpoint))
    result = invoke_approval_transport(
        registered.present, _request(), timeout_seconds=5
    )
    assert result.choice == "deny"
    assert result.failure is not None


def test_wrong_request_id_decision_is_rejected(service, plugin_home):
    state, endpoint = service
    state.mode = "wrong_id"
    registered = _load_transport(plugin_home, _settings(endpoint))
    result = invoke_approval_transport(
        registered.present, _request(), timeout_seconds=5
    )
    assert result.choice == "deny"
    assert result.failure is not None


def test_choice_outside_allowed_set_is_rejected(service, plugin_home):
    state, endpoint = service
    state.mode = "disallowed"
    registered = _load_transport(plugin_home, _settings(endpoint))
    # One-shot request: "always" is not among the offered choices.
    request = _request(allow_session=False, allow_permanent=False)
    assert "always" not in request.allowed_choices
    result = invoke_approval_transport(registered.present, request, timeout_seconds=5)
    assert result.choice == "deny"
    assert result.failure is not None


def test_expired_request_fails_closed(service, plugin_home):
    state, endpoint = service
    state.mode = "expired"
    registered = _load_transport(plugin_home, _settings(endpoint))
    result = invoke_approval_transport(
        registered.present, _request(), timeout_seconds=5
    )
    assert result.choice == "deny"
    assert result.failure is not None


def test_deadline_without_decision_fails_closed(service, plugin_home):
    state, endpoint = service
    state.mode = "always_pending"
    registered = _load_transport(plugin_home, _settings(endpoint))
    request = _request(timeout_seconds=2)
    started = time.monotonic()
    result = invoke_approval_transport(registered.present, request, timeout_seconds=2)
    elapsed = time.monotonic() - started
    assert result.choice == "deny"
    assert result.failure is not None
    assert elapsed < 10  # the plugin gives up at its own deadline, not the host's cap


def test_missing_endpoint_fails_closed(plugin_home):
    registered = _load_transport(plugin_home, {})
    assert registered is not None  # registration itself is inert without config
    result = invoke_approval_transport(
        registered.present, _request(), timeout_seconds=5
    )
    assert result.choice == "deny"
    assert result.failure == "error"
