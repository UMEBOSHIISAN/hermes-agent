"""Behaviour tests for ``security.approval.transport_patterns`` jurisdiction.

Opt-in delta: when a non-builtin approval transport is selected AND a
finding's pattern key is listed in ``transport_patterns``, a smart-guardian
APPROVE no longer ends the gate — the request escalates to the selected
transport (the external authority). Smart DENY behaviour is unchanged, and an
empty/unset pattern list is stock behaviour everywhere. The guardian verdict
is stubbed (the subject is routing, not guardian judgment); detection,
presence, the gate, the transport validator and the config readers are real.
"""
import hermes_yaml as yaml
import pytest

import hermes_cli.config as hc
from approval import context as approval_context
from approval import gate as approval
from approval import prompt as approval_prompt
from hermes_cli.plugins import PluginContext, PluginManager, PluginManifest

COMMAND = "rm -rf /tmp/hermes-jurisdiction-fixture"
PATTERN_KEY = "delete in root path"  # first-match key for `rm -rf /<path>`

# Captured at import time, before any fixture patches the reader.
_REAL_GET_TRANSPORT_PATTERNS = approval_context._get_transport_patterns


def _context(manager):
    return PluginContext(
        PluginManifest(name="fixture", version="1.0.0", description="fixture"),
        manager,
    )


@pytest.fixture
def smart_gate(monkeypatch):
    """Interactive smart mode with a recording guardian and a recording
    ``external-http`` transport. Yields a state dict the test steers."""
    state = {"verdict": "approve", "transport_calls": [], "guardian_calls": []}
    session_key = "test-transport-jurisdiction"
    monkeypatch.setenv("HERMES_SESSION_KEY", session_key)
    monkeypatch.setenv("HERMES_INTERACTIVE", "1")
    for name in (
        "HERMES_EXEC_ASK",
        "HERMES_GATEWAY_SESSION",
        "HERMES_CRON_SESSION",
        "HERMES_YOLO_MODE",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(approval_context, "_get_approval_mode", lambda: "smart")
    monkeypatch.setattr(approval, "_YOLO_MODE_FROZEN", False)

    def guardian(command, *_args, **_kwargs):
        state["guardian_calls"].append(command)
        return state["verdict"]

    monkeypatch.setattr(approval, "_smart_verdict", guardian)

    manager = PluginManager()

    def present(request):
        state["transport_calls"].append(request)
        return request.respond(state.get("transport_choice", "once"))

    _context(manager).register_approval_transport("external-http", present)
    monkeypatch.setattr(approval_prompt, "get_plugin_manager", lambda: manager)
    monkeypatch.setattr(
        approval_context,
        "_get_approval_transport_config",
        lambda: ("external-http", None),
    )
    monkeypatch.setattr(
        approval_context, "_get_transport_patterns", lambda: [PATTERN_KEY]
    )
    approval.clear_session(session_key)
    approval._permanent_approved.clear()
    approval._denial_tally.clear()
    yield state
    approval.clear_session(session_key)
    approval._permanent_approved.clear()
    approval._denial_tally.clear()


def test_covered_pattern_guardian_approve_escalates_to_transport(smart_gate):
    result = approval.check_all_command_guards(COMMAND, "local")

    assert smart_gate["guardian_calls"] == [COMMAND]
    assert len(smart_gate["transport_calls"]) == 1
    assert result["approved"] is True
    assert not result.get("smart_approved")  # the transport decided, not the guardian


def test_covered_pattern_transport_deny_blocks(smart_gate):
    smart_gate["transport_choice"] = "deny"
    result = approval.check_all_command_guards(COMMAND, "local")

    assert len(smart_gate["transport_calls"]) == 1
    assert result["approved"] is False


def test_uncovered_pattern_guardian_approve_stays_final(smart_gate, monkeypatch):
    monkeypatch.setattr(
        approval_context, "_get_transport_patterns", lambda: ["some other class"]
    )
    result = approval.check_all_command_guards(COMMAND, "local")

    assert smart_gate["transport_calls"] == []
    assert result["approved"] is True
    assert result.get("smart_approved") is True


def test_patterns_set_but_builtin_transport_stays_final(smart_gate, monkeypatch):
    monkeypatch.setattr(
        approval_context,
        "_get_approval_transport_config",
        lambda: ("builtin", None),
    )
    result = approval.check_all_command_guards(COMMAND, "local")

    assert smart_gate["transport_calls"] == []
    assert result["approved"] is True
    assert result.get("smart_approved") is True


def test_default_empty_patterns_stay_stock_with_transport_selected(
    smart_gate, monkeypatch
):
    # Restore the REAL patterns reader: against the hermetic home (no config)
    # it returns [], so selecting a transport alone must not change smart
    # behaviour — the fixture's transport stays uncalled.
    monkeypatch.setattr(
        approval_context, "_get_transport_patterns", _REAL_GET_TRANSPORT_PATTERNS
    )
    assert approval_context._get_transport_patterns() == []

    result = approval.check_all_command_guards(COMMAND, "local")

    assert smart_gate["transport_calls"] == []
    assert result["approved"] is True
    assert result.get("smart_approved") is True


def test_guardian_deny_escalates_to_transport_as_one_shot_override(smart_gate):
    smart_gate["verdict"] = "deny"
    result = approval.check_all_command_guards(COMMAND, "local")

    assert len(smart_gate["transport_calls"]) == 1
    request = smart_gate["transport_calls"][0]
    # The owner override is one-shot only: no session/permanent choices.
    assert request.allowed_choices == ("once", "deny")
    assert result["approved"] is True  # transport said "once"


def test_guardian_deny_transport_deny_blocks(smart_gate):
    smart_gate["verdict"] = "deny"
    smart_gate["transport_choice"] = "deny"
    result = approval.check_all_command_guards(COMMAND, "local")

    assert len(smart_gate["transport_calls"]) == 1
    assert result["approved"] is False


# --- Config readers through the real loader ---------------------------------


@pytest.fixture
def config_home(tmp_path, monkeypatch):
    home = tmp_path / "hermes"
    home.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))
    hc._LOAD_CONFIG_CACHE.clear()
    yield home
    hc._LOAD_CONFIG_CACHE.clear()


def _write_config(home, text):
    (home / "config.yaml").write_text(text)
    hc._LOAD_CONFIG_CACHE.clear()


def test_readers_parse_transport_patterns_and_timeout(config_home):
    _write_config(
        config_home,
        "security:\n  approval:\n    transport: external-http\n"
        "    transport_patterns: ['Delete In Root Path', ' recursive delete ']\n"
        "    transport_timeout: 1800\n",
    )
    assert approval_context._get_transport_patterns() == [
        "delete in root path",
        "recursive delete",
    ]
    assert approval_context._get_transport_timeout() == 1800
    assert approval_context._transport_has_jurisdiction([PATTERN_KEY]) is True
    assert approval_context._transport_has_jurisdiction(["unrelated"]) is False


def test_jurisdiction_requires_non_builtin_transport(config_home):
    _write_config(
        config_home,
        "security:\n  approval:\n    transport: builtin\n"
        f"    transport_patterns: ['{PATTERN_KEY}']\n",
    )
    assert approval_context._transport_has_jurisdiction([PATTERN_KEY]) is False


def test_timeout_reader_rejects_invalid_values(config_home):
    _write_config(
        config_home,
        "security:\n  approval:\n    transport_timeout: 'soon'\n",
    )
    assert approval_context._get_transport_timeout() is None
    _write_config(
        config_home,
        "security:\n  approval:\n    transport_timeout: 0\n",
    )
    assert approval_context._get_transport_timeout() is None


def test_transport_timeout_extends_the_transport_deadline(config_home, monkeypatch):
    _write_config(
        config_home,
        "approvals:\n  timeout: 60\n"
        "security:\n  approval:\n    transport: external-http\n"
        "    transport_timeout: 1800\n",
    )
    seen = []
    manager = PluginManager()
    _context(manager).register_approval_transport(
        "external-http",
        lambda request: seen.append(request) or request.respond("once"),
    )
    monkeypatch.setattr(approval_prompt, "get_plugin_manager", lambda: manager)

    result = approval_prompt._present_with_selected_transport(
        command=COMMAND,
        description="recursive delete",
        pattern_key=PATTERN_KEY,
        pattern_keys=[PATTERN_KEY],
        session_key="session-a",
        surface="cli",
        allow_session=True,
        allow_permanent=True,
    )

    assert result["choice"] == "once"
    assert seen[0].timeout_seconds == 1800


def test_without_transport_timeout_the_approval_timeout_governs(
    config_home, monkeypatch
):
    _write_config(
        config_home,
        "approvals:\n  timeout: 60\n"
        "security:\n  approval:\n    transport: external-http\n",
    )
    seen = []
    manager = PluginManager()
    _context(manager).register_approval_transport(
        "external-http",
        lambda request: seen.append(request) or request.respond("once"),
    )
    monkeypatch.setattr(approval_prompt, "get_plugin_manager", lambda: manager)

    result = approval_prompt._present_with_selected_transport(
        command=COMMAND,
        description="recursive delete",
        pattern_key=PATTERN_KEY,
        pattern_keys=[PATTERN_KEY],
        session_key="session-a",
        surface="cli",
        allow_session=True,
        allow_permanent=True,
    )

    assert result["choice"] == "once"
    assert seen[0].timeout_seconds == 60


def test_transport_decision_carries_decided_by_vocabulary(config_home, monkeypatch):
    _write_config(
        config_home,
        "security:\n  approval:\n    transport: external-http\n",
    )
    manager = PluginManager()
    _context(manager).register_approval_transport(
        "external-http", lambda request: request.respond("once")
    )
    monkeypatch.setattr(approval_prompt, "get_plugin_manager", lambda: manager)

    import hermes_cli.lifecycle

    fired = []
    monkeypatch.setattr(
        hermes_cli.lifecycle,
        "invoke_hook",
        lambda hook_name, **kwargs: fired.append((hook_name, kwargs)),
    )

    result = approval_prompt._present_with_selected_transport(
        command=COMMAND,
        description="recursive delete",
        pattern_key=PATTERN_KEY,
        pattern_keys=[PATTERN_KEY],
        session_key="session-a",
        surface="cli",
        allow_session=True,
        allow_permanent=True,
    )

    assert result["choice"] == "once"
    post = [kwargs for name, kwargs in fired if name == "post_approval_response"]
    assert len(post) == 1
    assert post[0]["choice"] == "once"
    assert post[0]["decided_by"] == "transport:external-http"
