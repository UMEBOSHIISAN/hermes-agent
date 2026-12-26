# external-approval — generic external approval transport

An approval transport changes **where a human (or an authority acting for one)
answers** a Hermes approval prompt. This plugin carries the prompt to an
operator-run HTTP approval service — a policy service, a ticketing system, a
security team's review queue — and brings its decision back. It contains no
policy: Hermes still owns detection, allowed scopes, request binding,
persistence, timeout policy and final authorization.

## Setup (two-step consent, like every transport)

```yaml
plugins:
  enabled: [external-approval]
  entries:
    external-approval:
      settings:
        endpoint: "https://approvals.example.invalid"   # base URL of your service
        token_env: EXTERNAL_APPROVAL_TOKEN              # secret holding the bearer token
        # poll_interval_seconds: 1                      # optional
        # poll_outage_seconds: 30                       # optional, see Protocol
        # require_provenance: true                      # optional, see Protocol
        # provenance_kinds: [surface_action]            # optional, see Protocol

security:
  approval:
    transport: external-http
    transport_fallback: deny        # default: a failed transport denies
    # transport_patterns: ["delete in root path"]   # optional, see the security docs
    # transport_timeout: 1800                        # optional, seconds
```

Authentication is never implicit, and there is no default token name. Set
`token_env` to the name of the secret (in the profile secret scope / `.env`)
holding the bearer token; it is sent as `Authorization: Bearer …`. A
configured token is required: if the secret cannot be read in the execution
context — for example where no profile secret scope is bound, as can happen
on worker threads of a multiplexed gateway — or is not set, the transport
fails explicitly and never falls back to an unauthenticated call. The
distinction is the topology: where the scope is bound on the presenting
thread (a standalone CLI or gateway process) the token resolves with this
plugin alone; the multiplexed-gateway case additionally needs the host to
run presentation under the caller's context. The credential read itself
is coupled to `agent.secret_scope`'s current surface (`get_secret`,
`UnscopedSecretError`) — the path the plugin house rules prescribe; if
that surface changes, this plugin changes with it. The coupling is
confined to a single import in `client.py`. Where no
credential can be bound, tokenless operation is available as an explicit
opt-in: omit `token_env`, set `allow_unauthenticated: true`, and use a
loopback endpoint — the transport enforces both conditions. Loopback is
reachability, not caller authentication: any process on the host can reach a
loopback service, so a tokenless service must decide for itself who may ask
and who may answer. The endpoint must be https, except http on loopback (a
local approval service on the same host).

## Protocol (v1)

Hermes is the client; the pending state lives in your service, so a decision
may arrive minutes after the request. The transport long-polls until just
short of the request deadline, and the host rejects a decision that
completes after its deadline — two separate statements: neither means the
host kills the transport's worker thread at the deadline.

```
POST {endpoint}/v1/approval-requests
Authorization: Bearer <token>
{
  "schema_version": 1,
  "request_id": "<host uuid>", "request_digest": "<sha256 hex>",
  "command": "<redacted display text>", "description": "<why this was flagged>",
  "pattern_key": "delete in root path", "pattern_keys": ["delete in root path"],
  "surface": "cli" | "gateway",
  "allowed_choices": ["once", "session", "always", "deny"],
  "timeout_seconds": 300
}
→ 202 Accepted (stored as pending; the body may be empty or a bound
  pending payload), or 200 with an immediate decision body. The pairing
  is enforced: a decided body on a 202, or a pending or empty body on a
  200, fails the transport.

GET {endpoint}/v1/approval-requests/{request_id}
→ { "request_id": "…", "request_digest": "…",
    "status": "pending" | "decided" | "expired",
    "choice": "once" | "session" | "always" | "deny",   // when decided
    "decided_by": "<your authority's identity string>", // when decided
    "provenance": { "kind": "surface_action" | "rule" | "user_quote",
                    "ref": "<cited record id>",
                    "digest": "<sha256 hex of the cited record>" } }
    // provenance: when decided and the service issues one
```

A decided body may cite its basis as a `provenance` object: the
approval-surface action that produced the decision (`surface_action`),
a standing rule (`rule`), or a recorded user utterance that a quote
release folded (`user_quote`) — in each case the `ref` of the cited
record and that record's SHA-256 `digest`. With the plugin setting
`require_provenance: true`, a decided payload without a well-formed
citation fails the transport (and therefore denies): no citation, no
approval. The setting must be an unquoted YAML boolean; any other value,
such as the string `"true"`, fails the transport before any request is
sent, rather than silently turning the check off. `provenance_kinds`
narrows which kinds are accepted: with `[surface_action]`, a decision that
rests on a standing rule or a quoted utterance fails the transport. It
needs `require_provenance: true`, and an empty list or an unknown kind
fails the transport too. The transport's check is shape-only — kind, non-empty ref,
64-char lowercase hex digest. It holds no store and cannot verify a
digest against the cited record; verifying the citation before folding
the decision is the service's own duty. The citation's kind and ref
(and the digest's first 12 chars) are written to the plugin's audit
log alongside `decided_by`.

Once a request is stored, a brief outage of the service (a restart, a
dropped connection) does not end it. A poll that gets no complete answer,
or HTTP 408, 429, 500, 502, 503 or 504, is repeated until the service has
been out for `poll_outage_seconds` (default 30, never past the request's
deadline); `0`, or a value no longer than the poll interval, fails on the
first missed poll. This only helps if the
service still knows the request after a restart: an unknown request (404)
fails at once, like every other answer that is not valid. The create call
is never repeated, so a service that is down when Hermes asks denies
immediately.

Every response body — including a `pending` one — must echo the request's
`request_id` and `request_digest` exactly, and the transport accepts a
decision only when `choice` is one of the request's `allowed_choices`. Any
mismatch, malformed body, other HTTP error, expiry or deadline overrun makes the
transport fail; the host records a transport failure and denies (with the
default `transport_fallback: deny`, no other surface ever sees the prompt).
A service failure is never reported as a human "deny" — the audit trail
keeps the two distinct, and the plugin logs the reason for the failure. The configured origin is the only trusted one: the
client refuses redirects, never routes a loopback endpoint through an
environment proxy, and caps response bodies. `decided_by` is your
authority's self-declared identity string (a user id, a queue name, a
ticket id) — not an authenticated one; this plugin logs it with control
characters stripped and the length capped. What the service receives is the
request JSON above (redacted display text, pattern keys, surface, allowed
choices, timeout); retention of, and access to, what the service receives
is the service operator's responsibility — the plugin cannot govern how
long the service keeps a request or a decision, nor who it shows them to.

## Minimal example service

A ~50-line demo that auto-decides from an environment variable — **not** a
real authority, just enough to exercise the protocol end to end:

```python
import json, os
from http.server import BaseHTTPRequestHandler, HTTPServer

STORE = {}
DECISION = os.environ.get("DEMO_DECISION", "deny")  # once|session|always|deny

class Handler(BaseHTTPRequestHandler):
    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        STORE[req["request_id"]] = req
        self._json(202, {"request_id": req["request_id"],
                         "request_digest": req["request_digest"], "status": "pending"})

    def do_GET(self):
        rid = self.path.rsplit("/", 1)[-1]
        req = STORE.get(rid)
        if req is None:
            return self._json(404, {"error": "unknown request"})
        self._json(200, {"request_id": rid, "request_digest": req["request_digest"],
                         "status": "decided", "choice": DECISION,
                         "decided_by": "demo-service"})

HTTPServer(("127.0.0.1", 8765), Handler).serve_forever()
```

Run it, point `endpoint` at `http://127.0.0.1:8765` (with
`allow_unauthenticated: true` — it is a loopback demo with no token), and
trigger a dangerous command: with `DEMO_DECISION=deny` (the default) the
command is blocked; with `DEMO_DECISION=once` it runs. The demo is a
single-threaded `HTTPServer`, which is enough because the transport polls
sequentially. A real service stores the request, notifies its authority
through its own channel, and flips the record to `decided` when the
authority answers.
