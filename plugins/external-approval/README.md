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
        token_env: EXTERNAL_APPROVAL_TOKEN              # secret scope / .env name (optional)
        # poll_interval_seconds: 1                      # optional

security:
  approval:
    transport: external-http
    transport_fallback: deny        # default: a failed transport denies
    # transport_patterns: ["delete in root path"]   # optional, see the security docs
    # transport_timeout: 1800                        # optional, seconds
```

Put the bearer token in the profile `.env` under the `token_env` name
(default `EXTERNAL_APPROVAL_TOKEN`); it is sent as `Authorization: Bearer …`.
The endpoint must be https, except http on loopback (a local approval service
on the same host).

## Protocol (v1)

Hermes is the client; the pending state lives in your service, so a decision
may arrive minutes after the request (the transport long-polls inside the
host-enforced deadline).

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
→ 202 Accepted (stored as pending), or 200 with an immediate decision body

GET {endpoint}/v1/approval-requests/{request_id}
→ { "request_id": "…", "request_digest": "…",
    "status": "pending" | "decided" | "expired",
    "choice": "once" | "session" | "always" | "deny",   // when decided
    "decided_by": "<your authority's identity string>" } // when decided
```

The transport accepts a decision only when the echoed `request_id` and
`request_digest` match the request exactly and `choice` is one of the
request's `allowed_choices`. Any mismatch, malformed body, HTTP error, expiry
or deadline overrun makes the transport fail; the host records a transport
failure and denies (with the default `transport_fallback: deny`, no other
surface ever sees the prompt). A service failure is never reported as a human
"deny" — the audit trail keeps the two distinct. `decided_by` is your
authority's own identity string (a user id, a queue name, a ticket id); the
service and this plugin record it for audit.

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

Run it, point `endpoint` at `http://127.0.0.1:8765`, and trigger a dangerous
command: with `DEMO_DECISION=deny` (the default) the command is blocked; with
`DEMO_DECISION=once` it runs. A real service stores the request, notifies its
authority through its own channel, and flips the record to `decided` when the
authority answers.
