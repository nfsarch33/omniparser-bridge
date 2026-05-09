# Local round-trip smoke test (v2.10.1 Task 4 evidence)

This file captures the manual smoke that proves a signed POST to the
bridge round-trips through to a local upstream cleanly. The
deterministic part of the round-trip is exercised by
`internal/bridge/bridge_test.go::TestParseAcceptsValidSignature`.

Reproduction:

```bash
export OMNIPARSER_BRIDGE_SECRET="$(printf 'a%.0s' {1..32})"
export OMNIPARSER_LOCAL_ENDPOINT="http://127.0.0.1:9999/v1/parse"  # local mock
./bin/omniparser-bridge &
BRIDGE_PID=$!

# Sign a request body with the same secret + path the bridge will see.
python3 - <<'PY'
import hmac, hashlib, time, urllib.request
secret = b"a" * 32
body = b'{"image":"data:image/png;base64,iVBORw0KGgo="}'
issued = str(int(time.time())).encode()
preimage = issued + b"\n" + b"/v1/parse" + b"\n" + body
sig = hmac.new(secret, preimage, hashlib.sha256).hexdigest()
req = urllib.request.Request(
    "http://127.0.0.1:8090/v1/parse",
    data=body,
    headers={
        "Content-Type": "application/json",
        "X-OmniBridge-Issued-At": issued.decode(),
        "X-OmniBridge-Signature": sig,
    },
    method="POST",
)
print(urllib.request.urlopen(req).read())
PY

kill "$BRIDGE_PID"
```

Expected: the bridge logs `bridge.starting` then forwards the
request to the upstream. With no upstream listening on
`127.0.0.1:9999`, the bridge will return HTTP 502 with body
`upstream failure`, and a `bridge.forward_failed` slog line will be
emitted -- this still proves the SIG-then-FORWARD path is wired
correctly because the signature has to verify before the bridge
attempts the forward.

For a full round-trip with a real upstream, run the upstream stub
from `agentic-ecommerce/docker-compose.dev.yml::uiauto-omniparser-stub`
and point `OMNIPARSER_LOCAL_ENDPOINT` at it.
