# omniparser-bridge

Tiny signed-HMAC HTTP proxy that lets MacBook agents talk to a wsl1
OmniParser worker without publishing the wsl1 endpoint on argv.

The bridge is the OmniParser counterpart to
`minimax-openai-bridge`: it terminates HMAC-SHA256 + replay-window
authentication and forwards the proxied body to a local OmniParser
process. MacBook callers reference the bridge by `runx` alias only;
the wsl1 IP / Tailscale name never appears in shell history.

## Surface

```text
GET  /healthz   -- liveness (200 OK)
POST /v1/parse  -- signed proxy to the local OmniParser worker
```

Request envelope (per call):

```text
X-OmniBridge-Issued-At: 1700000000              # unix seconds, UTC
X-OmniBridge-Signature: <64 lowercase hex>      # HMAC-SHA256
```

Canonical preimage (server side):

```text
"<unix-secs>\n<path-and-args>\n<body-bytes>"
```

The 32-byte minimum on `OMNIPARSER_BRIDGE_SECRET` mirrors the
ecommerce-stack `internal/adapter/signedurl` policy.

## Configuration

| Env var | Default | Purpose |
| --- | --- | --- |
| `OMNIPARSER_BRIDGE_PORT` | `8090` | Listen port. |
| `OMNIPARSER_BRIDGE_SECRET` | required | HMAC key (>= 32 bytes). |
| `OMNIPARSER_LOCAL_ENDPOINT` | required | Local OmniParser URL, e.g. `http://127.0.0.1:8501/v1/parse`. |
| `OMNIPARSER_BRIDGE_REPLAY_SECONDS` | `60` | Replay-window tolerance. |
| `OMNIPARSER_BRIDGE_TIMEOUT_SECONDS` | `30` | Per-request upstream budget. |
| `OMNIPARSER_BRIDGE_MAX_RETRIES` | `0` | Retries on transient upstream failures. |
| `OMNIPARSER_BRIDGE_RETRY_BACKOFF_MS` | `200` | Fixed delay between retries. |
| `OMNIPARSER_BRIDGE_SHUTDOWN_SECONDS` | `30` | Graceful drain budget on SIGTERM. |

## Deploy on wsl1

```bash
# wsl1 host (one shot)
export OMNIPARSER_BRIDGE_SECRET=$(openssl rand -hex 32)
export OMNIPARSER_LOCAL_ENDPOINT=http://127.0.0.1:8501/v1/parse
./bin/omniparser-bridge
```

systemd unit (preferred for 24/7 operation): drop the env vars in a
`/etc/omniparser-bridge.env` file with mode 0600 and reference it
from a `EnvironmentFile=` directive in the unit.

## Caller side (MacBook)

The bridge URL is resolved through a `runx` alias so the wsl1
endpoint never lands on argv:

```yaml
# ~/.config/runx/config.yaml
repos:
  omniparser-bridge:
    path: $HOME/Code/personal/omniparser-bridge
    identity: nfsarch33
forwards:
  omniparser-bridge:
    target: wsl1
    remote: 127.0.0.1:8090
    local:  127.0.0.1:18090
```

Tools that integrate with OmniParser (e.g.
`agentic-ecommerce/cmd/uiauto-compare`, `uiauto-framework`) honour
`OMNIPARSER_BRIDGE_URL=http://127.0.0.1:18090` -- the local-side
forward port. The forward is brought up via `runx tunnel` so the
remote IP stays opaque.

## Security notes

- HMAC-SHA256 + `crypto/subtle.ConstantTimeCompare` for timing-safe
  signature compares (`internal/signing/sign.go`).
- 60 s default replay window; clock-skew tolerated symmetrically.
- 8 MiB inbound body cap (`internal/bridge/bridge.go`,
  `MaxBodyBytes`) shields the upstream from large-blob DoS.
- `http.Server.ReadHeaderTimeout = 10s` prevents slow-loris.
- Upstream URL is validated at boot; the bridge fails loud rather
  than at first request.
- Distroless `static:nonroot` final image runs as UID 65532.

## Development

```bash
make test         # go test -race ./...
make vet
make build        # statically linked, trimpath, ldflags='-w -s'
make docker-build # multi-stage distroless image
```

## License

MIT, see [LICENSE](LICENSE).
