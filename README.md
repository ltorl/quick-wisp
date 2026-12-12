# quick-wisp

Single-file, zero-dependency [Wisp](https://github.com/MercuryWorkshop/wisp-protocol) (v1) server for Node.js, with TCP and UDP streams, plus a CORS proxy and an HTTPS proxy on the same port.

## Run

```sh
curl -fsSL https://cdn.jsdelivr.net/gh/ltorl/quick-wisp/wisp.js | node
```

Custom port:

```sh
curl -fsSL https://cdn.jsdelivr.net/gh/ltorl/quick-wisp/wisp.js | node - --port 6001
```

## Proxies (same port)

- **CORS proxy:** `http://<ip>:<port>/https://example.com/page` (or `/?url=https://...`). Any method, request bodies forwarded, `Access-Control-Allow-Origin: *`, preflights answered, redirects kept inside the proxy.
- **HTTPS proxy:** set `http://<ip>:<port>` as your HTTP/HTTPS proxy (`curl -x http://localhost:8080 https://example.com`). Uses `CONNECT` tunnels; plain `http://` proxying works too.

Listens on `0.0.0.0` by default, so it is reachable on `127.0.0.1`, `localhost` and your LAN IP (e.g. `192.168.1.106`). Wisp URL: `ws://<ip>:<port>/`. Plain HTTP requests get `:D`.

## Options

| flag | env | default |
|------|-----|---------|
| `--port` | `PORT` | `8080` |
| `--host` | `HOST` | `0.0.0.0` |
| `--workers` | `WORKERS` | one per CPU core, up to 4 (each uses ~50 MB RAM; `1` = single process) |
| `--cert` / `--key` | `TLS_CERT` / `TLS_KEY` | off (PEM paths; enables https/wss) |

## Multi-core

By default one worker process runs per CPU core (up to 4; set `--workers` for more) and new connections are handed out round-robin. A single Wisp connection (one browser tab/client) always stays on one core, so this helps when several clients use the server at once. When piped (`curl | node`) the program writes its own source to a temp folder for the workers and deletes it on exit.

Requires Node 14+.
