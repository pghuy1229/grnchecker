# grnchecker

HTTP API bridge (`garena_api.py`) wrapping the `garena.py` TCP/XTEA/Protobuf engine so HTTP clients and OpenBullet configs can query `/api/login` and `/api/health`.

## Files

- `garena_api.py` — Threaded HTTP server (`ThreadingHTTPServer`) exposing `/api/health` and `/api/login` (`GET` & `POST`).
- `garena.py` — Core TCP/Protobuf/XTEA client engine.
- `Procfile` — Render / Heroku start command (`web: python garena_api.py --host 0.0.0.0 --no-proxy`).
- `requirements.txt` — Python dependencies (`requests`, `cryptography`).

## Local Setup

```bash
pip install -r requirements.txt
python garena_api.py --host 0.0.0.0 --port 5832 --no-proxy
```

### CLI Options

| Flag | Default | Description |
|---|---|---|
| `--host` | `0.0.0.0` | Bind address |
| `--port` | `$PORT` or `5832` | Listening port |
| `--proxy-file` | `./proxies.txt` | Optional proxy list file |
| `--no-proxy` | `false` | Disable proxy rotation (direct mode) |
| `--info` | `0` | Set `1` to fetch extended account metadata by default |
| `--quiet` | `false` | Reduce console request logging |

## API Endpoints

### `GET /api/health`

Returns service status and active engine configuration:

```json
{"ok": true, "engine": "garena.py", "proxies": 0, "rotation": false, "info_default": false}
```

### `GET` or `POST /api/login`

Query / JSON parameters (aliases supported):

- `username` (`user`, `account`, `u`)
- `password` (`pass`, `p`)
- `proxyhttp` (`proxy`, `proxy_http`, optional)
- `info` (`0` or `1`, default `0`)
- `timeout` (seconds, default `15`)

Example:

```text
GET /api/login?username=<USERNAME>&password=<PASSWORD>&info=0
```

Also supports path form: `/api/login/<username>/<password>`.

### Response Status Codes (`code`)

| `code` | Meaning |
|---|---|
| `0` | Success (`HIT`) — includes `session_key`, `sso_key`, and optional profile fields |
| `101` | Invalid password |
| `105` | Account not found / invalid username |
| `173` | Account banned |
| `174` | Security banned |
| `3` | Captcha required (retry) |
| `-1` | Network / proxy / timeout error (retry) |
