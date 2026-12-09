# dnslookup_app

A self-hostable web app for DNS lookups, like `dig`, in your browser or with curl. Running at **https://dns.suspiciousbytes.com**.

- Look up A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, SRV, PTR, DS, DNSKEY, HTTPS, SVCB and TLSA records.
- Enter an IP address to get its name (PTR).
- Internationalized names like `bücher.de` work.
- Choose between resolvers: Cloudflare, Google and Quad9 by default, each over encrypted DNS over TLS and over plain DNS, so you can compare. The page shows whether the resolver validated the answer with DNSSEC.
- Plain text for curl, JSON for scripts, HTML for browsers.
- One binary with Pico CSS built in. Nothing loads from a CDN.

## Use it with curl

```bash
curl https://dns.suspiciousbytes.com/example.com            # common records
curl https://dns.suspiciousbytes.com/example.com/mx         # one record type
curl https://dns.suspiciousbytes.com/example.com/mx,txt     # several types (at most 8)
curl https://dns.suspiciousbytes.com/8.8.8.8                # reverse lookup (PTR)
curl "https://dns.suspiciousbytes.com/example.com/a?short"  # only the values, like dig +short
curl "https://dns.suspiciousbytes.com/example.com/a?resolver=quad9"
curl -H "Accept: application/json" https://dns.suspiciousbytes.com/example.com
curl https://dns.suspiciousbytes.com                        # help
```

```text
; example.com. via cloudflare (1.1.1.1:853, DNS over TLS)
;; MX  NOERROR, 62 ms, DNSSEC validated

example.com.  300  IN  MX  0 .
```

In PowerShell, use `curl.exe`, or `Invoke-RestMethod https://dns.suspiciousbytes.com/example.com/mx`.

| Option | Meaning |
|---|---|
| `/{name}` | The common types: A, AAAA, CNAME, MX, NS, TXT, SOA, CAA. For an IP address: PTR. |
| `/{name}/{types}` | One or more types, separated by commas |
| `/lookup?name=…&type=…` | The same, as the form in the browser sends it |
| `?resolver=name` | Ask another resolver |
| `?short` | Only the values |
| `?format=json\|text\|html` | Override the `Accept` header |

The format follows the `Accept` header:
- `text/html` gets the web page.
- `application/json` gets JSON.
- Anything else, like curl's `*/*`, gets plain text.

Not-found names (NXDOMAIN) still return HTTP 200, with the status in the output. Errors return:
- 400 for invalid input
- 429 when you hit the rate limit
- 503 when the server is busy

## Security

- **No user-chosen DNS servers.** Visitors can only pick a resolver from the configured list, by name. The app can't be used to query internal DNS servers or to send traffic to other servers.
- **Strict input checks:**
  - Names must be valid hostnames: letters, digits, `-` and `_`, labels of at most 63 characters, at most 253 characters in total.
  - Only the record types listed above are allowed. `ANY`, `AXFR` and `IXFR` are refused.
- **Internal names are refused:**
  - names like `localhost`, `*.local`, `*.lan`, `*.internal`, `*.home.arpa` and `*.corp`
  - private, loopback and link-local addresses, also as reverse names like `10.in-addr.arpa`

  This keeps a resolver on your own network from revealing internal records. Set `BLOCK_INTERNAL_NAMES=false` to turn it off.
- **Safe output:**
  - Record values are cleaned of control characters, so a malicious TXT record can't send escape codes to your terminal.
  - HTML is escaped.
- **Abuse limits:**
  - a rate limit per visitor
  - a limit on lookups running at the same time
  - time limits on every query
  - EDNS buffer of 1232 bytes; answers too big for UDP are asked again over TCP
- **Web hardening:**
  - a strict Content Security Policy and other security headers
  - no cookies, no forms that change anything (everything is GET)
  - server timeouts
- **Private logs:** the logs record the route (`GET /{name}/{type}`), not the names that are looked up.
- **Container:** runs as a non-root user (UID 10001) on a read-only filesystem, with all capabilities dropped.

## Settings

Everything is optional. Settings are read from environment variables, or from a `.env` file in the working directory. Copy [.env.example](.env.example) to `.env` to start. `.env` is ignored by git and Docker.

| Variable | Default | Description |
|---|---|---|
| `SITE_TITLE` | `DNS lookup` | Title of the site |
| `SITE_URL` | | Public address, for links and the curl examples. Without it, the address of the request is used. |
| `PORT` | `8082` | Port to listen on. With docker compose the same port is used on the host. |
| `RESOLVERS` | Cloudflare, Google, Quad9 over TLS and plain DNS | Resolvers to choose from, see below |
| `DEFAULT_RESOLVER` | the first one | Resolver used when none is chosen |
| `BLOCK_INTERNAL_NAMES` | `true` | Refuse internal names and private addresses |
| `RATE_LIMIT_PER_MINUTE` | `30` | Lookups per minute per visitor, `0` turns it off |
| `RATE_LIMIT_BURST` | `10` | Lookups a visitor can do at once |
| `MAX_CONCURRENT_LOOKUPS` | `20` | Lookups running at the same time, for everyone |
| `QUERY_TIMEOUT_SECONDS` | `3` | Time limit for one DNS query |
| `TRUST_PROXY` | `false` | Use `X-Forwarded-For` for the visitor's address. Only behind a reverse proxy. |
| `TRUST_CLOUDFLARE` | `false` | Use `CF-Connecting-IP`. Only when the server can only be reached through Cloudflare. |
| `TINYLYTICS_SITE` | | [tinylytics](https://tinylytics.app) site ID, empty turns analytics off |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |

A mistake in the settings stops the app at startup, with a message that names the setting.

### Resolvers

```bash
RESOLVERS=cloudflare=1.1.1.1:853@tls#one.one.one.one,google=8.8.8.8:853@tls#dns.google,quad9=9.9.9.9:853@tls#dns.quad9.net,cloudflare-plain=1.1.1.1@udp,google-plain=8.8.8.8@udp,quad9-plain=9.9.9.9@udp
```

Each entry is `name=host:port@protocol#tls-server-name`:
- `protocol` is `udp` (plain DNS, with TCP for answers too big for UDP), `tcp` or `tls` (DNS over TLS). Plain DNS is not encrypted, so answers could be changed on the way; the page says so.
- The port defaults to 53, or 853 for TLS.
- DNS over TLS to an IP address needs `#tls-server-name`, so the certificate can be checked.

## Run it

### Without Docker

Needs [Go](https://go.dev/dl/) 1.26 or newer.

```bash
cp .env.example .env    # optional
go run ./cmd/dnslookup
# or build a binary:
go build -o dnslookup ./cmd/dnslookup
./dnslookup
```

PowerShell:

```powershell
Copy-Item .env.example .env   # optional
go run ./cmd/dnslookup
```

Open http://localhost:8082. When this folder is inside a Go workspace (a `go.work` file higher up), set `GOWORK=off` first (`$env:GOWORK = "off"` in PowerShell).

As a systemd service, after `go build -o /opt/dnslookup/dnslookup ./cmd/dnslookup`:

```ini
# /etc/systemd/system/dnslookup.service
[Unit]
Description=DNS lookup web app
After=network-online.target
Wants=network-online.target

[Service]
WorkingDirectory=/opt/dnslookup
ExecStart=/opt/dnslookup/dnslookup
EnvironmentFile=-/opt/dnslookup/.env
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

### With Docker

```bash
cp .env.example .env
docker compose up -d
```

The image is built by GitHub Actions and published as `ghcr.io/sbroekhoven/dnslookup_app`.
- A push to `main` builds `:latest`.
- A tag like `v1.0.0` builds `:1.0.0` and `:1.0`.

The container only listens on `127.0.0.1`, for a reverse proxy on the same machine.

To build the image yourself:

```bash
docker build -t dnslookup .
docker run --rm -p 8082:8082 --env-file .env dnslookup
```

### Behind a reverse proxy

Point the proxy at `127.0.0.1:PORT` and set `TRUST_PROXY=true`, so the rate limit uses the visitor's address instead of the proxy's. An nginx example:

```nginx
location / {
    proxy_pass http://127.0.0.1:8082;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

`/healthz` returns `ok` for monitoring.

## Development

```bash
go test ./...
go vet ./...
```

```
cmd/dnslookup/       main: reads settings, starts the server
internal/config/     settings from the environment and .env
internal/dnsquery/   input checks, record types, resolvers, DNS queries (miekg/dns)
internal/web/        routes, handlers, output formats, middleware, templates and CSS
```

Part of [suspiciousbytes.com](https://suspiciousbytes.com).
