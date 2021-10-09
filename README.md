# Canary Honeytoken Trap

A self-hosted deception platform for teams that want a tripwire in the places an intruder
actually looks: environment files, credential bundles, invoices, contracts and billing
databases. Every decoy carries an HMAC-signed honeytoken. Reading, opening, downloading or
using the decoy fires a beacon at this service, which records the client's network
fingerprint, raises an alert through a webhook or SMTP, and then slows the attacker down with
a tarpit that answers like an internal cloud control plane.

The project is deliberately small enough to audit: a Python 3.11+ service built on FastAPI and
SQLite (PostgreSQL optional), a Typer CLI for planting decoys, and a React console for the
incident response workflow. There is no telemetry phone-home, no external geolocation API and
no hosted dependency in the detection path.

## Why a signed honeytoken

A decoy that anyone can fabricate is noise. If an operator pastes a fake AWS key into a shared
document, an attacker can generate a thousand lookalike URLs and bury the real alert. Every
token here is bound to a record this service minted, signed with a key it holds, and tied to
one artifact kind and one issuance minute. A forged token fails verification in constant time
and is recorded as a suppressed event rather than an incident.

The design also assumes the attacker is curious and automated. Decoys are not obviously named
"honeypot"; the PDF is a plausible quarterly statement, the DOCX is a vendor agreement, and the
SQLite file has 48 synthetic customers with plans, subscriptions and an audit log. The token is
hidden where tooling naturally reads: a session token field, a dotenv variable, an external
document relationship, an API key row.

## Architecture

```mermaid
flowchart LR
    Operator[Operator CLI or console] -->|mint| Tokens[Token service]
    Tokens -->|HMAC token| Artifacts[Artifact builders]
    Artifacts -->|plant| Hosts[Hosts and repositories]
    Attacker[Attacker tooling] -->|reads decoy| Hosts
    Hosts -->|HTTP beacon| Beacon[Beacon listener]
    Beacon -->|verify MAC| Tokens
    Beacon -->|event| DB[(SQLite WAL or PostgreSQL)]
    Beacon -->|background task| Alerts[Alert dispatcher]
    Alerts --> Webhook[Webhook]
    Alerts --> Mail[SMTP]
    Attacker -->|enumerates| Tarpit[Tarpit control plane]
    Tarpit -->|delayed synthetic inventory| Attacker
    Tarpit -->|hit| DB
    Console[React incident console] -->|poll| Dashboard[Dashboard API]
    Dashboard --> DB
```

The deployment has one stateful component (the database) and one stateless ASGI app. Alert
delivery is a FastAPI background task, so a failing webhook never changes a beacon response.

## Threat model

In scope:

- An attacker with read access to a host, a backup, a repository or a shared drive finds a
  planted decoy and opens or uses it.
- Malware or an enumeration script parses a dotenv file, requests a PDF link target, follows a
  DOCX external relationship, or queries a decoy SQLite database.
- A proxy, scanner or credential-reuse tool probes the tarpit endpoints while looking for a
  cloud control plane.

Out of scope and explicitly not claimed:

- Kernel-level or hypervisor-level attackers who can observe this service directly.
- Detection of an attacker who never touches a decoy.
- Attribution. The platform records a peer address, a coarse registry bucket, a fingerprint
  hash and request metadata; it does not identify a person.
- Preventing exfiltration. A honeytoken detects use; it does not block it.

The service stores no request bodies, no credentials from decoys, no cookies and no
authorization header values. Header capture redacts any name containing authorization, cookie,
token, secret, api-key, password, credential or session, and any value containing a canary
prefix. That makes the event log useful for triage without turning it into a secret store.

## Token protocol

A wire token looks like this:

```text
cnry_5167e154_4OIOWCBX7FKBUK5FDUQ7ASNKUM
```

Construction, in order:

1. `token_id = secrets.token_hex(4)` gives 8 random hex characters. Identifiers are never
   sequential, so an attacker cannot enumerate the inventory.
2. `issued_minute = floor(unix_time / 60)` binds the token to a minute granularity.
3. The MAC is the first 128 bits of
   `HMAC-SHA256(signing_key, "<token_id>|<kind>|<issued_minute>")`.
4. The MAC is rendered as unpadded RFC 4648 base32, which is 26 characters for 16 bytes. The
   full token is `cnry_<id>_<base32>`.

Verification parses the token, loads the stored record by identifier, recomputes the MAC over
the record's kind and issued minute, and compares with `hmac.compare_digest`. It then checks
revocation and expiry. The base32 decoder also rejects non-canonical encodings, so an attacker
cannot flip unused padding bits to produce a token that decodes to the same bytes.

Why the MAC cannot be forged: the signing key is 32 random bytes generated on first use and
stored server-side; the attacker sees only one 128-bit MAC per token; and the record lookup
binds the identifier to the kind and time that are signed. A correct signature on a different
message is a 2^-128 event. Tokens minted before a rotation keep verifying because each token
row records the key identifier that signed it, and the key ring keeps retired keys readable.

Key rotation (`canary rotate-key`) retires the active key and creates the next one (k1, k2,
...). Set `CANARY_KEY_SECRET` to wrap key material with Fernet before it is written, so a
stolen database file alone cannot be used to mint or verify tokens. Losing or changing that
secret makes existing tokens unverifiable; that is intentional.

## Decoy artifacts

| Kind | File | How it triggers |
| --- | --- | --- |
| `env` | `production.env` | Dotenv-style file whose header comment points at `/t/<token>`; readers that resolve the rotation notice fire the beacon |
| `credentials` | `credentials.json` | Session token field contains the canary; using it against the beacon URL or any credential tooling fires the beacon |
| `pdf` | `quarterly-statement.pdf` | Hand-written PDF 1.7 with a link annotation and an `/OpenAction` URI pointing at `/b/<token>.gif` and `/t/<token>` |
| `docx` | `vendor-agreement.docx` | Real OOXML package with an external hyperlink relationship (`TargetMode="External"`) that leaks when the document is opened or analysed |
| `sqlite` | `billing-prod.sqlite` | Opens with `sqlite3`; 48 customers, subscriptions, API keys and an audit log; the token is an `api_keys.secret` row and the `triggers` view comment carries the beacon URL |

All five formats are asserted by the test suite. The PDF writer emits a correct xref table and
is verified by walking every object offset. The DOCX package is a valid zip with parsable XML
parts. The SQLite decoy passes `PRAGMA foreign_key_check` and contains deterministic synthetic
rows derived from the token, so two builds for the same token are byte-identical. Credential
material is derived with SHA-256 from the token; it is not random and is not copied from any
real account.

PDF note: the PDF specification has no mechanism for fetching a remote image. The document
therefore uses the two vectors viewers actually honour: an `/OpenAction` URI and a clickable
`/URI` link annotation, plus a visible verification endpoint line. The embedded 1x1 image
keeps the page visually plausible. This is a deliberate, documented limitation rather than a
claim that a PDF can load a remote pixel.

## Beacon capture

The beacon listener exposes:

- `GET /b/{token}.gif` and `GET /b/{token}.png` return a real 1x1 pixel with
  `Cache-Control: no-store`.
- `GET|POST /t/{token}` returns a plausible JSON acknowledgement with a ticket identifier.
- `GET /healthz` returns the service version and database backend, or HTTP 503 when the
  database cannot answer `SELECT 1`.

Every hit records the resolved peer address, the raw `X-Forwarded-For` only when the direct
peer is a trusted proxy, a reverse DNS name with a 250 ms timeout (failures become null),
method, path, query string, a redacted header map, user agent, Accept, Accept-Encoding,
Accept-Language, Referer, scheme and TLS metadata from trusted proxy headers, a coarse region
bucket, and a fingerprint.

The fingerprint formula is:

```text
fp = sha256(salt || newline || UA || newline || Accept || newline || Accept-Encoding || newline || Accept-Language)[:16 hex]
```

with salt taken from `CANARY_FINGERPRINT_SALT`. It is a correlation aid, not an identity:
two tools with the same header stack collide by design.

Unknown, malformed, revoked and expired tokens all receive the same pixel or JSON
acknowledgement. They are persisted as suppressed events with a reason and never page anyone,
so an attacker cannot distinguish a live decoy from a burned one.

Alerts are dispatched as background tasks. Webhook delivery uses `httpx` with up to three
attempts and exponential backoff capped at two seconds. SMTP delivery uses `smtplib` and is
enabled only when `SMTP_HOST` is set. Each channel attempt writes an `alerts` row with status
pending, sent or failed, the attempt count and the last error. A channel that fails is logged
and swallowed; the beacon response is unaffected.

## Tarpit

The tarpit mimics an internal cloud inventory API at `/api/v1/s3/buckets`,
`/api/v1/iam/users`, `/api/v1/secrets` and `/api/v1/ec2/instances`. Responses are derived
deterministically from `CANARY_TARPIT_SEED` and the endpoint, so the same fake account is
returned on every probe instead of obvious random noise. Every hit is inserted into
`tarpit_hits` before the response is delayed.

The progressive delay is:

```text
delay_ms = min(base_ms * growth ** step, cap_ms)
step     = prior hits from this address inside CANARY_TARPIT_WINDOW_SECONDS
```

Defaults are `base_ms=120`, `growth=1.45`, `cap_ms=4000`, so the first request waits
120 ms and the tenth waits the cap. The counter is an in-memory `OrderedDict` bounded to
10,000 addresses by default, protected by a lock, pruned lazily and evicting the least recently
used address under a spoofing flood. The sleep function is injectable, which keeps the tests
instant and lets deployments replace it with an async scheduler.

The tarpit is intentionally unauthenticated: it is bait. Do not expose it as a real control
plane, and do not place it on a network segment where its synthetic data could be mistaken for
production credentials by automated remediation.

## Threat score

The dashboard gauge is computed server-side and capped at 100:

```text
score = min(100, round(
    3.0 * min(active_events, 15)
  + 5.0 * min(distinct_tokens, 5)
  + 2.0 * min(distinct_fingerprints, 10)
  + 0.2 * min(tarpit_hits, 50)
  + 0.25 * min(suppressed_events, 20)
))
```

Levels: below 20 low, below 45 elevated, below 70 high, otherwise critical. The caps mean one
noisy source cannot pin the gauge by itself. The console polls `/api/stats` every five seconds
while healthy, backs off to a 60 second ceiling on failure, and resets after a successful
refresh. Pausing the feed stops polling without dropping the last snapshot.

## Quickstart

```bash
python3.12 -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"

# Plant a dotenv decoy and print its signed token.
canary plant --kind env --label "billing worker" --out ./decoys

# Serve the beacon listener, tarpit and dashboard API.
canary serve --host 127.0.0.1 --port 8080
```

In a second shell:

```bash
curl -s http://127.0.0.1:8080/healthz
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8080/b/<token>.gif
curl -s http://127.0.0.1:8080/api/stats
```

Build the console:

```bash
cd web
npm install --no-audit --no-fund
npm run dev    # http://127.0.0.1:5173, proxying /api, /b, /t and /healthz
npm run build  # typecheck and production bundle in web/dist
```

Or run both services with Docker Compose (PostgreSQL 16 plus the app, both with health
checks):

```bash
docker compose up --build
```

The Makefile wraps the common flows and honours a Python override:

```bash
make install
make test PYTHON=/path/to/venv/bin/python
make lint
make run
```

## Configuration

Every variable is read from the environment, validated at startup, and documented in
`.env.example`.

| Variable | Default | Purpose |
| --- | --- | --- |
| `CANARY_ENV` | `production` | Deployment label included in the redacted startup log |
| `CANARY_LOG_LEVEL` | `INFO` | JSON log level for the package logger |
| `CANARY_DATABASE_URL` | `sqlite:///./canary.db` | File-backed SQLite URL or `postgresql://` URL |
| `CANARY_PUBLIC_BASE_URL` | `http://127.0.0.1:8080` | Origin embedded in every artifact |
| `CANARY_BIND_HOST` | `127.0.0.1` | Default bind address for `canary serve` |
| `CANARY_BIND_PORT` | `8080` | Default bind port |
| `CANARY_TRUSTED_PROXIES` | `127.0.0.1/32,::1/128` | CIDRs allowed to set forwarded headers |
| `CANARY_REVERSE_DNS` | `true` | Enable PTR lookups on capture |
| `CANARY_DNS_TIMEOUT_MS` | `250` | Reverse DNS deadline |
| `CANARY_FINGERPRINT_SALT` | empty | Salt mixed into the fingerprint hash |
| `CANARY_TOKEN_TTL_MINUTES` | `10080` | Default token lifetime (7 days) |
| `CANARY_KEY_SECRET` | unset | Fernet wrapping secret for signing keys |
| `CANARY_ADMIN_TOKEN` | unset | Bearer token required by `/api/*` when set |
| `CANARY_CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Allowed console origins |
| `CANARY_WEBHOOK_URL` | unset | Webhook endpoint for active beacons |
| `CANARY_WEBHOOK_TIMEOUT_MS` | `3000` | Per-attempt webhook timeout |
| `CANARY_ALERT_MAX_ATTEMPTS` | `3` | Attempts per alert channel |
| `CANARY_ALERT_BACKOFF_BASE_MS` | `250` | First retry delay |
| `CANARY_ALERT_BACKOFF_CAP_MS` | `2000` | Retry delay ceiling |
| `SMTP_HOST` | unset | Enables the SMTP alert channel |
| `SMTP_PORT` | `587` | SMTP submission port |
| `SMTP_USERNAME` | unset | SMTP auth user |
| `SMTP_PASSWORD` | unset | SMTP auth password |
| `SMTP_FROM` | `canary@example.internal` | Alert sender |
| `SMTP_TO` | empty | Comma separated alert recipients |
| `SMTP_STARTTLS` | `true` | Upgrade the SMTP connection with STARTTLS |
| `SMTP_TIMEOUT_SECONDS` | `10` | SMTP socket timeout |
| `CANARY_TARPIT_BASE_MS` | `120` | First-hit delay |
| `CANARY_TARPIT_GROWTH` | `1.45` | Delay growth per prior hit, must exceed 1 |
| `CANARY_TARPIT_CAP_MS` | `4000` | Delay ceiling |
| `CANARY_TARPIT_WINDOW_SECONDS` | `300` | Rolling window for hit counting |
| `CANARY_TARPIT_MAX_IPS` | `10000` | LRU bound for the in-memory counter |
| `CANARY_TARPIT_SEED` | `20210914` | Deterministic synthetic inventory seed |
| `CANARY_TARPIT_ACCOUNT_ID` | `4172-8801-9930` | Account identifier used in ARNs and payloads |

## HTTP API

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/b/{token}.gif` | 1x1 GIF beacon, records the hit, returns the pixel |
| `GET` | `/b/{token}.png` | 1x1 PNG beacon, records the hit, returns the pixel |
| `GET` / `POST` | `/t/{token}` | Acknowledges a credential reference, records the hit |
| `GET` | `/healthz` | Database health and service version |
| `GET` | `/api/tokens` | Inventory with kind, state, timestamps and notes |
| `POST` | `/api/tokens` | Mint a token and return the artifact as base64 |
| `POST` | `/api/tokens/{id}/revoke` | Revoke a token; further hits are suppressed |
| `GET` | `/api/tokens/{id}/artifact` | Regenerate the artifact for a stored token |
| `GET` | `/api/events` | Beacon history, newest first, with limit, offset and status filters |
| `GET` | `/api/stats` | Token counts, event totals, 24 hourly buckets, fingerprints, regions and score |
| `GET` | `/api/v1/s3/buckets` | Deterministic synthetic bucket inventory |
| `GET` | `/api/v1/iam/users` | Deterministic synthetic IAM users |
| `GET` | `/api/v1/secrets` | Deterministic synthetic secret metadata |
| `GET` | `/api/v1/ec2/instances` | Deterministic synthetic EC2 inventory |

`/api/*` routes are guarded by `CANARY_ADMIN_TOKEN` when it is configured. Beacon and
tarpit routes are deliberately public. The OpenAPI document is served at `/docs`.

## CLI

```text
canary plant --kind <env|credentials|pdf|docx|sqlite> --label TEXT [--out DIR] [--ttl-minutes N]
canary list [--kind KIND] [--active-only] [--limit N]
canary revoke TOKEN_ID
canary rotate-key
canary events [--limit N]
canary serve [--host HOST] [--port PORT] [--reload]
```

`plant` mints the token, writes the artifact with mode 0640 and prints the token, path and
beacon URL. `list` never prints the wire token; `rotate-key` prints only the new key id.

## Security considerations

Honeytokens are a detection control, not a honeypot in the legal sense. Deploy them only on
systems you own or are explicitly authorised to monitor, and tell your legal and privacy teams
before you plant credentials that look real. Depending on jurisdiction, recording a source IP
address, reverse DNS name and user agent may be personal data; define a retention window,
restrict console access and document the lawful basis. The platform deliberately does not
record payloads, cookies or header credentials.

Operational guidance:

- Terminate TLS at a reverse proxy and list only that proxy in `CANARY_TRUSTED_PROXIES`.
  Forwarded headers from other peers are ignored.
- Set `CANARY_ADMIN_TOKEN` to a long random value whenever the API is reachable beyond
  loopback. The token is compared in constant time.
- Set `CANARY_KEY_SECRET` and store it outside the database. Without it, a database copy can
  be used to forge tokens; with it, the keys are sealed with Fernet.
- Treat the decoy files as sensitive. Do not commit them to source control, and rotate the
  planted token when a decoy is burned.
- Review the alert fan-out. A webhook that returns errors is recorded as failed, but it still
  consumes retry time in the background task pool.
- The tarpit holds attacker connections open. Run a bounded worker pool and a reverse proxy
  timeout so a flood cannot exhaust your own capacity.
- Revoked tokens still return pixels. That is deliberate: an attacker who notices a different
  response after revocation learns that the decoy is monitored.

SQL is fully parameterised for both backends, the SQLite file is created with the process
umask, artifacts are generated in a private temporary directory, and the CLI never shells out.
No secret is logged: the structured logger receives token identifiers, key identifiers and
event identifiers only.

## Performance and trade-offs

- SQLite runs in WAL mode with a five second busy timeout and one short-lived connection per
  operation. Writes remain serialised; that is fine for a beacon workload of tens of events per
  second. Use PostgreSQL and multiple workers for higher rates.
- The PostgreSQL path is import-guarded behind the postgres extra. Tests run on SQLite, and the
  adapter's placeholder translation is covered by unit tests; a live PostgreSQL integration
  test is deliberately out of scope for the offline suite.
- Alert delivery runs after the response as a background task. Retries use blocking sleeps in
  that worker thread, not in the event loop, and are capped by `CANARY_ALERT_MAX_ATTEMPTS`.
- The tarpit counter is an in-memory LRU. It is per-process, so two replicas keep independent
  counters; this is a deliberate trade-off against a shared Redis dependency.
- Artifact generation happens on demand. A PDF is about 2.3 KB, a DOCX about 2.5 KB and the
  SQLite decoy about 24 KB, so minting a hundred decoys does not stress the service.
- The console polls instead of using websockets. Five second polling is cheap, survives proxy
  restarts, and backs off under failure; websockets would add state and reconnect logic for
  little gain at this scale.
- The 24 hour sparkline is computed with one grouped query and filled in Python, keeping the
  SQL portable between SQLite and PostgreSQL.

## Tests

The Python suite is deterministic, offline and fast (about two seconds):

```bash
pytest -q
# 128 passed
```

It covers token minting, the documented MAC formula recomputed independently, tamper and
non-canonical padding rejection, revocation, expiry, key rotation, key sealing, configuration
validation, SQLite transactions and PostgreSQL driver detection, all five artifact formats,
beacon capture and redaction, forwarded-header trust, reverse DNS failure, webhook retries and
exhaustion, SMTP delivery and failure, tarpit delay growth and LRU eviction, dashboard
validation, statistics, admin authentication and the full CLI surface.

The TypeScript suite uses Vitest in a node environment and needs no DOM:

```bash
cd web
npx tsc --noEmit
npm run build
npx vitest run
# 26 passed
```

It covers polling backoff, timestamp and byte formatting, base64 decoding, the threat-level
thresholds and gauge geometry, the typed API client with injected fetch, and server-side
rendering of the gauge, timeline, inventory and status pill.

`make test` runs both suites. `make test PYTHON=/path/to/venv/bin/python` runs the Python
suite with a specific interpreter; no editable install is required because pytest is configured
with `pythonpath = ["."]`.

## Repository layout

```text
canary/
  config.py            validated environment settings
  db.py                SQLite WAL and optional PostgreSQL, portable SQL
  keys.py              signing key ring, rotation and Fernet sealing
  repository.py        parameterised SQL repositories
  rate_limit.py        bounded per-address tarpit counters
  scoring.py           threat score formula
  generators/
    tokens.py          mint, verify, revoke and export tokens
    artifacts.py       env, JSON, PDF, DOCX and SQLite decoy builders
  server/
    beacon.py           pixel and acknowledgement listener
    tarpit.py           delayed synthetic cloud inventory
    dashboard.py        JSON console API
    alerts.py           webhook and SMTP fan-out
    fingerprint.py      header capture, IP resolution and hashing
    geo.py              coarse registry buckets
    pixel.py            generated 1x1 GIF and PNG images
  runtime.py            composition root
  cli.py                Typer commands
server/app.py           ASGI factory entrypoint
web/                    React + Vite console
tests/                  pytest unit and integration suite
Dockerfile              app image with health check
docker-compose.yml      app plus PostgreSQL 16
```

## Limitations and non-goals

- No multi-tenancy, SSO or role model. One deployment protects one organisation's decoys.
- No automatic decoy distribution to hosts; operators plant files with the CLI or copy the
  downloads. Distribution is intentionally left to configuration management.
- No built-in TLS. Run behind a reverse proxy and configure trusted proxies.
- No guarantee that a viewer honours the PDF `/OpenAction`; the visible link and embedded text
  are the reliable vectors.
- The SQLite decoy's token fires when the key row is read or the view is queried, not when the
  file is simply opened.
- Region labels reflect registry allocation, not location. Do not use them for attribution.
- The dashboard API has no pagination beyond a bounded limit and offset; the inventory is meant
  for hundreds of decoys, not millions.

## License

MIT. See `LICENSE`.
