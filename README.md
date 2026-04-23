# API Security Analyzer

A curl-style CLI tool for API security testing. Provide a URL, mark the injection point with `*`, and let it run. Currently covers SQL Injection, Reflected XSS, and Rate Limiting.

---

## Installation

```bash
uv sync
# or
pip install httpx
```

---

## Quick Start

```bash
# Basic request
python main.py scan https://api.example.com/users

# SQL Injection, mark the field to test with *
python main.py scan http://localhost:5000/login -X POST -d '{"username":"admin*","password":"test"}' --mode sqli

# Reflected XSS
python main.py scan 'http://localhost:5000/search?q=test*' --mode xss

# Rate limit check, 50 concurrent requests, 10 workers
python main.py scan http://localhost:5000/login --mode rate_limit --workers 10

# Save output and persist findings to SQLite
python main.py scan https://example.com/api -m sqli -d '{"q":"test*"}' -o out.txt --db results.db
```

---

## OpenAPI / Spec Mode

Point the tool at an OpenAPI JSON or YAML spec, name the endpoint, and optionally target a single parameter. The tool resolves the full URL, builds the request body from the spec's schema examples, and runs the chosen scanner.

```bash
# SQLi on /login, target only the username field
python main.py spec --file public/openapi.json --endpoint login \
  --param username --mode sqli --base-url http://127.0.0.1:5000

# SQLi on /login, target ALL body parameters
python main.py spec --file public/openapi.json --endpoint login \
  --mode sqli --base-url http://127.0.0.1:5000

# Rate limit check via spec
python main.py spec --file public/openapi.json --endpoint login \
  --mode rate_limit --base-url http://127.0.0.1:5000

# XSS, short flags
python main.py spec -f public/openapi.json -e login -p q -m xss \
  --base-url http://127.0.0.1:5000
```

**Endpoint matching**, you can provide:
- The full path: `/login`
- The last path segment: `login`
- The operation summary (case-insensitive): `log in to the application`

**`--param` is optional.** When omitted, every body and query parameter gets the `*` injection marker.

---

## The `*` Marker

Place `*` in any parameter value to mark where payloads are injected. The tool strips it for the baseline request, then replaces it with each payload during testing.

```
username=admin*   →   admin' OR 1=1--
q=search*         →   search<script>alert(1)</script>
?id=1*            →   1' UNION SELECT NULL--
```

> Rate limit mode does not require a marker, it sends the request as-is.

---

## Modes

| Mode | What it does |
|---|---|
| `basic` | Sends the request and prints the response |
| `sqli` | Tests for error-based, boolean, union, auth bypass SQLi |
| `xss` | Tests for reflected XSS across script, attribute, and URI contexts |
| `rate_limit` | Sends a request burst, detects 429s, headers, latency spikes |

---

## Screenshots

**SQL Injection, Auth Bypass**
On a successful bypass, the session cookie is saved to `cookie.txt` automatically.

![SQLi demo](public/sqli-demo.png)

---

**Reflected XSS**
Detects when payloads like `<script>alert(1)</script>` are reflected back unencoded.

![XSS demo](public/xss-demo.png)

---

**Rate Limit Check**
Shows status code distribution, latency stats, and rate-limit headers across the burst.

![Rate limit demo](public/rate-limit-demo.png)

---

## Architecture

Each scanner receives an `HttpRequest`, injects payloads, and returns `List[TestResult]`. The orchestrator prints the final report. Adding a new scanner means creating one file and registering it in `orchestrator.py` and `models.py`.

The `openapi_loader` module sits between the `spec` subcommand and the orchestrator, it parses the spec and produces the same `CliConfig` that the `scan` subcommand produces, so the rest of the pipeline is unchanged.

Findings are optionally persisted to a SQLite database (`db.py`), pass `--db results.db` to any command to store payload, timestamp, mode, endpoint, param, severity, and result for every finding. The rate-limit burst uses `ThreadPoolExecutor` (`send_many` in `http_client.py`) so all requests fire concurrently.

---

## CLI Reference

### `scan`, direct URL mode

| Flag | Description |
|---|---|
| `-X` | HTTP method (`GET`, `POST`, etc.) |
| `-d` | Request body, JSON, form-encoded, `@file`, or `@-` for stdin |
| `-H` | Custom header, repeatable |
| `-b` | Send cookies (`name=value; name2=value2`) |
| `-c` | Save received cookies to file |
| `--mode` | `basic`, `sqli`, `xss`, `rate_limit` |
| `--rate-count` | Number of requests for rate limit test (default: 50) |
| `--workers` | Concurrent workers for rate-limit burst (default: 10) |
| `--db` | SQLite file to persist findings (e.g. `results.db`) |
| `-v` | Verbose output |
| `-o` | Save output to file |

### `spec`  OpenAPI mode

| Flag | Description |
|---|---|
| `-f` / `--file` | Path to OpenAPI JSON or YAML spec file |
| `-e` / `--endpoint` | Endpoint to test (path, last segment, or summary text) |
| `-p` / `--param` | Parameter to inject into (default: all) |
| `--base-url` | Override the server URL from the spec |
| `--mode` | Same as scan mode |
| `--rate-count` | Same as scan mode |
| `--workers` | Same as scan mode |
| `--db` | Same as scan mode |
| `-v` | Verbose output |
| `-o` | Save output to file |

---

## Future Improvements

- Command injection
- Path traversal
- JWT weak secret detection
