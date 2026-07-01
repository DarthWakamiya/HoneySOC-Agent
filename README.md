# HoneySOC

A real-time monitoring and alerting agent for the [Cowrie SSH honeypot](https://github.com/cowrie/cowrie).
HoneySOC tails Cowrie's JSON event log as it's written, parses each event
into a structured Python object, and pushes a rich Discord embed notification
for every meaningful event connections, login attempts, and commands
executed by attackers, color-coded by severity.

Built as a Blue Team / SOC Analyst / Detection Engineering portfolio project,
with a modular architecture designed to grow into a full detection pipeline.

## Features

- **Real-time tailing** of `cowrie.json` no polling of the whole file, no
  reprocessing of historical events on restart, and automatic recovery from
  log rotation.
- **Structured parsing** of Cowrie events into typed dataclasses.
- **Severity classification**, including automatic escalation to `CRITICAL`
  when a session issues multiple commands in a row.
- **Rich Discord embeds**, color-coded by severity (green → yellow → orange →
  red).
- **Modular architecture** each concern (config, logging, parsing,
  notification, monitoring) lives in its own file with a narrow interface,
  so new integrations (GeoIP, AbuseIPDB, VirusTotal, Shodan, Telegram, a web
  dashboard, a database, Elastic Stack) can be added without rewriting
  existing code.
- **ASN Lookup**
- **Organization Lookup**
- **Country And City Lookup**
- **Offline GeoIP enrichment using MaxMind GeoLite2**

## Project Structure

```
HoneySOC/
├── agent/
│   ├── __init__.py
│   ├── config.py
│   ├── logger.py
│   ├── parser.py
│   ├── monitor.py
│   ├── notifier.py
│   ├── enrichment.py
│   ├── main.py
│   └── geoip/
│       └── .gitkeep
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

### File-by-file overview

| File | Responsibility |
|---|---|
| `config.py` | Loads a local `.env` file (via `python-dotenv`, without overriding real environment variables), then reads `COWRIE_LOG_PATH`, `DISCORD_WEBHOOK_URL`, and `LOG_LEVEL` into an immutable `Config` object and validates them at startup. |
| `logger.py` | One-time root logger configuration (`configure_logging`) plus a `get_logger(__name__)` helper used by every other module, so logging behavior is consistent everywhere. |
| `parser.py` | Defines `CowrieEvent`, `EventType`, and `Severity`. Converts raw JSON dicts into `CowrieEvent` instances, assigns baseline severity, and handles unknown event types gracefully. |
| `notifier.py` | Builds a Discord embed payload from a `CowrieEvent` and POSTs it to the configured webhook. This is the only file that knows Discord's payload format. |
| `monitor.py` | Owns the file-tailing logic: opens the log at its current end, polls for new lines, detects log rotation, skips invalid JSON, tracks per-session command counts for severity escalation, and dispatches parsed events to a callback. |
| `main.py` | Wires everything together: loads `.env` (if present), loads config, configures logging, builds the event handler (parse → notify), and runs the monitor loop until interrupted. |
| `enrichment.py` | GeoIP lookup using MaxMind |

## Requirements

- Python 3.10+
- A running Cowrie honeypot instance producing a JSON log (typically at
  `cowrie/var/log/cowrie/cowrie.json`)
- A Discord server where you can create an Incoming Webhook

## Installation

1. **Clone/copy the project** onto the machine that has access to Cowrie's
   log file (this can be the same host running Cowrie, or a host with the
   log directory mounted/shared).

2. **Create and activate a virtual environment:**

   ```bash
   python3 -m venv venv
   source venv/bin/activate      # On Windows: venv\Scripts\activate
   ```

3. **Install dependencies** (this includes `python-dotenv`, used to load the
   `.env` file described below):

   ```bash
   pip install -r requirements.txt
   ```

4. **Create your local `.env` file** from the provided example and fill in
   your Discord webhook (see [Configuration](#configuration) below):

   ```bash
   "cp .env.example .env" (Linux/MacOS)
   ```
   ```bash
   "copy .env.example .env" (For Windows)
   ```

   Then edit `.env` and set `DISCORD_WEBHOOK_URL` to your real webhook URL.
   `.env` is listed in `.gitignore` and will never be committed.

## Configuration

HoneySOC is configured through environment variables no secrets are
hardcoded or committed to source control. For local development, the
easiest way to supply them is via a `.env` file, which is loaded
automatically at startup using [`python-dotenv`](https://pypi.org/project/python-dotenv/).

| Variable | Required | Default | Description |
|---|---|---|---|
| `COWRIE_LOG_PATH` | No | `/home/cowrie/cowrie/var/log/cowrie/cowrie.json` | Absolute path to Cowrie's JSON log file. |
| `DISCORD_WEBHOOK_URL` | **Yes** | | Discord Incoming Webhook URL to post notifications to. |
| `LOG_LEVEL` | No | `INFO` | Agent's own log verbosity (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`). |

### Getting a Discord Webhook URL

1. In your Discord server, go to **Server Settings → Integrations → Webhooks**.
2. Click **New Webhook**, pick the channel that should receive alerts, and
   copy the **Webhook URL**.

### Using a `.env` file (recommended for local development)

1. Copy the example file:

   ```bash
   cp .env.example .env
   ```

2. Edit `.env` and fill in your real values:

   ```dotenv
   DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/xxxxxxxxxxxxxxxxxxxx/yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy
   COWRIE_LOG_PATH=/home/cowrie/cowrie/var/log/cowrie/cowrie.json
   LOG_LEVEL=INFO
   ```

3. Run the agent as usual `agent/main.py` loads `.env` automatically
   before configuration is read, so no extra steps or shell exports are
   required:

   ```bash
   python -m agent.main
   ```

`.env` is excluded from version control via `.gitignore`, so your webhook
URL and other secrets never get committed. Only `.env.example` (containing
placeholders, not real secrets) is tracked in the repository.

### Using real environment variables (recommended for production)

You can still export environment variables directly in your shell, or set
them via systemd, Docker, supervisord, or a secrets manager, exactly as
before:

```bash
export COWRIE_LOG_PATH="/home/cowrie/cowrie/var/log/cowrie/cowrie.json"
export DISCORD_WEBHOOK_URL="https://discord.com/api/webhooks/xxxxxxxxxxxxxxxxxxxx/yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy"
export LOG_LEVEL="INFO"
```

### Configuration priority

HoneySOC resolves each configuration value in this order, from highest to
lowest priority:

1. **Real OS environment variables** e.g. exported in your shell, or set
   by systemd/supervisord/Docker. These always win.
2. **Values from a local `.env` file**, loaded automatically at startup.
   `.env` values are only used for variables that aren't already set in the
   real environment.
3. **Built-in defaults** defined in `agent/config.py` (where applicable,
   e.g. `COWRIE_LOG_PATH` and `LOG_LEVEL`; `DISCORD_WEBHOOK_URL` has no
   default and is required).

This means `.env` is safe to use for local development without any risk of
accidentally overriding values that a production environment (systemd,
Docker, CI/CD secrets, etc.) has intentionally set.

If `DISCORD_WEBHOOK_URL` is missing or malformed, or `COWRIE_LOG_PATH`'s
parent directory doesn't exist, the agent will exit immediately with a clear
error message rather than failing silently later.

## Running

From the project root, with your virtual environment active and environment
variables set:

```bash
python -m agent.main
```

On startup you should see log output like:

```
2024-05-01 12:00:00 | INFO     | agent.main    | Starting HoneySOC agent.
2024-05-01 12:00:00 | INFO     | agent.main    | Watching Cowrie log: /home/cowrie/cowrie/var/log/cowrie/cowrie.json
2024-05-01 12:00:00 | INFO     | agent.monitor | Opened Cowrie log '...' at end of file (inode=123456).
2024-05-01 12:00:00 | INFO     | agent.monitor | HoneySOC monitor started. Watching for new Cowrie events...
```

The agent will now run indefinitely, and a Discord embed will appear in your
configured channel every time Cowrie logs a new connection, login attempt,
command, or session close. Stop it with `Ctrl+C` it shuts down cleanly.

### Running as a background service

For production use, run HoneySOC under a process supervisor such as
`systemd` or `supervisord` so it restarts automatically on crash or reboot.
A minimal `systemd` unit might look like:

```ini
[Unit]
Description=HoneySOC Cowrie Monitor
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/HoneySOC
Environment=COWRIE_LOG_PATH=/home/cowrie/cowrie/var/log/cowrie/cowrie.json
Environment=DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/...
Environment=LOG_LEVEL=INFO
ExecStart=/opt/HoneySOC/venv/bin/python -m agent.main
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

## GeoIP Enrichment

HoneySOC automatically enriches every attacker source IP with **Country**,
**City**, **ASN**, and **Organization (ISP)** data before sending the
Discord alert -- entirely offline, using local MaxMind GeoLite2 databases
(no online APIs, no API keys, no outbound lookups beyond the honeypot
itself). Private, loopback, and otherwise invalid IPs are skipped
automatically.

### Why the `.mmdb` files aren't in this repository

The `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb` database files are **not**
committed to version control, for two reasons:

- **Licensing** -- GeoLite2 databases are distributed under MaxMind's own
  license, which requires you to download them yourself via a (free)
  MaxMind account rather than redistributing them in a public repo.
- **Repository size** -- these databases are tens of megabytes each and
  change regularly; committing them would bloat the repo and go stale
  quickly.

### Downloading the databases

1. Create a free account at [maxmind.com](https://www.maxmind.com/en/geolite2/signup).
2. Under **Manage License Keys**, generate a license key.
3. From your account's **Download Files** page (or via `geoipupdate`),
   download:
   - `GeoLite2-City.mmdb`
   - `GeoLite2-ASN.mmdb`

### Where to place them

Place both files inside:

```
agent/geoip/
```

so the final layout looks like:

```
agent/geoip/GeoLite2-City.mmdb
agent/geoip/GeoLite2-ASN.mmdb
```

This directory is tracked in the repo (via a `.gitkeep` placeholder) so it
exists right after cloning, but the `.mmdb` files themselves are ignored by
`.gitignore` and must be downloaded separately as above.

### `.env` variables

| Variable | Required | Default | Description |
|---|---|---|---|
| `GEOIP_CITY_DB` | No | `agent/geoip/GeoLite2-City.mmdb` | Path to the local GeoLite2 City database. |
| `GEOIP_ASN_DB` | No | `agent/geoip/GeoLite2-ASN.mmdb` | Path to the local GeoLite2 ASN database. |

The agent validates at startup that both files exist at the configured
paths and will refuse to start (with a clear `ConfigError`) if either is
missing.

### Example `.env` configuration

```dotenv
DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/xxxxxxxxxxxxxxxxxxxx/yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy
COWRIE_LOG_PATH= Your Own Path (example: /home/john/cowrie/var/log/cowrie/log.json)
LOG_LEVEL=INFO
GEOIP_CITY_DB=agent/geoip/GeoLite2-City.mmdb
GEOIP_ASN_DB=agent/geoip/GeoLite2-ASN.mmdb
```

## Severity Model

| Event | Severity | Discord Color |
|---|---|---|
| `cowrie.session.connect` | LOW | 🟢 Green |
| `cowrie.session.closed` | LOW | 🟢 Green |
| `cowrie.login.failed` | MEDIUM | 🟡 Yellow |
| `cowrie.login.success` | HIGH | 🟠 Orange |
| `cowrie.command.input` | HIGH | 🟠 Orange |
| `cowrie.command.input` (3+ in one session) | CRITICAL | 🔴 Red |

## Extending HoneySOC

The architecture was designed so each future integration slots in cleanly:

- **GeoIP / AbuseIPDB / VirusTotal / Shodan**: add an `enrichment.py` module
  that takes a `CowrieEvent` and returns enrichment data; call it from
  `main.py`'s event handler before notifying, and add the extra fields to
  the embed in `notifier.py`.
- **Telegram**: add a `telegram_notifier.py` alongside `notifier.py` with a
  matching `send_event_notification(event, ...)` function, and call both
  from `main.py`.
- **SQLite/PostgreSQL**: add a `storage.py` module that persists each
  `CowrieEvent`; call it from the same event handler in `main.py`.
- **Web Dashboard**: build a separate read-only service that queries the
  database populated by `storage.py`.
- **Elastic Stack**: either ship the structured log lines from `logger.py`
  via Filebeat, or add an `elastic_notifier.py` that indexes events directly.

Because `config.py` centralizes settings and `parser.py` produces a single
uniform `CowrieEvent` type, none of these additions require touching
`monitor.py`'s core tailing logic.
