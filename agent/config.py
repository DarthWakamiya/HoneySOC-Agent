"""
config.py
 
Centralized configuration for the HoneySOC agent.
 
This module loads configuration values from environment variables (with
sensible defaults) and exposes them through a single immutable Config
dataclass instance. Keeping configuration in one place makes it trivial to
add new settings later (e.g. AbuseIPDB API keys, database DSNs, Telegram
tokens) without touching business logic elsewhere in the codebase.
 
Environment variables are used instead of hardcoded values so that the same
codebase can run in development, staging, and production without code
changes, and so that secrets (like the Discord webhook URL) never need to be
committed to source control.
 
Configuration source and precedence
------------------------------------
HoneySOC loads configuration from three possible sources, in this order of
priority (highest first):
 
    1. Real OS environment variables (e.g. exported in the shell, or set by
       systemd/supervisord/Docker).
    2. Values defined in a local `.env` file (loaded via `python-dotenv`).
    3. Hardcoded defaults defined in this module (where applicable).
 
In other words: if a variable is already present in the process environment,
it always wins and the `.env` file is never allowed to override it. This
makes `.env` safe to use for local development while still letting
production deployments (systemd, Docker, CI/CD secrets managers, etc.) fully
control configuration the traditional way, without any code changes.
 
The actual loading of the `.env` file happens in `load_dotenv_config()`,
which should be called once, as early as possible, at application startup
(see `main.py`). `config.py` itself never reads `.env` directly -- it only
ever reads from `os.environ`, which keeps this module simple and keeps the
"where did this value come from" question answered in exactly one place.
"""
 
from __future__ import annotations
 
import os
from dataclasses import dataclass
from pathlib import Path
 
from dotenv import load_dotenv
 
 
def load_dotenv_config(dotenv_path: str | Path | None = None) -> None:
    """
    Load variables from a `.env` file into the process environment.
 
    This must be called once, before `load_config()`, so that `.env` values
    are visible to `os.environ.get(...)` calls below.
 
    Crucially, `override=False` (the `python-dotenv` default) is used here,
    which guarantees that any variable already set in the real OS
    environment is left untouched. This is what implements the required
    precedence: real environment variables always win over `.env` values.
 
    If no `.env` file is found, this is a no-op -- HoneySOC falls back to
    real environment variables and/or built-in defaults, exactly as it did
    before `.env` support was added. A missing `.env` file is therefore not
    an error; it's a perfectly valid production configuration (e.g. when
    secrets are injected as real environment variables by systemd).
 
    Args:
        dotenv_path: Optional explicit path to a `.env` file. When omitted,
            `python-dotenv` searches for a `.env` file starting in the
            current working directory and walking upward, which is the
            standard, expected behavior for this kind of tool.
    """
    load_dotenv(dotenv_path=dotenv_path, override=False)
 
 
class ConfigError(Exception):
    """Raised when the agent configuration is invalid or incomplete."""
 
 
@dataclass(frozen=True)
class Config:
    """
    Immutable configuration container for the HoneySOC agent.
 
    Attributes:
        cowrie_log_path: Absolute path to the Cowrie JSON log file
            (typically cowrie.json or cowrie.json.log) that will be tailed
            in real time.
        discord_webhook_url: Discord webhook URL used to deliver embed
            notifications.
        log_level: Logging verbosity for the agent itself (e.g. "INFO",
            "DEBUG", "WARNING").
        geoip_city_db: Path to the local MaxMind GeoLite2-City.mmdb
            database, used to resolve country/city for attacker IPs.
        geoip_asn_db: Path to the local MaxMind GeoLite2-ASN.mmdb
            database, used to resolve ASN/organization for attacker IPs.
    """
 
    cowrie_log_path: Path
    discord_webhook_url: str
    log_level: str
    geoip_city_db: Path
    geoip_asn_db: Path
 
    def validate(self) -> None:
        """
        Validate configuration values, raising ConfigError on problems.
 
        This is deliberately separate from __post_init__ so that the caller
        controls exactly when validation happens (e.g. main.py can decide
        to fail fast at startup with a clear error message rather than
        deep inside some unrelated code path).
        """
        if not self.discord_webhook_url:
            raise ConfigError(
                "DISCORD_WEBHOOK_URL is not set. "
                "Set it as an environment variable before starting the agent."
            )
 
        if not self.discord_webhook_url.startswith("https://discord.com/api/webhooks/"):
            raise ConfigError(
                "DISCORD_WEBHOOK_URL does not look like a valid Discord "
                "webhook URL. Expected it to start with "
                "'https://discord.com/api/webhooks/'."
            )
 
        valid_log_levels = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        if self.log_level.upper() not in valid_log_levels:
            raise ConfigError(
                f"LOG_LEVEL '{self.log_level}' is invalid. "
                f"Must be one of: {', '.join(sorted(valid_log_levels))}."
            )
 
        if not self.cowrie_log_path.parent.exists():
            raise ConfigError(
                f"The directory containing COWRIE_LOG_PATH does not exist: "
                f"'{self.cowrie_log_path.parent}'."
            )
 
        if not self.geoip_city_db.exists():
            raise ConfigError(
                f"GEOIP_CITY_DB file not found: '{self.geoip_city_db}'. "
                f"Download GeoLite2-City.mmdb from MaxMind and place it at "
                f"this path, or set GEOIP_CITY_DB to point at your copy."
            )
 
        if not self.geoip_asn_db.exists():
            raise ConfigError(
                f"GEOIP_ASN_DB file not found: '{self.geoip_asn_db}'. "
                f"Download GeoLite2-ASN.mmdb from MaxMind and place it at "
                f"this path, or set GEOIP_ASN_DB to point at your copy."
            )
 
 
def load_config() -> Config:
    """
    Build a Config instance from environment variables.
 
    Note: this function only reads from `os.environ` -- it does NOT load
    `.env` itself. Callers must invoke `load_dotenv_config()` once before
    calling this function (which `main.py` does at startup) so that any
    `.env` values have already been merged into `os.environ` by the time
    we get here. This keeps the precedence logic (real env > .env >
    defaults) in exactly one place.
 
    Environment variables (may originate from the real OS environment or,
    if not set there, from a loaded `.env` file):
        COWRIE_LOG_PATH: Path to the Cowrie JSON log file.
            Defaults to '/home/cowrie/cowrie/var/log/cowrie/cowrie.json'.
        DISCORD_WEBHOOK_URL: Discord webhook URL (required, no default).
        LOG_LEVEL: Logging level for the agent. Defaults to 'INFO'.
        GEOIP_CITY_DB: Path to the local GeoLite2-City.mmdb database.
            Defaults to 'agent/geoip/GeoLite2-City.mmdb'.
        GEOIP_ASN_DB: Path to the local GeoLite2-ASN.mmdb database.
            Defaults to 'agent/geoip/GeoLite2-ASN.mmdb'.
 
    Returns:
        A validated Config instance.
 
    Raises:
        ConfigError: If any configuration value is missing or invalid.
    """
    cowrie_log_path = Path(
        os.environ.get(
            "COWRIE_LOG_PATH",
            "/home/cowrie/cowrie/var/log/cowrie/cowrie.json",
        )
    ).expanduser()
 
    discord_webhook_url = os.environ.get("DISCORD_WEBHOOK_URL", "").strip()
    log_level = os.environ.get("LOG_LEVEL", "INFO").strip()
 
    geoip_city_db = Path(
        os.environ.get("GEOIP_CITY_DB", "agent/geoip/GeoLite2-City.mmdb")
    ).expanduser()
    geoip_asn_db = Path(
        os.environ.get("GEOIP_ASN_DB", "agent/geoip/GeoLite2-ASN.mmdb")
    ).expanduser()
 
    config = Config(
        cowrie_log_path=cowrie_log_path,
        discord_webhook_url=discord_webhook_url,
        log_level=log_level,
        geoip_city_db=geoip_city_db,
        geoip_asn_db=geoip_asn_db,
    )
    config.validate()
    return config