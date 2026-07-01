"""
main.py
 
Entry point for the HoneySOC agent.
 
Responsibilities:
    1. Load a local `.env` file (if present) into the process environment.
    2. Load and validate configuration.
    3. Initialize logging.
    4. Wire the monitor's event callback to the Discord notifier.
    5. Start the monitor loop and shut down gracefully on interrupt.
 
Configuration precedence:
    Real environment variables always take priority over values loaded
    from `.env`, which in turn take priority over the built-in defaults
    defined in `agent.config`. See `agent/config.py` for full details.
 
Run with:
    python -m agent.main
"""
 
from __future__ import annotations
 
import sys
 
from agent.config import Config, ConfigError, load_config, load_dotenv_config
from agent.enrichment import enrich_event
from agent.logger import configure_logging, get_logger
from agent.monitor import CowrieLogMonitor
from agent.notifier import NotificationError, send_event_notification
from agent.parser import CowrieEvent
 
logger = get_logger(__name__)
 
 
def make_event_handler(config: Config):
    """
    Build the callback passed to CowrieLogMonitor.
 
    Wrapping this in a factory (rather than a bare closure at module scope)
    keeps the config dependency explicit and makes the handler easy to
    unit test in isolation.
    """
 
    def handle_event(event: CowrieEvent) -> None:
        logger.info(
            "Event: %s | session=%s | ip=%s | severity=%s",
            event.raw_eventid,
            event.session_id,
            event.source_ip,
            event.severity.value,
        )
 
        # Enrich with GeoIP data (country/city/ASN/organization) before
        # notifying. This is a local, offline lookup and never raises --
        # it simply returns None when enrichment isn't possible or useful
        # (private IP, invalid IP, no match in the database, etc.).
        geoip_result = enrich_event(event, config)
 
        try:
            send_event_notification(event, config.discord_webhook_url, geoip_result)
        except NotificationError:
            logger.exception("Failed to deliver Discord notification for event '%s'.", event.raw_eventid)
 
    return handle_event
 
 
def run() -> int:
    """
    Top-level application runner.
 
    Returns:
        Process exit code (0 on clean shutdown, 1 on startup failure).
    """
    # Load `.env` (if present) before anything else touches configuration.
    # This must happen before `load_config()` so that any values defined in
    # `.env` are visible via `os.environ`. Real environment variables that
    # are already set are never overridden (see `load_dotenv_config`).
    load_dotenv_config()
 
    try:
        config = load_config()
    except ConfigError as exc:
        # Logging isn't configured yet if config loading itself failed,
        # so fall back to stderr for this one message.
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 1
 
    configure_logging(config.log_level)
    logger.info("Starting HoneySOC agent.")
    logger.info("Watching Cowrie log: %s", config.cowrie_log_path)
 
    monitor = CowrieLogMonitor(
        log_path=config.cowrie_log_path,
        on_event=make_event_handler(config),
    )
 
    try:
        monitor.run()
    except KeyboardInterrupt:
        logger.info("Shutdown signal received. Stopping HoneySOC agent.")
    except FileNotFoundError:
        logger.error("Cowrie log file not found at '%s'.", config.cowrie_log_path)
        return 1
    except Exception:
        logger.exception("HoneySOC agent crashed due to an unexpected error.")
        return 1
    finally:
        monitor.close()
 
    logger.info("HoneySOC agent stopped cleanly.")
    return 0
 
 
if __name__ == "__main__":
    sys.exit(run())