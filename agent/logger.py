"""
logger.py

Centralized logging setup for the HoneySOC agent.

All modules should call get_logger(__name__) instead of using print() or
instantiating their own handlers. This guarantees a single consistent log
format across the entire application and makes it trivial to redirect logs
to a file, syslog, or a log-shipping agent (e.g. Filebeat for the future
Elastic Stack integration) by changing this one module.
"""

from __future__ import annotations

import logging
import sys


_CONFIGURED = False


def configure_logging(log_level: str = "INFO") -> None:
    """
    Configure the root logger for the entire application.

    This must be called exactly once, at application startup (from
    main.py), before any other module logs anything. Subsequent calls are
    no-ops, which protects against accidental double-configuration if this
    function is imported in multiple places.

    Args:
        log_level: Logging verbosity, e.g. "DEBUG", "INFO", "WARNING".
    """
    global _CONFIGURED
    if _CONFIGURED:
        return

    numeric_level = getattr(logging, log_level.upper(), logging.INFO)

    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    stream_handler = logging.StreamHandler(stream=sys.stdout)
    stream_handler.setFormatter(formatter)

    root_logger = logging.getLogger()
    root_logger.setLevel(numeric_level)
    root_logger.addHandler(stream_handler)

    _CONFIGURED = True


def get_logger(name: str) -> logging.Logger:
    """
    Return a module-scoped logger.

    Args:
        name: Typically __name__ of the calling module, so log lines are
            tagged with their origin (e.g. "agent.monitor").

    Returns:
        A standard library Logger instance.
    """
    return logging.getLogger(name)
