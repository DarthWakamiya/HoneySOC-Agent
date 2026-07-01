"""
parser.py

Converts raw Cowrie JSON log lines into typed, structured Python objects.

Cowrie emits a wide variety of event types (eventid values). This module
focuses on the five events explicitly required by the project:

    cowrie.session.connect
    cowrie.login.success
    cowrie.login.failed
    cowrie.command.input
    cowrie.session.closed

Any other eventid is still parsed into a generic CowrieEvent so that future
handlers (GeoIP enrichment, threat intel lookups, etc.) can be added without
having to change the parsing layer. Malformed or unrecognized input never
raises an exception out of this module -- callers get None back and can
decide how to handle it (typically: skip and log).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from agent.logger import get_logger

logger = get_logger(__name__)


class Severity(str, Enum):
    """Severity classification used to drive Discord embed color and title."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class EventType(str, Enum):
    """Cowrie event types explicitly supported by HoneySOC."""

    SESSION_CONNECT = "cowrie.session.connect"
    LOGIN_SUCCESS = "cowrie.login.success"
    LOGIN_FAILED = "cowrie.login.failed"
    COMMAND_INPUT = "cowrie.command.input"
    SESSION_CLOSED = "cowrie.session.closed"
    UNKNOWN = "cowrie.unknown"


# Events per session required within COMMAND_BURST_WINDOW commands to be
# escalated from HIGH to CRITICAL ("multiple commands" per the spec).
COMMAND_BURST_THRESHOLD = 3

# Maps each supported event type to its baseline severity, per project spec.
_SEVERITY_BY_EVENT_TYPE: dict[EventType, Severity] = {
    EventType.SESSION_CONNECT: Severity.LOW,
    EventType.LOGIN_FAILED: Severity.MEDIUM,
    EventType.LOGIN_SUCCESS: Severity.HIGH,
    EventType.COMMAND_INPUT: Severity.HIGH,
    EventType.SESSION_CLOSED: Severity.LOW,
    EventType.UNKNOWN: Severity.LOW,
}


@dataclass
class CowrieEvent:
    """
    Normalized representation of a single Cowrie log event.

    Fields are a superset across all supported event types; fields that do
    not apply to a given event type are simply left as None. This keeps a
    single, uniform type flowing through the rest of the pipeline
    (notifier.py, and later GeoIP/threat-intel enrichment) instead of one
    dataclass per event type.
    """

    event_type: EventType
    raw_eventid: str
    timestamp: datetime
    session_id: Optional[str] = None
    source_ip: Optional[str] = None
    protocol: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    command: Optional[str] = None
    severity: Severity = Severity.LOW
    raw: dict[str, Any] = field(default_factory=dict)


def _parse_timestamp(raw_timestamp: Optional[str]) -> datetime:
    """
    Parse a Cowrie ISO-8601 timestamp string into a timezone-aware datetime.

    Falls back to the current UTC time if the timestamp is missing or
    malformed, so a single bad timestamp never prevents the rest of the
    event from being processed.
    """
    if not raw_timestamp:
        return datetime.now(timezone.utc)

    try:
        # Cowrie emits timestamps like "2024-05-01T12:34:56.789012Z".
        normalized = raw_timestamp.replace("Z", "+00:00")
        return datetime.fromisoformat(normalized)
    except ValueError:
        logger.warning("Could not parse timestamp '%s', using current time.", raw_timestamp)
        return datetime.now(timezone.utc)


def _resolve_event_type(raw_eventid: str) -> EventType:
    """Map a raw Cowrie eventid string to our EventType enum."""
    try:
        return EventType(raw_eventid)
    except ValueError:
        return EventType.UNKNOWN


def parse_event(raw_event: dict[str, Any]) -> Optional[CowrieEvent]:
    """
    Convert a single decoded Cowrie JSON object into a CowrieEvent.

    Args:
        raw_event: The already-JSON-decoded dictionary for one log line.

    Returns:
        A CowrieEvent instance, or None if the input is missing the
        mandatory 'eventid' field and therefore cannot be classified at all.
        This function never raises for malformed/unexpected data -- errors
        are logged and None is returned so the caller can safely skip it.
    """
    if not isinstance(raw_event, dict):
        logger.warning("Discarding non-object Cowrie event: %r", raw_event)
        return None

    raw_eventid = raw_event.get("eventid")
    if not raw_eventid:
        logger.warning("Discarding Cowrie event with no 'eventid' field: %r", raw_event)
        return None

    event_type = _resolve_event_type(raw_eventid)
    timestamp = _parse_timestamp(raw_event.get("timestamp"))

    try:
        event = CowrieEvent(
            event_type=event_type,
            raw_eventid=raw_eventid,
            timestamp=timestamp,
            session_id=raw_event.get("session"),
            source_ip=raw_event.get("src_ip"),
            protocol=raw_event.get("protocol"),
            username=raw_event.get("username"),
            password=raw_event.get("password"),
            command=raw_event.get("input"),
            severity=_SEVERITY_BY_EVENT_TYPE.get(event_type, Severity.LOW),
            raw=raw_event,
        )
    except Exception:
        # Defensive catch-all: parsing must never crash the monitor loop.
        logger.exception("Unexpected error while parsing Cowrie event: %r", raw_event)
        return None

    if event_type is EventType.UNKNOWN:
        logger.debug("Parsed unrecognized Cowrie eventid '%s' as UNKNOWN.", raw_eventid)

    return event


def escalate_if_command_burst(event: CowrieEvent, commands_in_session: int) -> CowrieEvent:
    """
    Escalate a COMMAND_INPUT event's severity to CRITICAL if the session has
    issued at least COMMAND_BURST_THRESHOLD commands.

    This implements the "Multiple Commands -> CRITICAL" rule from the spec.
    The caller (monitor.py) is responsible for tracking per-session command
    counts, since that requires state across multiple events -- something
    this stateless parser deliberately does not own.

    Args:
        event: A CowrieEvent of type COMMAND_INPUT.
        commands_in_session: Total number of commands seen so far for this
            event's session, including this one.

    Returns:
        The same event, with severity possibly upgraded to CRITICAL.
    """
    if (
        event.event_type is EventType.COMMAND_INPUT
        and commands_in_session >= COMMAND_BURST_THRESHOLD
    ):
        event.severity = Severity.CRITICAL

    return event
