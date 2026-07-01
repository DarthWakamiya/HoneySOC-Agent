"""
notifier.py

Delivers CowrieEvent instances to Discord as rich embed messages via a
Discord Incoming Webhook.

This module is intentionally the only place in the codebase that knows
about Discord's payload format. If Telegram support is added later, it
will live in its own sibling module (e.g. telegram_notifier.py) implementing
the same conceptual interface (a callable that accepts a CowrieEvent),
so main.py can fan out to multiple notifiers without changing this file.
"""

from __future__ import annotations

from typing import Any, Optional

import requests

from agent.enrichment import GeoIPResult
from agent.logger import get_logger
from agent.parser import CowrieEvent, EventType, Severity

logger = get_logger(__name__)

# Discord embed colors, as decimal integers (Discord expects decimal, not hex
# strings). Chosen to map intuitively onto severity.
_SEVERITY_COLORS: dict[Severity, int] = {
    Severity.LOW: 0x2ECC71,       # Green
    Severity.MEDIUM: 0xF1C40F,    # Yellow
    Severity.HIGH: 0xE67E22,      # Orange
    Severity.CRITICAL: 0xE74C3C,  # Red
}

_EVENT_TITLES: dict[EventType, str] = {
    EventType.SESSION_CONNECT: "🔌 New Session Connected",
    EventType.LOGIN_SUCCESS: "✅ Login Succeeded",
    EventType.LOGIN_FAILED: "❌ Login Failed",
    EventType.COMMAND_INPUT: "⚡ Command Executed",
    EventType.SESSION_CLOSED: "🔒 Session Closed",
    EventType.UNKNOWN: "❔ Unrecognized Event",
}

_REQUEST_TIMEOUT_SECONDS = 10


class NotificationError(Exception):
    """Raised when a notification could not be delivered to Discord."""


def _build_field(name: str, value: Optional[str], inline: bool = True) -> Optional[dict[str, Any]]:
    """
    Build a single Discord embed field, or return None if the value is
    absent -- so optional fields (e.g. password, command) are simply
    omitted from the embed instead of showing up as "None".
    """
    if not value:
        return None
    return {"name": name, "value": f"`{value}`", "inline": inline}


def _build_embed(event: CowrieEvent, geoip: Optional[GeoIPResult] = None) -> dict[str, Any]:
    """
    Translate a CowrieEvent into a Discord embed object.

    Field order mirrors the spec: Title, Severity, Timestamp, Source IP,
    Username, Password, Command, Session ID, Protocol, Event Type,
    (optional GeoIP fields), Footer.

    Args:
        event: The parsed Cowrie event to render.
        geoip: Optional GeoIP enrichment result for event.source_ip. When
            provided, Country/City/ASN/Organization fields are appended --
            only for whichever of those values are actually populated.
    """
    title = _EVENT_TITLES.get(event.event_type, _EVENT_TITLES[EventType.UNKNOWN])
    color = _SEVERITY_COLORS.get(event.severity, _SEVERITY_COLORS[Severity.LOW])

    candidate_fields = [
        _build_field("Severity", event.severity.value),
        _build_field("Source IP", event.source_ip),
        _build_field("Username", event.username),
        _build_field("Password", event.password),
        _build_field("Command", event.command, inline=False),
        _build_field("Session ID", event.session_id),
        _build_field("Protocol", event.protocol),
        _build_field("Event Type", event.raw_eventid),
    ]

    # GeoIP enrichment fields -- only added when enrichment succeeded, and
    # only the individual fields that actually have data. This keeps the
    # embed layout unchanged for private/unresolvable IPs.
    if geoip is not None:
        candidate_fields.extend(
            [
                _build_field("\U0001F1FA\U0001F1F3 Country", geoip.country),
                _build_field("\U0001F3D9 City", geoip.city),
                _build_field("\U0001F310 ASN", geoip.asn),
                _build_field("\U0001F3E2 Organization", geoip.organization),
            ]
        )

    fields = [f for f in candidate_fields if f is not None]

    return {
        "title": title,
        "color": color,
        "timestamp": event.timestamp.isoformat(),
        "fields": fields,
        "footer": {"text": "HoneySOC \u2022 Cowrie Honeypot Monitor"},
    }


def send_event_notification(
    event: CowrieEvent,
    webhook_url: str,
    geoip: Optional[GeoIPResult] = None,
) -> None:
    """
    Send a single CowrieEvent to Discord as a rich embed.

    Args:
        event: The parsed Cowrie event to notify about.
        webhook_url: The Discord webhook URL to POST to.
        geoip: Optional GeoIP enrichment result for event.source_ip. When
            provided, Country/City/ASN/Organization fields are appended to
            the embed for whichever values are populated. Defaults to None
            so existing callers/tests that don't enrich still work as-is.

    Raises:
        NotificationError: If the HTTP request fails or Discord returns a
            non-success status code. Callers (monitor.py) should catch this
            so a single failed notification never crashes the monitor loop.
    """
    payload = {"embeds": [_build_embed(event, geoip)]}

    try:
        response = requests.post(
            webhook_url,
            json=payload,
            timeout=_REQUEST_TIMEOUT_SECONDS,
        )
    except requests.RequestException as exc:
        raise NotificationError(f"Failed to reach Discord webhook: {exc}") from exc

    # Discord returns 204 No Content on success for webhook posts.
    if response.status_code not in (200, 204):
        raise NotificationError(
            f"Discord webhook returned unexpected status "
            f"{response.status_code}: {response.text}"
        )

    logger.debug(
        "Sent Discord notification for event '%s' (session=%s, severity=%s).",
        event.raw_eventid,
        event.session_id,
        event.severity.value,
    )