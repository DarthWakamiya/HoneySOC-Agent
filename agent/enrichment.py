"""
enrichment.py

GeoIP enrichment for attacker source IP addresses, using local MaxMind
GeoLite2 databases (City + ASN) via the `geoip2` library.

Design notes:
- This module performs 100% offline lookups against local .mmdb files.
  No online APIs, no API keys, no outbound network requests are made.
- Private, loopback, and otherwise invalid IP addresses are silently
  skipped (return None) since MaxMind databases have no meaningful data
  for them and attempting a lookup would just raise an AddressNotFoundError.
- Lookup failures of any kind (missing IP in the database, corrupt
  database, unexpected errors) are swallowed and result in None being
  returned. Enrichment is a "nice to have" -- it must never crash the
  agent or prevent a Discord notification from being sent.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Optional

import geoip2.database
import geoip2.errors

from agent.config import Config
from agent.logger import get_logger
from agent.parser import CowrieEvent

logger = get_logger(__name__)


@dataclass
class GeoIPResult:
    """
    Structured GeoIP enrichment result for a single source IP.

    Fields are Optional because any individual lookup (city, ASN) can
    legitimately come back empty even when the overall enrichment
    succeeds -- e.g. MaxMind sometimes knows the ASN/organization for an
    IP but not the city, or vice versa.
    """

    country: Optional[str] = None
    city: Optional[str] = None
    asn: Optional[str] = None
    organization: Optional[str] = None


def _is_private_or_invalid(source_ip: Optional[str]) -> bool:
    """
    Determine whether a source IP should be skipped entirely.

    Returns True (skip lookup) for:
        - Missing/empty IP
        - Invalid/unparseable IP strings
        - Private ranges: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
        - Loopback range: 127.0.0.0/8
        - Any other non-globally-routable address (link-local, multicast,
          reserved, etc.), since GeoLite2 has no useful data for these
          either and `ip_address.is_private` already covers them.

    Args:
        source_ip: The raw source IP string from a CowrieEvent, or None.

    Returns:
        True if enrichment should be skipped for this IP.
    """
    if not source_ip:
        return True

    try:
        ip_obj = ipaddress.ip_address(source_ip)
    except ValueError:
        logger.debug("Skipping GeoIP enrichment for invalid IP: %r", source_ip)
        return True

    # is_private covers 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16,
    # 127.0.0.0/8 (loopback), link-local, and other non-routable ranges.
    if ip_obj.is_private:
        return True

    return False


def enrich_event(event: CowrieEvent, config: Config) -> Optional[GeoIPResult]:
    """
    Perform GeoIP enrichment for a CowrieEvent's source IP.

    Opens the local MaxMind City and ASN databases (paths taken from
    Config), looks up the source IP in both, and merges the results into
    a single GeoIPResult.

    Args:
        event: The CowrieEvent whose `source_ip` should be enriched.
        config: The application Config, providing paths to the local
            GeoLite2-City.mmdb and GeoLite2-ASN.mmdb database files.

    Returns:
        A GeoIPResult if the IP is public and at least partially
        resolvable, otherwise None. This function never raises -- any
        failure (private IP, invalid IP, IP not found in the database,
        corrupt database file, etc.) results in None being returned.
    """
    source_ip = event.source_ip

    if _is_private_or_invalid(source_ip):
        return None

    country: Optional[str] = None
    city: Optional[str] = None
    asn: Optional[str] = None
    organization: Optional[str] = None

    # --- City / Country lookup -------------------------------------------------
    try:
        with geoip2.database.Reader(str(config.geoip_city_db)) as city_reader:
            city_response = city_reader.city(source_ip)
            country = city_response.country.name
            city = city_response.city.name
    except geoip2.errors.AddressNotFoundError:
        logger.debug("No City/Country GeoIP data found for IP '%s'.", source_ip)
    except Exception:
        # Defensive catch-all: enrichment must never crash the agent.
        logger.exception("Unexpected error during City/Country GeoIP lookup for '%s'.", source_ip)

    # --- ASN / Organization lookup ----------------------------------------------
    try:
        with geoip2.database.Reader(str(config.geoip_asn_db)) as asn_reader:
            asn_response = asn_reader.asn(source_ip)
            if asn_response.autonomous_system_number is not None:
                asn = f"AS{asn_response.autonomous_system_number}"
            organization = asn_response.autonomous_system_organization
    except geoip2.errors.AddressNotFoundError:
        logger.debug("No ASN/Organization GeoIP data found for IP '%s'.", source_ip)
    except Exception:
        # Defensive catch-all: enrichment must never crash the agent.
        logger.exception("Unexpected error during ASN GeoIP lookup for '%s'.", source_ip)

    if country is None and city is None and asn is None and organization is None:
        # Nothing resolved at all -- treat this the same as "no enrichment".
        return None

    return GeoIPResult(
        country=country,
        city=city,
        asn=asn,
        organization=organization,
    )
