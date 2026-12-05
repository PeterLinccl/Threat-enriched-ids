import math
import time
from datetime import timezone
from email.utils import parsedate_to_datetime
from urllib.parse import quote

import aiohttp


class ProviderHTTPError(RuntimeError):
    """An HTTP failure with information for handling provider quotas."""

    def __init__(self, provider, status, retry_after_seconds=None):
        super().__init__(f"{provider} returned HTTP {status}")
        self.provider = provider
        self.status = status
        self.retry_after_seconds = retry_after_seconds


def retry_after_seconds(value):
    """Read Retry-After as seconds or an HTTP date."""
    if value is None:
        return None

    try:
        seconds = float(value)
    except (ValueError, TypeError):
        try:
            date = parsedate_to_datetime(str(value))
            if date.tzinfo is None:
                date = date.replace(tzinfo=timezone.utc)
            seconds = date.timestamp() - time.time()
        except (ValueError, TypeError, OverflowError):
            return None

    return max(0.0, seconds) if math.isfinite(seconds) else None


def check_status(response, provider):
    """Preserve HTTP status and Retry-After for the caller."""
    if response.status != 200:
        headers = getattr(response, "headers", {})
        retry_after = retry_after_seconds(headers.get("Retry-After"))
        raise ProviderHTTPError(provider, response.status, retry_after)


async def lookup_abuseipdb(
    session: aiohttp.ClientSession, ip: str, api_key: str
) -> dict:
    """Query AbuseIPDB for one IP address."""
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": api_key, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": 90}

    async with session.get(url, headers=headers, params=params) as response:
        check_status(response, "abuseipdb")
        payload = await response.json()

    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict):
        raise ValueError("AbuseIPDB response has no data")

    score = data.get("abuseConfidenceScore")
    if type(score) is not int or not 0 <= score <= 100:
        raise ValueError("AbuseIPDB returned an invalid confidence score")

    return {
        "provider": "abuseipdb",
        "ip": ip,
        "abuse_confidence_score": score,
        "total_reports": data.get("totalReports", 0),
    }


async def lookup_virustotal(
    session: aiohttp.ClientSession, ip: str, api_key: str
) -> dict:
    """Read VirusTotal's existing IP report."""
    encoded_ip = quote(ip, safe="")
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{encoded_ip}"
    headers = {"x-apikey": api_key, "Accept": "application/json"}

    async with session.get(url, headers=headers) as response:
        check_status(response, "virustotal")
        payload = await response.json()

    data = payload.get("data") if isinstance(payload, dict) else None
    attributes = data.get("attributes") if isinstance(data, dict) else None
    stats = (
        attributes.get("last_analysis_stats")
        if isinstance(attributes, dict)
        else None
    )
    if not isinstance(stats, dict) or not stats:
        raise ValueError("VirusTotal response has no analysis statistics")

    counts = {}
    for category in ("malicious", "suspicious", "harmless", "undetected"):
        count = stats.get(category, 0)
        if type(count) is not int or count < 0:
            raise ValueError(f"Invalid VirusTotal {category} count")
        counts[category] = count

    return {"provider": "virustotal", "ip": ip, **counts}