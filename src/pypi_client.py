"""Everything that talks to the live PyPI API.

One API call = one package. PyPI answers with the package details and any
known security problems for that exact version.

API used: GET https://pypi.org/pypi/<name>/<version>/json  (free, no API key)
"""

import asyncio
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

import aiohttp
import requests
from packaging.version import InvalidVersion, Version

BASE_URL = "https://pypi.org"
HEADERS = {"User-Agent": "fde-async-dependency-audit/1.0"}
TIMEOUT_SECONDS = 15.0
MAX_ATTEMPTS = 3
RETRY_STATUS_CODES = {429, 500, 502, 503, 504}


@dataclass
class PackageResult:
    """The outcome of auditing one package."""

    name: str
    version: str
    status: str  # "ok" or "failed"
    vulnerabilities: list[str] = field(default_factory=list)
    upgrade_to: str | None = None
    error: str | None = None
    attempts: int = 1
    thread_id: int = 0


def read_requirements(path: Path) -> list[tuple[str, str]]:
    """Read lines such as 'flask==2.0.1' and return (name, version) pairs."""
    packages = []
    for line_number, raw_line in enumerate(path.read_text().splitlines(), start=1):
        line = raw_line.split("#")[0].strip()
        if not line:
            continue
        name, separator, version = line.partition("==")
        if not separator or not name.strip() or not version.strip():
            raise ValueError(f"Line {line_number}: expected name==version, got {raw_line!r}")
        packages.append((name.strip(), version.strip()))
    return packages


def package_url(name: str, version: str) -> str:
    return f"{BASE_URL}/pypi/{name}/{version}/json"


def unique_problems(vulnerabilities: list[dict]) -> list[str]:
    """Count each problem once.

    PyPI can list one problem twice, under a GHSA id and a PYSEC id. Entries
    that share any id or alias are merged and shown by their CVE number.
    """
    groups: list[set[str]] = []
    for vulnerability in vulnerabilities:
        ids = {vulnerability["id"], *vulnerability.get("aliases", [])}
        for group in [g for g in groups if g & ids]:
            ids |= group
            groups.remove(group)
        groups.append(ids)
    return sorted(
        min(ids, key=lambda text: (not text.startswith("CVE-"), text)) for ids in groups
    )


def find_upgrade(version: str, vulnerabilities: list[dict]) -> str | None:
    """Return the lowest version that fixes every problem that has a fix."""
    current = Version(version)
    needed = []
    for vulnerability in vulnerabilities:
        fixes = []
        for fix in vulnerability.get("fixed_in") or []:
            try:
                candidate = Version(fix)
            except InvalidVersion:
                continue
            if candidate > current and not candidate.is_prerelease:
                fixes.append(candidate)
        if fixes:
            needed.append(min(fixes))
    return str(max(needed)) if needed else None


def parse_response(name: str, version: str, payload: dict, attempts: int) -> PackageResult:
    """Turn PyPI's JSON into the few fields the audit needs."""
    active = [v for v in payload.get("vulnerabilities", []) if not v.get("withdrawn")]
    return PackageResult(
        name=name,
        version=version,
        status="ok",
        vulnerabilities=unique_problems(active),
        upgrade_to=find_upgrade(version, active),
        attempts=attempts,
        thread_id=threading.get_ident(),
    )


def failed_result(name: str, version: str, error: Exception, attempts: int) -> PackageResult:
    return PackageResult(
        name=name,
        version=version,
        status="failed",
        error=f"{type(error).__name__}: {str(error).splitlines()[0] if str(error) else 'no details'}",
        attempts=attempts,
        thread_id=threading.get_ident(),
    )


def should_retry(error: Exception) -> bool:
    """Retry temporary problems only. A 404 will still be a 404 next time."""
    if isinstance(error, aiohttp.ClientResponseError):
        return error.status in RETRY_STATUS_CODES
    if isinstance(error, requests.HTTPError):
        return error.response.status_code in RETRY_STATUS_CODES
    # Anything else worth retrying is a timeout or a dropped connection.
    return isinstance(error, (asyncio.TimeoutError, aiohttp.ClientConnectionError,
                              requests.Timeout, requests.ConnectionError))


def retry_delay(attempt: int) -> float:
    """Wait 0.5s, then 1s, so a struggling server gets time to recover."""
    return 0.5 * 2 ** (attempt - 1)


async def fetch_async(session: aiohttp.ClientSession, name: str, version: str) -> PackageResult:
    """Audit one package without blocking the event loop."""
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            async with session.get(package_url(name, version)) as response:
                response.raise_for_status()
                payload = await response.json()
            return parse_response(name, version, payload, attempt)
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as error:
            if attempt == MAX_ATTEMPTS or not should_retry(error):
                return failed_result(name, version, error, attempt)
        await asyncio.sleep(retry_delay(attempt))
    raise AssertionError("unreachable")


def fetch_sync(session: requests.Session, name: str, version: str) -> PackageResult:
    """The same call with a normal, blocking library. Used by the thread pool."""
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            response = session.get(package_url(name, version), timeout=TIMEOUT_SECONDS)
            response.raise_for_status()
            return parse_response(name, version, response.json(), attempt)
        except (requests.RequestException, ValueError) as error:
            if attempt == MAX_ATTEMPTS or not should_retry(error):
                return failed_result(name, version, error, attempt)
        time.sleep(retry_delay(attempt))
    raise AssertionError("unreachable")
