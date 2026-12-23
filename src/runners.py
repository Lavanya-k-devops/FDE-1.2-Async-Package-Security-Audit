"""Three ways to run the same list of API calls.

Each function receives an open session. Reusing one session keeps connections
open between calls, so we do not pay for a new secure connection every time.
"""

import asyncio
from concurrent.futures import ThreadPoolExecutor

import aiohttp
import requests
from requests.adapters import HTTPAdapter

from pypi_client import HEADERS, TIMEOUT_SECONDS, PackageResult, fetch_async, fetch_sync

Packages = list[tuple[str, str]]


def open_async_session(limit: int) -> aiohttp.ClientSession:
    """Use with `async with`, which closes every connection at the end."""
    return aiohttp.ClientSession(
        headers=HEADERS,
        timeout=aiohttp.ClientTimeout(total=TIMEOUT_SECONDS),
        connector=aiohttp.TCPConnector(limit=limit, keepalive_timeout=120),
        trust_env=True,  # respect a company proxy, as requests does by default
    )


def open_sync_session(limit: int) -> requests.Session:
    """The blocking equivalent. Use with a normal `with`."""
    session = requests.Session()
    session.headers.update(HEADERS)
    session.mount("https://", HTTPAdapter(pool_maxsize=limit))
    return session


async def run_sequential(session: aiohttp.ClientSession, packages: Packages) -> list[PackageResult]:
    """One call at a time: the next call starts only when this one is done."""
    return [await fetch_async(session, name, version) for name, version in packages]


async def run_concurrent(
    session: aiohttp.ClientSession, packages: Packages, limit: int
) -> list[PackageResult]:
    """Many calls in flight at once, on one thread, using the event loop."""
    semaphore = asyncio.Semaphore(limit)

    async def fetch_with_limit(name: str, version: str) -> PackageResult:
        async with semaphore:  # at most `limit` calls at the same time
            return await fetch_async(session, name, version)

    tasks = [
        asyncio.create_task(fetch_with_limit(name, version)) for name, version in packages
    ]
    return await asyncio.gather(*tasks)  # keeps the input order


def run_threads(session: requests.Session, packages: Packages, limit: int) -> list[PackageResult]:
    """Many calls at once, using one thread per call in flight."""
    with ThreadPoolExecutor(max_workers=limit) as pool:
        return list(pool.map(lambda package: fetch_sync(session, *package), packages))
