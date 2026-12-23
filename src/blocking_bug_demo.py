"""A hidden blocking call: how it looks, how to find it and how to fix it.

Run from the project folder:
    python src/blocking_bug_demo.py
"""

import asyncio
import logging
import time

from main import DEFAULT_INPUT
from pypi_client import fetch_async, fetch_sync, read_requirements
from runners import open_async_session, open_sync_session

CALLS = 20


async def buggy(async_session, sync_session, packages):
    """Looks concurrent, but fetch_sync never gives control back to the loop."""

    async def fetch(name, version):
        return fetch_sync(sync_session, name, version)  # BUG: blocking call in async code

    return await asyncio.gather(*(fetch(*package) for package in packages))


async def fixed_with_await(async_session, sync_session, packages):
    """Best fix: use an async library and await it."""
    return await asyncio.gather(*(fetch_async(async_session, *package) for package in packages))


async def fixed_with_thread(async_session, sync_session, packages):
    """Fix for a library that has no async version: move it to a thread."""
    return await asyncio.gather(
        *(asyncio.to_thread(fetch_sync, sync_session, *package) for package in packages)
    )


async def timed(label, function, *arguments):
    start = time.perf_counter()
    results = await function(*arguments)
    seconds = time.perf_counter() - start
    succeeded = sum(result.status == "ok" for result in results)
    print(f"{label:<30}{seconds:>6.2f}s   {succeeded}/{len(results)} succeeded")


async def main(packages):
    async with open_async_session(CALLS) as async_session:
        with open_sync_session(CALLS) as sync_session:
            sessions = (async_session, sync_session)
            # Untimed warm-up, so every timed run starts with open connections.
            await fixed_with_await(*sessions, packages)
            await fixed_with_thread(*sessions, packages)

            await timed("Buggy (blocks the loop)", buggy, *sessions, packages)
            await timed("Fixed with await", fixed_with_await, *sessions, packages)
            await timed("Fixed with asyncio.to_thread", fixed_with_thread, *sessions, packages)

            print("\nasyncio debug mode reports the tasks that blocked the loop:")
            loop = asyncio.get_running_loop()
            loop.set_debug(True)
            loop.slow_callback_duration = 0.01  # report anything above 10 ms
            await buggy(*sessions, packages[:3])


if __name__ == "__main__":
    logging.basicConfig(format="  %(message)s")
    asyncio.run(main(read_requirements(DEFAULT_INPUT)[:CALLS]))
