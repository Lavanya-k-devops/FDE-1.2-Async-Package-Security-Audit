"""Tests use a small local web server as a fake PyPI, so they need no internet."""

import asyncio
import sys
from pathlib import Path

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import pypi_client
import runners
from pypi_client import find_upgrade, parse_response, read_requirements, unique_problems

CLEAN = {"vulnerabilities": []}


@pytest.fixture(params=["async", "sync"])
def fetch(request, monkeypatch):
    """Send one call to a fake server that gives the listed replies in order."""
    monkeypatch.setattr(pypi_client, "retry_delay", lambda attempt: 0)
    monkeypatch.setattr(pypi_client, "TIMEOUT_SECONDS", 0.2)
    monkeypatch.setattr(runners, "TIMEOUT_SECONDS", 0.2)

    async def run(replies):
        remaining = iter(replies)

        async def handler(_):
            reply = next(remaining)
            if reply == "slow":
                await asyncio.sleep(0.5)
                return web.Response()
            if isinstance(reply, int):
                return web.Response(status=reply)
            if isinstance(reply, str):
                return web.Response(text=reply)
            return web.json_response(reply)

        app = web.Application()
        app.router.add_get("/pypi/demo/1.0/json", handler)
        async with TestServer(app) as server:
            monkeypatch.setattr(pypi_client, "BASE_URL", str(server.make_url("")).rstrip("/"))
            if request.param == "async":
                async with runners.open_async_session(1) as session:
                    return await pypi_client.fetch_async(session, "demo", "1.0")
            with runners.open_sync_session(1) as session:
                return await asyncio.to_thread(pypi_client.fetch_sync, session, "demo", "1.0")

    return lambda *replies: asyncio.run(run(replies))


def test_success(fetch):
    result = fetch(CLEAN)
    assert (result.status, result.attempts) == ("ok", 1)


def test_temporary_error_is_retried(fetch):
    result = fetch(503, CLEAN)
    assert (result.status, result.attempts) == ("ok", 2)


def test_missing_package_fails_without_retry(fetch):
    result = fetch(404)
    assert (result.status, result.attempts) == ("failed", 1)
    assert "404" in result.error


def test_timeout_is_reported_after_three_attempts(fetch):
    result = fetch("slow", "slow", "slow")
    assert (result.status, result.attempts) == ("failed", 3)


def test_reply_that_is_not_json_is_a_failure(fetch):
    assert fetch("oops").status == "failed"


def test_withdrawn_advisories_are_ignored():
    payload = {"vulnerabilities": [
        {"id": "REAL-1", "fixed_in": ["1.2"], "withdrawn": None},
        {"id": "GONE-1", "fixed_in": ["9.0"], "withdrawn": "2024-01-01T00:00:00Z"},
    ]}
    result = parse_response("demo", "1.0", payload, 1)
    assert (result.vulnerabilities, result.upgrade_to) == (["REAL-1"], "1.2")


def test_same_problem_under_two_ids_is_counted_once():
    problems = [
        {"id": "GHSA-a", "aliases": ["CVE-2023-1"]},
        {"id": "PYSEC-b", "aliases": ["CVE-2023-1", "GHSA-a"]},
        {"id": "PYSEC-c", "aliases": []},
    ]
    assert unique_problems(problems) == ["CVE-2023-1", "PYSEC-c"]


def test_upgrade_fixes_every_problem_and_compares_versions_as_numbers():
    problems = [{"fixed_in": ["1.9", "2.4"]}, {"fixed_in": ["1.10"]}, {"fixed_in": []}]
    assert find_upgrade("1.0", problems) == "1.10"
    assert find_upgrade("1.0", [{"fixed_in": ["1.1rc1", "1.2"]}]) == "1.2"
    assert find_upgrade("1.0", [{"fixed_in": []}]) is None


def test_requirements_file(tmp_path):
    good = tmp_path / "good.txt"
    good.write_text("# comment\n\nflask==2.0.1  # web\n")
    assert read_requirements(good) == [("flask", "2.0.1")]

    bad = tmp_path / "bad.txt"
    bad.write_text("flask\n")
    with pytest.raises(ValueError, match="Line 1"):
        read_requirements(bad)


def test_concurrent_run_respects_limit_and_keeps_order(monkeypatch):
    in_flight = 0
    peak = 0

    async def fake_fetch(client, name, version):
        nonlocal in_flight, peak
        in_flight += 1
        peak = max(peak, in_flight)
        await asyncio.sleep(0.01)
        in_flight -= 1
        return name

    monkeypatch.setattr(runners, "fetch_async", fake_fetch)
    names = [f"package{number}" for number in range(12)]
    results = asyncio.run(runners.run_concurrent(None, [(name, "1.0") for name in names], limit=4))
    assert peak == 4
    assert results == names
