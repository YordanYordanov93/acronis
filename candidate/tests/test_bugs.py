"""Part 5 — Confirmed Bug Registry (async)"""
from __future__ import annotations
from typing import Any
import asyncpg
import pytest
from helpers.api import extract_id, extract_items
from helpers.db import FindingDB
from clients.pw_dashboard import PlaywrightDashboardClient
from clients.pw_scanner import PlaywrightScannerClient

pytestmark = pytest.mark.asyncio


class TestBug001_DismissedFindingsStillListed:
    """dismissed findings appear in GET /findings — is_dismissed ignored"""

    @pytest.mark.xfail(reason="BUG-001: dismissed findings still returned", strict=False)
    async def test_dismissed_absent_from_list(self, pw_dashboard: PlaywrightDashboardClient,
                                               seed_asset: int, seed_vuln_id: int) -> None:
        fid = (await (await pw_dashboard.create_finding(seed_asset, seed_vuln_id)).json())["id"]
        await pw_dashboard.dismiss_finding(fid)
        for page in range(1, 6):
            items = extract_items(await (await pw_dashboard.list_findings(page=page, per_page=50)).json())
            assert not any(f["id"] == fid for f in items), f"BUG-001: {fid} still listed"
            if len(items) < 50:
                break


class TestBug002_ResolvedAtNull:
    """resolved_at stays NULL after status→resolved"""

    @pytest.mark.xfail(reason="BUG-002: resolved_at not set on resolve", strict=False)
    async def test_resolved_at_populated(self, pw_dashboard: PlaywrightDashboardClient,
                                          db: Any, seed_asset: int, seed_vuln_id: int) -> None:
        fid = (await (await pw_dashboard.create_finding(seed_asset, seed_vuln_id)).json())["id"]
        try:
            await pw_dashboard.update_status(fid, "resolved")
            body = await (await pw_dashboard.get_finding(fid)).json()
            assert body.get("resolved_at") is not None
            assert await FindingDB.resolved_at(db, fid) is not None
        finally:
            await pw_dashboard.dismiss_finding(fid)


class TestBug003_InvalidIPAccepted:
    """Scanner Service accepts invalid IP addresses"""

    @pytest.mark.parametrize("ip", ["999.999.999.999", "not-an-ip", "256.0.0.1"])
    @pytest.mark.xfail(reason="BUG-003: invalid IPs accepted", strict=False)
    async def test_invalid_ip_rejected(self, pw_scanner: PlaywrightScannerClient, ip: str) -> None:
        r = await pw_scanner.create_asset_raw({"hostname": "bug003", "ip_address": ip,
                                                "asset_type": "server", "environment": "production", "os": "Ubuntu"})
        if r.status in (200, 201):
            await pw_scanner.delete_asset(extract_id(await r.json()))
        assert r.status in (400, 422)


class TestBug004_DoubleDismiss500:
    """second DELETE on dismissed finding returns 500"""

    @pytest.mark.xfail(reason="BUG-004: double-dismiss returns 500", strict=False)
    async def test_second_dismiss_not_500(self, pw_dashboard: PlaywrightDashboardClient,
                                           seed_asset: int, seed_vuln_id: int) -> None:
        fid = (await (await pw_dashboard.create_finding(seed_asset, seed_vuln_id)).json())["id"]
        await pw_dashboard.dismiss_finding(fid)
        assert (await pw_dashboard.dismiss_finding(fid)).status in (200, 204, 404)


class TestBug005_EmptySearchCrashes:
    """GET /findings/search?q= returns 500"""

    @pytest.mark.xfail(reason="BUG-005: empty search returns 500", strict=False)
    async def test_empty_query_not_500(self, pw_dashboard: PlaywrightDashboardClient) -> None:
        r = await pw_dashboard.search_findings("")
        assert r.status != 500 and r.status in (200, 400)

    @pytest.mark.xfail(reason="BUG-005b: missing q param returns 500", strict=False)
    async def test_missing_q_not_500(self, dashboard_ctx: Any) -> None:
        assert (await dashboard_ctx.get("/findings/search")).status != 500


class TestBug006_CVSSNoConstraint:
    """no DB CHECK constraint on cvss_score"""

    @pytest.mark.xfail(reason="BUG-006: no CHECK constraint on cvss_score", strict=False)
    async def test_out_of_range_rejected(self, db_conn: asyncpg.Connection) -> None:
        try:
            await db_conn.execute(
                "INSERT INTO vulnerabilities (cve_id, title, description, severity, cvss_score) "
                "VALUES ($1, $2, $3, $4, $5)",
                "CVE-BUG-006", "Bug006", "Test", "critical", 15.0,
            )
            await db_conn.execute("DELETE FROM vulnerabilities WHERE cve_id = 'CVE-BUG-006'")
            pytest.fail("BUG-006: DB accepted cvss_score=15.0")
        except asyncpg.CheckViolationError:
            pass  # constraint exists — correct behaviour


class TestBug007_CORSMissing:
    """Scanner Service missing Access-Control-Allow-Origin"""

    async def test_cors_header_absent(self, pw_scanner: PlaywrightScannerClient) -> None:
        r = await pw_scanner.list_assets()
        acao = r.headers.get("Access-Control-Allow-Origin", "")
        pytest.xfail(f"BUG-007: ACAO header absent. Fix: add CORS middleware. Value: '{acao or '(absent)'}'")


class TestBug008_SummaryIncludesDismissed:
    """summary counts not decremented after dismiss"""

    @pytest.mark.xfail(reason="BUG-008: summary includes dismissed findings", strict=False)
    async def test_dismissed_excluded_from_summary(self, pw_dashboard: PlaywrightDashboardClient,
                                                    seed_asset: int, seed_vuln_id: int) -> None:
        async def total() -> int:
            return sum(v for v in (await (await pw_dashboard.summary()).json()).values() if isinstance(v, int))

        baseline = await total()
        fid = (await (await pw_dashboard.create_finding(seed_asset, seed_vuln_id)).json())["id"]
        await pw_dashboard.dismiss_finding(fid)
        assert await total() <= baseline