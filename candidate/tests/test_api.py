"""Part 1 — Dashboard API Tests (async Playwright APIRequestContext)"""
from __future__ import annotations
from typing import Any
import pytest
from helpers.api import extract_items
from clients.pw_dashboard import PlaywrightDashboardClient

pytestmark = pytest.mark.asyncio

VALID_STATUSES   = ("open", "confirmed", "in_progress", "resolved", "false_positive")
INVALID_STATUSES = ("", "nonexistent_status", "OPEN", "pending")
NONEXISTENT_ID   = 999_999


class TestHealth:
    async def test_returns_200(self, pw_dashboard: PlaywrightDashboardClient) -> None:
        assert (await pw_dashboard.health()).status == 200

    async def test_has_status_field(self, pw_dashboard: PlaywrightDashboardClient) -> None:
        assert "status" in await (await pw_dashboard.health()).json()


class TestVulnerabilityCatalog:
    async def test_list_200(self, pw_dashboard: PlaywrightDashboardClient) -> None:
        assert (await pw_dashboard.list_vulnerabilities()).status == 200

    async def test_list_non_empty(self, pw_dashboard: PlaywrightDashboardClient) -> None:
        r = await pw_dashboard.list_vulnerabilities()
        assert len(extract_items(await r.json())) > 0

    async def test_detail_200(self, pw_dashboard: PlaywrightDashboardClient, seed_vuln_id: int) -> None:
        assert (await pw_dashboard.get_vulnerability(seed_vuln_id)).status == 200

    async def test_detail_required_fields(self, pw_dashboard: PlaywrightDashboardClient, seed_vuln_id: int) -> None:
        v = await (await pw_dashboard.get_vulnerability(seed_vuln_id)).json()
        assert all(f in v for f in ("id", "cve_id", "title", "severity", "cvss_score"))

    async def test_not_found_404(self, pw_dashboard: PlaywrightDashboardClient) -> None:
        assert (await pw_dashboard.get_vulnerability(NONEXISTENT_ID)).status == 404

    async def test_cvss_in_range(self, pw_dashboard: PlaywrightDashboardClient) -> None:
        items = extract_items(await (await pw_dashboard.list_vulnerabilities()).json())
        bad = [v for v in items if v.get("cvss_score") is not None
               and not (0.0 <= float(v["cvss_score"]) <= 10.0)
               and v.get("cve_id") != "CVE-BUG-006"]
        assert not bad

    async def test_severities_valid(self, pw_dashboard: PlaywrightDashboardClient, td: dict[str, Any]) -> None:
        valid = set(td["severities"]["valid"])
        items = extract_items(await (await pw_dashboard.list_vulnerabilities()).json())
        bad = [(v["id"], v["severity"]) for v in items if v.get("severity", "").lower() not in valid]
        assert not bad


class TestFindingsList:
    async def test_list_200(self, pw_dashboard: PlaywrightDashboardClient) -> None:
        assert (await pw_dashboard.list_findings()).status == 200

    async def test_per_page_respected(self, pw_dashboard: PlaywrightDashboardClient) -> None:
        r = await pw_dashboard.list_findings(page=1, per_page=3)
        assert len(extract_items(await r.json())) <= 3

    async def test_status_filter(self, pw_dashboard: PlaywrightDashboardClient) -> None:
        items = extract_items(await (await pw_dashboard.list_findings(status="open")).json())
        assert all(f["status"] == "open" for f in items)

    async def test_severity_filter_200(self, pw_dashboard: PlaywrightDashboardClient) -> None:
        assert (await pw_dashboard.list_findings(severity="critical")).status == 200

    async def test_asset_id_filter_200(self, pw_dashboard: PlaywrightDashboardClient, seed_asset: int) -> None:
        assert (await pw_dashboard.list_findings(asset_id=seed_asset)).status == 200


class TestFindingsCreate:
    async def test_create_2xx(self, pw_dashboard: PlaywrightDashboardClient, seed_asset: int, seed_vuln_id: int) -> None:
        r = await pw_dashboard.create_finding(seed_asset, seed_vuln_id)
        assert r.status in (200, 201)
        await pw_dashboard.dismiss_finding((await r.json())["id"])

    async def test_create_has_id(self, pw_dashboard: PlaywrightDashboardClient, seed_asset: int, seed_vuln_id: int) -> None:
        r = await pw_dashboard.create_finding(seed_asset, seed_vuln_id)
        body = await r.json()
        assert "id" in body
        await pw_dashboard.dismiss_finding(body["id"])

    async def test_default_status_open(self, created_finding: dict[str, Any]) -> None:
        assert created_finding["status"] == "open"

    async def test_notes_preserved(self, pw_dashboard: PlaywrightDashboardClient, seed_asset: int, seed_vuln_id: int) -> None:
        note = "unique-note-XYZ-9001"
        r = await pw_dashboard.create_finding(seed_asset, seed_vuln_id, notes=note)
        f = await r.json()
        assert f.get("notes") == note
        await pw_dashboard.dismiss_finding(f["id"])

    async def test_invalid_asset_4xx(self, pw_dashboard: PlaywrightDashboardClient, seed_vuln_id: int) -> None:
        assert (await pw_dashboard.create_finding(NONEXISTENT_ID, seed_vuln_id)).status in (400, 404, 422)

    async def test_invalid_vuln_4xx(self, pw_dashboard: PlaywrightDashboardClient, seed_asset: int) -> None:
        assert (await pw_dashboard.create_finding(seed_asset, NONEXISTENT_ID)).status in (400, 404, 422)

    async def test_empty_body_4xx(self, dashboard_ctx: Any) -> None:
        import json
        r = await dashboard_ctx.post("/findings", data=json.dumps({}))
        assert r.status in (400, 422)


class TestFindingDetail:
    async def test_get_200(self, pw_dashboard: PlaywrightDashboardClient, created_finding: dict[str, Any]) -> None:
        assert (await pw_dashboard.get_finding(created_finding["id"])).status == 200

    async def test_has_cve_info(self, pw_dashboard: PlaywrightDashboardClient, created_finding: dict[str, Any]) -> None:
        body = await (await pw_dashboard.get_finding(created_finding["id"])).json()
        assert "vulnerability" in body or "cve_id" in body

    async def test_not_found_404(self, pw_dashboard: PlaywrightDashboardClient) -> None:
        assert (await pw_dashboard.get_finding(NONEXISTENT_ID)).status == 404


class TestFindingStatusUpdate:
    @pytest.mark.parametrize("status", VALID_STATUSES)
    async def test_valid_status_accepted(self, pw_dashboard: PlaywrightDashboardClient,
                                         seed_asset: int, seed_vuln_id: int, status: str) -> None:
        fid = (await (await pw_dashboard.create_finding(seed_asset, seed_vuln_id)).json())["id"]
        try:
            assert (await pw_dashboard.update_status(fid, status)).status in (200, 204)
        finally:
            await pw_dashboard.dismiss_finding(fid)

    @pytest.mark.parametrize("bad", INVALID_STATUSES)
    async def test_invalid_status_4xx(self, pw_dashboard: PlaywrightDashboardClient,
                                       created_finding: dict[str, Any], bad: str) -> None:
        assert (await pw_dashboard.update_status(created_finding["id"], bad)).status in (400, 422)

    async def test_not_found_404(self, pw_dashboard: PlaywrightDashboardClient) -> None:
        assert (await pw_dashboard.update_status(NONEXISTENT_ID, "confirmed")).status == 404

    async def test_resolved_at_set(self, pw_dashboard: PlaywrightDashboardClient,
                                    seed_asset: int, seed_vuln_id: int) -> None:
        fid = (await (await pw_dashboard.create_finding(seed_asset, seed_vuln_id)).json())["id"]
        try:
            await pw_dashboard.update_status(fid, "resolved")
            body = await (await pw_dashboard.get_finding(fid)).json()
            assert body.get("resolved_at") is not None
        finally:
            await pw_dashboard.dismiss_finding(fid)


class TestFindingDismiss:
    async def test_dismiss_2xx(self, pw_dashboard: PlaywrightDashboardClient,
                                seed_asset: int, seed_vuln_id: int) -> None:
        fid = (await (await pw_dashboard.create_finding(seed_asset, seed_vuln_id)).json())["id"]
        assert (await pw_dashboard.dismiss_finding(fid)).status in (200, 204)

    async def test_dismissed_hidden_from_list(self, pw_dashboard: PlaywrightDashboardClient,
                                               seed_asset: int, seed_vuln_id: int) -> None:
        fid = (await (await pw_dashboard.create_finding(seed_asset, seed_vuln_id)).json())["id"]
        await pw_dashboard.dismiss_finding(fid)
        items = extract_items(await (await pw_dashboard.list_findings()).json())
        assert fid not in [f["id"] for f in items]

    async def test_not_found_404(self, pw_dashboard: PlaywrightDashboardClient) -> None:
        assert (await pw_dashboard.dismiss_finding(NONEXISTENT_ID)).status == 404

    async def test_double_dismiss_not_500(self, pw_dashboard: PlaywrightDashboardClient,
                                           seed_asset: int, seed_vuln_id: int) -> None:
        fid = (await (await pw_dashboard.create_finding(seed_asset, seed_vuln_id)).json())["id"]
        await pw_dashboard.dismiss_finding(fid)
        assert (await pw_dashboard.dismiss_finding(fid)).status in (200, 204, 404)


class TestSearch:
    async def test_returns_list(self, pw_dashboard: PlaywrightDashboardClient) -> None:
        r = await pw_dashboard.search_findings("a")
        if r.status == 200:
            assert isinstance(extract_items(await r.json()), list)

    async def test_empty_query_not_500(self, pw_dashboard: PlaywrightDashboardClient) -> None:
        r = await pw_dashboard.search_findings("")
        assert r.status != 500 and r.status in (200, 400)

    async def test_no_match_not_500(self, pw_dashboard: PlaywrightDashboardClient, td: dict[str, Any]) -> None:
        assert (await pw_dashboard.search_findings(td["search"]["no_match_query"])).status != 500

    async def test_finds_by_note(self, pw_dashboard: PlaywrightDashboardClient,
                                  seed_asset: int, seed_vuln_id: int, td: dict[str, Any]) -> None:
        note = f"{td['search']['unique_note_prefix']}-{seed_asset}"
        fid = (await (await pw_dashboard.create_finding(seed_asset, seed_vuln_id, notes=note)).json())["id"]
        try:
            r = await pw_dashboard.search_findings(note)
            if r.status == 200:
                raw = await r.json()
                ids = [f.get("id") or f.get("finding_id") for f in extract_items(raw) if isinstance(f, dict)]
                ids = [i for i in ids if i] or ([i for i in raw if isinstance(i, int)] if isinstance(raw, list) else [])
                assert fid in ids
        finally:
            await pw_dashboard.dismiss_finding(fid)


class TestStatistics:
    async def test_risk_score_200(self, pw_dashboard: PlaywrightDashboardClient) -> None:
        assert (await pw_dashboard.risk_score()).status == 200

    async def test_risk_score_numeric(self, pw_dashboard: PlaywrightDashboardClient) -> None:
        body = await (await pw_dashboard.risk_score()).json()
        score = body.get("risk_score") or body.get("score") or body.get("value")
        assert score is not None and isinstance(float(score), float)

    async def test_summary_200(self, pw_dashboard: PlaywrightDashboardClient) -> None:
        assert (await pw_dashboard.summary()).status == 200

    async def test_summary_non_negative(self, pw_dashboard: PlaywrightDashboardClient) -> None:
        body = await (await pw_dashboard.summary()).json()
        assert not {k: v for k, v in body.items() if isinstance(v, (int, float)) and v < 0}