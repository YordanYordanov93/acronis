"""Part 2 — Database Validation Tests (asyncpg)"""
from __future__ import annotations
from typing import Any
import pytest
from helpers.api import DashboardClient
from helpers.db import AssetDB, FindingDB, SchemaDB, VulnerabilityDB

pytestmark = pytest.mark.asyncio

REQUIRED_COLUMNS: dict[str, set[str]] = {
    "vulnerabilities": {"id", "cve_id", "title", "severity", "cvss_score", "published_date", "created_at"},
    "findings":        {"id", "asset_id", "vulnerability_id", "status", "detected_at", "resolved_at", "scanner", "notes", "is_dismissed"},
    "assets":          {"id", "hostname", "ip_address", "asset_type", "environment", "os", "is_active", "created_at"},
    "scans":           {"id", "asset_id", "scanner_name", "status", "started_at", "completed_at", "findings_count"},
}


class TestSchema:
    @pytest.mark.parametrize("table,expected", REQUIRED_COLUMNS.items())
    async def test_required_columns_present(self, db: Any, table: str, expected: set[str]) -> None:
        missing = expected - await SchemaDB.column_names(db, table)
        assert not missing, f"Table '{table}' missing: {missing}"


class TestDismissIntegrity:
    async def test_dismiss_sets_is_dismissed(self, db: Any, seed_asset: int,
                                             seed_vuln_id: int, dashboard_client: DashboardClient) -> None:
        finding = await dashboard_client.create_finding(seed_asset, seed_vuln_id)
        fid = finding["id"]
        await dashboard_client.dismiss_finding(fid)
        assert await FindingDB.is_dismissed(db, fid) is True


class TestStatusIntegrity:
    @pytest.mark.parametrize("status", ["confirmed", "in_progress", "resolved"])
    async def test_status_persisted(self, db: Any, seed_asset: int, seed_vuln_id: int,
                                     dashboard_client: DashboardClient, status: str) -> None:
        fid = (await dashboard_client.create_finding(seed_asset, seed_vuln_id))["id"]
        try:
            await dashboard_client.update_status(fid, status)
            assert await FindingDB.status(db, fid) == status
        finally:
            await dashboard_client.dismiss_finding(fid)

    async def test_resolved_at_set_on_resolve(self, db: Any, seed_asset: int,
                                               seed_vuln_id: int, dashboard_client: DashboardClient) -> None:
        fid = (await dashboard_client.create_finding(seed_asset, seed_vuln_id))["id"]
        try:
            await dashboard_client.update_status(fid, "resolved")
            assert await FindingDB.resolved_at(db, fid) is not None
        finally:
            await dashboard_client.dismiss_finding(fid)

    async def test_resolved_at_null_for_new_finding(self, db: Any, seed_asset: int,
                                                     seed_vuln_id: int, dashboard_client: DashboardClient) -> None:
        fid = (await dashboard_client.create_finding(seed_asset, seed_vuln_id))["id"]
        try:
            assert await FindingDB.resolved_at(db, fid) is None
        finally:
            await dashboard_client.dismiss_finding(fid)


class TestConstraints:
    async def test_cvss_in_range(self, db: Any) -> None:
        bad = await VulnerabilityDB.out_of_range_cvss(db, exclude=("CVE-BUG-006",))
        assert not bad

    async def test_severities_valid(self, db: Any) -> None:
        assert not await VulnerabilityDB.with_invalid_severity(db)

    async def test_finding_statuses_valid(self, db: Any) -> None:
        valid = ("open", "confirmed", "in_progress", "resolved", "false_positive")
        rows = await db.fetch(
            "SELECT DISTINCT status FROM findings WHERE status != ALL($1::text[])", list(valid)
        )
        assert not rows

    async def test_no_orphaned_findings_by_asset(self, db: Any) -> None:
        assert not await FindingDB.orphaned_by_asset(db)

    async def test_no_orphaned_findings_by_vuln(self, db: Any) -> None:
        assert not await FindingDB.orphaned_by_vulnerability(db)

    async def test_cve_id_not_null(self, db: Any) -> None:
        rows = await db.fetch("SELECT id FROM vulnerabilities WHERE cve_id IS NULL OR cve_id = ''")
        assert not rows

    async def test_detected_at_not_null(self, db: Any) -> None:
        rows = await db.fetch("SELECT id FROM findings WHERE detected_at IS NULL")
        assert not rows

    async def test_hostname_not_null(self, db: Any) -> None:
        rows = await db.fetch("SELECT id FROM assets WHERE hostname IS NULL OR hostname = ''")
        assert not rows

    async def test_no_orphaned_scans(self, db: Any) -> None:
        assert not await AssetDB.orphaned_scans(db)