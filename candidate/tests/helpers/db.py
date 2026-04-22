from __future__ import annotations
from datetime import datetime
from typing import Any

Row = dict[str, Any]


class FindingDB:
    @staticmethod
    async def is_dismissed(db: Any, fid: int) -> bool:
        row = await db.fetchrow("SELECT is_dismissed FROM findings WHERE id = $1", fid)
        return bool(row and row["is_dismissed"])

    @staticmethod
    async def status(db: Any, fid: int) -> str | None:
        row = await db.fetchrow("SELECT status FROM findings WHERE id = $1", fid)
        return row["status"] if row else None

    @staticmethod
    async def resolved_at(db: Any, fid: int) -> datetime | None:
        row = await db.fetchrow("SELECT resolved_at FROM findings WHERE id = $1", fid)
        return row["resolved_at"] if row else None

    @staticmethod
    async def orphaned_by_asset(db: Any) -> list[Row]:
        return await db.fetch("""
            SELECT f.id FROM findings f
            LEFT JOIN assets a ON a.id = f.asset_id
            WHERE a.id IS NULL
        """)

    @staticmethod
    async def orphaned_by_vulnerability(db: Any) -> list[Row]:
        return await db.fetch("""
            SELECT f.id FROM findings f
            LEFT JOIN vulnerabilities v ON v.id = f.vulnerability_id
            WHERE v.id IS NULL
        """)


class VulnerabilityDB:
    @staticmethod
    async def out_of_range_cvss(db: Any, exclude: tuple[str, ...] = ()) -> list[Row]:
        if exclude:
            return await db.fetch(
                "SELECT id, cvss_score FROM vulnerabilities "
                "WHERE (cvss_score < 0 OR cvss_score > 10) AND cve_id != ALL($1::text[])",
                list(exclude),
            )
        return await db.fetch(
            "SELECT id, cvss_score FROM vulnerabilities WHERE cvss_score < 0 OR cvss_score > 10"
        )

    @staticmethod
    async def with_invalid_severity(db: Any) -> list[Row]:
        return await db.fetch("""
            SELECT DISTINCT severity FROM vulnerabilities
            WHERE severity NOT IN ('low','medium','high','critical')
        """)


class AssetDB:
    @staticmethod
    async def orphaned_scans(db: Any) -> list[Row]:
        return await db.fetch("""
            SELECT s.id FROM scans s
            LEFT JOIN assets a ON a.id = s.asset_id
            WHERE a.id IS NULL
        """)


class SchemaDB:
    @staticmethod
    async def column_names(db: Any, table: str) -> set[str]:
        rows = await db.fetch(
            "SELECT column_name FROM information_schema.columns WHERE table_name = $1", table
        )
        return {row["column_name"] for row in rows}