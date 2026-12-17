"""
FinTwin AI — SQLite 데이터베이스 초기화 및 스키마
"""
from __future__ import annotations

import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent.parent.parent / "data" / "fintwin.db"


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db() -> None:
    """테이블 생성 (없으면 생성, 있으면 유지)"""
    with get_connection() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS cves (
            cve_id          TEXT PRIMARY KEY,
            description_en  TEXT,
            published_at    TEXT,
            modified_at     TEXT,
            cvss_score      REAL,
            cvss_vector     TEXT,
            cvss_version    TEXT,
            cwe_ids         TEXT,       -- JSON 배열
            cpe_list        TEXT,       -- JSON 배열
            affected_products TEXT,     -- JSON 배열
            references_json TEXT,       -- JSON 배열
            epss_score      REAL,
            epss_percentile REAL,
            epss_updated_at TEXT,
            kev             INTEGER DEFAULT 0,
            kev_added_date  TEXT,
            kev_vendor_project TEXT,
            data_source     TEXT,
            updated_at      TEXT
        );

        CREATE TABLE IF NOT EXISTS servers (
            hostname    TEXT NOT NULL,
            role        TEXT,
            os          TEXT,
            package     TEXT NOT NULL,
            version     TEXT,
            PRIMARY KEY (hostname, package)
        );

        CREATE TABLE IF NOT EXISTS server_matches (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            cve_id          TEXT NOT NULL,
            hostname        TEXT NOT NULL,
            role            TEXT,
            package         TEXT,
            installed_ver   TEXT,
            vuln_range      TEXT,
            match_status    TEXT,   -- potentially_affected | needs_review | not_affected
            match_reason    TEXT,
            updated_at      TEXT,
            FOREIGN KEY (cve_id) REFERENCES cves(cve_id)
        );

        CREATE TABLE IF NOT EXISTS ai_cards (
            cve_id          TEXT PRIMARY KEY,
            summary_ko      TEXT,
            analogy_ko      TEXT,
            stages_json     TEXT,       -- JSON 배열
            cached_at       TEXT
        );

        CREATE TABLE IF NOT EXISTS patch_status (
            cve_id          TEXT NOT NULL,
            hostname        TEXT NOT NULL,
            status          TEXT NOT NULL DEFAULT 'open',  -- open | patched | wontfix
            updated_at      TEXT,
            PRIMARY KEY (cve_id, hostname)
        );

        CREATE INDEX IF NOT EXISTS idx_cves_published ON cves(published_at);
        CREATE INDEX IF NOT EXISTS idx_cves_cvss ON cves(cvss_score);
        CREATE INDEX IF NOT EXISTS idx_cves_epss ON cves(epss_score);
        CREATE INDEX IF NOT EXISTS idx_cves_kev ON cves(kev);
        CREATE INDEX IF NOT EXISTS idx_matches_cve ON server_matches(cve_id);
        CREATE INDEX IF NOT EXISTS idx_matches_host ON server_matches(hostname);
        CREATE INDEX IF NOT EXISTS idx_patch_cve ON patch_status(cve_id);
        CREATE INDEX IF NOT EXISTS idx_patch_host ON patch_status(hostname);
        """)
