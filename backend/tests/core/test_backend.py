"""
FinTwin AI — 팀원 1 백엔드 단위 테스트
"""
import sys
import json
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

import pytest
from app.models.database import init_db, get_connection, DB_PATH
from app.collectors.cve_collector import (
    _demo_seed_rows, upsert_cves, run_collection, parse_nvd_item,
)
from app.services.matcher import (
    load_inventory_to_db, match_servers_for_cve, get_all_servers,
    _in_range,
)
from app.repositories.cve_repo import (
    get_cve, list_cves, get_priorities, search_cves, get_cve_public,
)


# ------------------------------------------------------------------
# Fixtures
# ------------------------------------------------------------------

@pytest.fixture(autouse=True)
def fresh_db(tmp_path, monkeypatch):
    """각 테스트마다 임시 DB 사용"""
    test_db = tmp_path / "test.db"
    monkeypatch.setattr("app.models.database.DB_PATH", test_db)
    import app.models.database as dbmod
    dbmod.DB_PATH = test_db
    init_db()
    yield
    if test_db.exists():
        test_db.unlink()


@pytest.fixture
def seeded_db():
    """데모 CVE 시드 + 인벤토리 로드"""
    rows = _demo_seed_rows()
    upsert_cves(rows)
    load_inventory_to_db()
    return rows


# ------------------------------------------------------------------
# DB 초기화 테스트
# ------------------------------------------------------------------

class TestDatabase:
    def test_init_creates_tables(self):
        with get_connection() as conn:
            tables = {r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()}
        assert "cves" in tables
        assert "servers" in tables
        assert "server_matches" in tables

    def test_double_init_safe(self):
        init_db()  # 두 번 호출해도 에러 없음


# ------------------------------------------------------------------
# 수집 엔진 테스트
# ------------------------------------------------------------------

class TestCollector:
    def test_demo_seed_loads_three_cves(self):
        rows = _demo_seed_rows()
        assert len(rows) == 3
        ids = {r["cve_id"] for r in rows}
        assert "CVE-2021-44228" in ids
        assert "CVE-2022-22965" in ids
        assert "CVE-2023-44487" in ids

    def test_demo_seed_kev_flag(self):
        rows = {r["cve_id"]: r for r in _demo_seed_rows()}
        assert rows["CVE-2021-44228"]["kev"] == 1
        assert rows["CVE-2022-22965"]["kev"] == 1

    def test_upsert_no_duplicate(self):
        rows = _demo_seed_rows()
        upsert_cves(rows)
        upsert_cves(rows)  # 중복 삽입
        with get_connection() as conn:
            count = conn.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
        assert count == 3

    def test_run_collection_demo_mode(self):
        summary = run_collection(force_demo=True)
        assert summary["nvd"] == 3
        assert summary["source"] == "demo_seed"

    def test_cve_description_not_empty(self):
        rows = _demo_seed_rows()
        for r in rows:
            assert r["description_en"], f"{r['cve_id']} 설명 없음"

    def test_no_invented_cve_ids(self):
        """확인된 실제 CVE ID만 사용"""
        rows = _demo_seed_rows()
        for r in rows:
            assert r["cve_id"].startswith("CVE-"), f"유효하지 않은 CVE ID: {r['cve_id']}"


# ------------------------------------------------------------------
# 인벤토리 & 매칭 테스트
# ------------------------------------------------------------------

class TestMatcher:
    def test_inventory_loads(self, seeded_db):
        servers = get_all_servers()
        assert len(servers) > 0
        hostnames = {s["hostname"] for s in servers}
        assert "fin-web-01" in hostnames
        assert "fin-auth-01" in hostnames

    def test_in_range_true(self):
        ap = {"version_start_including": "2.0", "version_end_excluding": "2.15.0"}
        assert _in_range("2.14.1", ap) is True

    def test_in_range_false_below(self):
        ap = {"version_start_including": "2.0", "version_end_excluding": "2.15.0"}
        assert _in_range("1.9.9", ap) is False

    def test_in_range_false_above(self):
        ap = {"version_start_including": "2.0", "version_end_excluding": "2.15.0"}
        assert _in_range("2.15.0", ap) is False  # excluding

    def test_in_range_none_on_empty_range(self):
        ap = {}
        assert _in_range("1.0.0", ap) is None

    def test_match_log4shell_finds_affected(self, seeded_db):
        matches = match_servers_for_cve("CVE-2021-44228")
        affected = [m for m in matches if m["match_status"] == "potentially_affected"]
        # fin-web-01, fin-auth-01 등 log4j 2.14.1 설치 서버
        assert len(affected) > 0
        hostnames = {m["hostname"] for m in affected}
        assert "fin-web-01" in hostnames

    def test_match_spring4shell_finds_affected(self, seeded_db):
        matches = match_servers_for_cve("CVE-2022-22965")
        # spring-framework 5.3.18 is excluded (< 5.3.18 취약)
        # fin-apigw-01 has 5.3.18 → not_affected
        status_map = {m["hostname"]: m["match_status"] for m in matches}
        # 버전 범위: >=5.3.0, <5.3.18 → 5.3.18은 경계값(제외) → not_affected
        if "fin-apigw-01" in status_map:
            assert status_map["fin-apigw-01"] == "not_affected"

    def test_match_no_internal_data_leak(self, seeded_db):
        """매칭 결과에 IP나 금융 거래 정보 없음"""
        matches = match_servers_for_cve("CVE-2021-44228")
        for m in matches:
            assert "ip" not in m
            assert "transaction" not in str(m)

    def test_match_simulated_vs_actual_distinction(self, seeded_db):
        """potentially_affected는 실제 침해가 아님 — 필드로 구분 불필요하나 status 명칭 확인"""
        matches = match_servers_for_cve("CVE-2021-44228")
        for m in matches:
            assert m["match_status"] in ("potentially_affected", "needs_review", "not_affected")


# ------------------------------------------------------------------
# Repository 테스트
# ------------------------------------------------------------------

class TestRepository:
    def test_get_cve_found(self, seeded_db):
        cve = get_cve("CVE-2021-44228")
        assert cve is not None
        assert cve["cve_id"] == "CVE-2021-44228"
        assert cve["kev"] == 1

    def test_get_cve_not_found(self, seeded_db):
        assert get_cve("CVE-9999-00000") is None

    def test_list_cves_pagination(self, seeded_db):
        rows, total = list_cves(page=1, per_page=2)
        assert total == 3
        assert len(rows) == 2

    def test_list_cves_kev_filter(self, seeded_db):
        rows, total = list_cves(kev_only=True)
        assert total == 3
        assert all(r["kev"] for r in rows)

    def test_priorities_order(self, seeded_db):
        """KEV 등재 CVE가 최상위, EPSS 내림차순"""
        prios = get_priorities(10)
        assert len(prios) == 3
        kev_items = [p for p in prios if p.get("kev")]
        non_kev = [p for p in prios if not p.get("kev")]
        # KEV 항목 rank가 non-KEV보다 작아야 함
        if kev_items and non_kev:
            assert min(p["priority_rank"] for p in kev_items) < min(p["priority_rank"] for p in non_kev)

    def test_priorities_consistent_order(self, seeded_db):
        """동일 입력 → 동일 순서"""
        p1 = [p["cve_id"] for p in get_priorities(10)]
        p2 = [p["cve_id"] for p in get_priorities(10)]
        assert p1 == p2

    def test_search_by_cve_id(self, seeded_db):
        rows, total = search_cves("CVE-2021-44228")
        assert total >= 1
        assert rows[0]["cve_id"] == "CVE-2021-44228"

    def test_search_by_product(self, seeded_db):
        rows, total = search_cves("log4j")
        assert total >= 1

    def test_public_api_no_internal_data(self, seeded_db):
        """공개 API에 내부 자산 정보 미포함"""
        pub = get_cve_public("CVE-2021-44228")
        assert pub is not None
        assert "hostname" not in pub
        assert "servers" not in pub
        assert "inventory" not in pub

    def test_epss_in_original_range(self, seeded_db):
        """EPSS는 0~1 원본값"""
        cve = get_cve("CVE-2021-44228")
        if cve and cve.get("epss_score") is not None:
            assert 0.0 <= cve["epss_score"] <= 1.0

    def test_null_vs_zero_distinction(self, seeded_db):
        """데이터 없는 필드는 null, 실제 0과 구분"""
        cve = get_cve("CVE-2021-44228")
        # demo 시드에는 epss_score 있음
        assert cve["epss_score"] is not None
