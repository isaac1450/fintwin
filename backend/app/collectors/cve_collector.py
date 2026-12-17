"""
FinTwin AI — 데이터 수집 엔진 (FR-01, FR-02)
NVD API 2.0 / CISA KEV / FIRST EPSS 연동
외부 API 장애 시 demo_seed.json 폴백
"""
from __future__ import annotations

import json
import logging
import os
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx

from app.models.database import get_connection

logger = logging.getLogger(__name__)

DATA_DIR = Path(__file__).parent.parent.parent / "data"
DEMO_SEED = DATA_DIR / "cve" / "demo_seed.json"

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_BASE = "https://api.first.org/data/v1/epss"

NVD_API_KEY = os.getenv("NVD_API_KEY", "")
REQUEST_TIMEOUT = 30
RETRY_COUNT = 3
RETRY_DELAY = 6.0   # NVD rate limit: 50 req/30s (with key), 5 req/30s (without)


# ------------------------------------------------------------------
# NVD 수집
# ------------------------------------------------------------------

def _nvd_headers() -> dict:
    h: dict = {"Accept": "application/json"}
    if NVD_API_KEY:
        h["apiKey"] = NVD_API_KEY
    return h


def fetch_nvd_recent(days: int = 7) -> List[dict]:
    """최근 N일간 공개 CVE 수집. 실패 시 빈 리스트 반환."""
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    params = {
        "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "pubEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "resultsPerPage": 2000,
        "startIndex": 0,
    }
    all_items: List[dict] = []
    with httpx.Client(timeout=REQUEST_TIMEOUT) as client:
        while True:
            resp = _nvd_get(client, NVD_BASE, params)
            if resp is None:
                break
            vulns = resp.get("vulnerabilities", [])
            all_items.extend(vulns)
            total = resp.get("totalResults", 0)
            params["startIndex"] += len(vulns)
            if params["startIndex"] >= total or not vulns:
                break
            if not NVD_API_KEY:
                time.sleep(RETRY_DELAY)
    return all_items


def _nvd_get(client: httpx.Client, url: str, params: dict) -> Optional[dict]:
    for attempt in range(RETRY_COUNT):
        try:
            r = client.get(url, params=params, headers=_nvd_headers())
            if r.status_code == 200:
                return r.json()
            if r.status_code == 429:
                time.sleep(RETRY_DELAY * (attempt + 1))
        except Exception as e:
            logger.warning("NVD 요청 실패 (시도 %d): %s", attempt + 1, e)
            time.sleep(RETRY_DELAY)
    return None


def parse_nvd_item(item: dict) -> Optional[dict]:
    """NVD API 2.0 응답 파싱"""
    try:
        cve = item.get("cve", {})
        cve_id = cve.get("id", "")
        if not cve_id:
            return None

        # 설명 (영문 우선)
        descs = cve.get("descriptions", [])
        desc_en = next((d["value"] for d in descs if d.get("lang") == "en"), "")

        # CVSS
        metrics = cve.get("metrics", {})
        cvss_score, cvss_vector, cvss_version = None, None, None
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            mlist = metrics.get(key, [])
            if mlist:
                m = mlist[0].get("cvssData", {})
                cvss_score = m.get("baseScore")
                cvss_vector = m.get("vectorString")
                cvss_version = m.get("version")
                break

        # CWE
        weaknesses = cve.get("weaknesses", [])
        cwe_ids = []
        for w in weaknesses:
            for d in w.get("description", []):
                if d.get("value", "").startswith("CWE-"):
                    cwe_ids.append(d["value"])

        # CPE / 영향 제품
        configs = cve.get("configurations", [])
        cpe_list = []
        affected_products = []
        for cfg in configs:
            for node in cfg.get("nodes", []):
                for cpe_match in node.get("cpeMatch", []):
                    uri = cpe_match.get("criteria", "")
                    if uri:
                        cpe_list.append(uri)
                    parts = uri.split(":") if uri else []
                    if len(parts) >= 5:
                        affected_products.append({
                            "vendor": parts[3] if len(parts) > 3 else None,
                            "product": parts[4] if len(parts) > 4 else None,
                            "package": parts[4].replace("_", "-") if len(parts) > 4 else None,
                            "version_start_including": cpe_match.get("versionStartIncluding"),
                            "version_start_excluding": cpe_match.get("versionStartExcluding"),
                            "version_end_including": cpe_match.get("versionEndIncluding"),
                            "version_end_excluding": cpe_match.get("versionEndExcluding"),
                        })

        # 참조 URL
        refs = [{"url": r.get("url", ""), "source": r.get("source", "")}
                for r in cve.get("references", [])]

        return {
            "cve_id": cve_id,
            "description_en": desc_en,
            "published_at": cve.get("published"),
            "modified_at": cve.get("lastModified"),
            "cvss_score": cvss_score,
            "cvss_vector": cvss_vector,
            "cvss_version": cvss_version,
            "cwe_ids": json.dumps(cwe_ids),
            "cpe_list": json.dumps(cpe_list),
            "affected_products": json.dumps(affected_products),
            "references_json": json.dumps(refs),
            "epss_score": None,
            "epss_percentile": None,
            "epss_updated_at": None,
            "kev": 0,
            "kev_added_date": None,
            "kev_vendor_project": None,
            "data_source": "nvd_api",
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
    except Exception as e:
        logger.warning("NVD 항목 파싱 실패: %s", e)
        return None


# ------------------------------------------------------------------
# CISA KEV
# ------------------------------------------------------------------

def fetch_kev() -> Dict[str, dict]:
    """CISA KEV 전체 목록 → {cve_id: {added_date, vendor_project}}"""
    try:
        r = httpx.get(KEV_URL, timeout=REQUEST_TIMEOUT)
        if r.status_code == 200:
            data = r.json()
            return {
                v["cveID"]: {
                    "added_date": v.get("dateAdded"),
                    "vendor_project": v.get("vendorProject"),
                }
                for v in data.get("vulnerabilities", [])
            }
    except Exception as e:
        logger.warning("KEV 수집 실패: %s", e)
    return {}


# ------------------------------------------------------------------
# FIRST EPSS
# ------------------------------------------------------------------

def fetch_epss(cve_ids: List[str]) -> Dict[str, dict]:
    """EPSS 점수 배치 조회 → {cve_id: {score, percentile}}"""
    result: Dict[str, dict] = {}
    if not cve_ids:
        return result
    # EPSS API는 쉼표 구분 cve_id 지원 (최대 100개씩 분할)
    batch_size = 100
    try:
        with httpx.Client(timeout=REQUEST_TIMEOUT) as client:
            for i in range(0, len(cve_ids), batch_size):
                batch = cve_ids[i:i + batch_size]
                r = client.get(EPSS_BASE, params={"cve": ",".join(batch)})
                if r.status_code == 200:
                    for item in r.json().get("data", []):
                        result[item["cve"]] = {
                            "score": float(item.get("epss", 0)),
                            "percentile": float(item.get("percentile", 0)),
                        }
    except Exception as e:
        logger.warning("EPSS 수집 실패: %s", e)
    return result


# ------------------------------------------------------------------
# DB 저장
# ------------------------------------------------------------------

def upsert_cves(rows: List[dict]) -> int:
    if not rows:
        return 0
    sql = """
    INSERT INTO cves (
        cve_id, description_en, published_at, modified_at,
        cvss_score, cvss_vector, cvss_version, cwe_ids,
        cpe_list, affected_products, references_json,
        epss_score, epss_percentile, epss_updated_at,
        kev, kev_added_date, kev_vendor_project,
        data_source, updated_at
    ) VALUES (
        :cve_id, :description_en, :published_at, :modified_at,
        :cvss_score, :cvss_vector, :cvss_version, :cwe_ids,
        :cpe_list, :affected_products, :references_json,
        :epss_score, :epss_percentile, :epss_updated_at,
        :kev, :kev_added_date, :kev_vendor_project,
        :data_source, :updated_at
    )
    ON CONFLICT(cve_id) DO UPDATE SET
        description_en=excluded.description_en,
        modified_at=excluded.modified_at,
        cvss_score=excluded.cvss_score,
        cvss_vector=excluded.cvss_vector,
        cvss_version=excluded.cvss_version,
        cwe_ids=excluded.cwe_ids,
        cpe_list=excluded.cpe_list,
        affected_products=excluded.affected_products,
        references_json=excluded.references_json,
        epss_score=excluded.epss_score,
        epss_percentile=excluded.epss_percentile,
        epss_updated_at=excluded.epss_updated_at,
        kev=excluded.kev,
        kev_added_date=excluded.kev_added_date,
        kev_vendor_project=excluded.kev_vendor_project,
        data_source=excluded.data_source,
        updated_at=excluded.updated_at
    """
    with get_connection() as conn:
        conn.executemany(sql, rows)
    return len(rows)


# ------------------------------------------------------------------
# 데모 시드 로드 (오프라인 폴백)
# ------------------------------------------------------------------

def _demo_seed_rows() -> List[dict]:
    items = json.loads(DEMO_SEED.read_text(encoding="utf-8"))
    rows = []
    for item in items:
        rows.append({
            "cve_id": item["cve_id"],
            "description_en": item["description_en"],
            "published_at": item["published_at"],
            "modified_at": item["modified_at"],
            "cvss_score": item.get("cvss_score"),
            "cvss_vector": item.get("cvss_vector"),
            "cvss_version": item.get("cvss_version"),
            "cwe_ids": json.dumps(item.get("cwe_ids", [])),
            "cpe_list": json.dumps(item.get("cpe_list", [])),
            "affected_products": json.dumps(item.get("affected_products", [])),
            "references_json": json.dumps(item.get("references", [])),
            "epss_score": item.get("epss_score"),
            "epss_percentile": item.get("epss_percentile"),
            "epss_updated_at": item.get("epss_updated_at"),
            "kev": 1 if item.get("kev") else 0,
            "kev_added_date": item.get("kev_added_date"),
            "kev_vendor_project": item.get("kev_vendor_project"),
            "data_source": item.get("data_source", "demo_seed"),
            "updated_at": item.get("updated_at"),
        })
    return rows


# ------------------------------------------------------------------
# 메인 수집 작업
# ------------------------------------------------------------------

def run_collection(days: int = 7, force_demo: bool = False) -> dict:
    """
    전체 수집 파이프라인 실행.
    force_demo=True 또는 NVD 장애 시 데모 시드 데이터 사용.
    """
    from app.models.database import init_db
    init_db()

    summary = {"nvd": 0, "kev_updated": 0, "epss_updated": 0, "source": "nvd_api"}

    if force_demo:
        rows = _demo_seed_rows()
        upsert_cves(rows)
        summary["nvd"] = len(rows)
        summary["source"] = "demo_seed"
        logger.info("데모 시드 %d건 로드", len(rows))
        return summary

    # NVD 수집
    raw_items = fetch_nvd_recent(days)
    rows = []
    for item in raw_items:
        parsed = parse_nvd_item(item)
        if parsed:
            rows.append(parsed)

    # NVD 장애 시 데모 폴백
    if not rows:
        logger.warning("NVD 수집 결과 없음 — 데모 시드로 폴백")
        rows = _demo_seed_rows()
        summary["source"] = "demo_seed_fallback"

    upsert_cves(rows)
    summary["nvd"] = len(rows)

    # KEV 적용
    kev_map = fetch_kev()
    if kev_map:
        with get_connection() as conn:
            for cve_id, kev_info in kev_map.items():
                conn.execute(
                    "UPDATE cves SET kev=1, kev_added_date=?, kev_vendor_project=? WHERE cve_id=?",
                    (kev_info["added_date"], kev_info["vendor_project"], cve_id)
                )
        summary["kev_updated"] = len(kev_map)

    # EPSS 적용
    cve_ids = [r["cve_id"] for r in rows]
    epss_map = fetch_epss(cve_ids)
    if epss_map:
        now = datetime.now(timezone.utc).isoformat()
        with get_connection() as conn:
            for cve_id, epss in epss_map.items():
                conn.execute(
                    "UPDATE cves SET epss_score=?, epss_percentile=?, epss_updated_at=? WHERE cve_id=?",
                    (epss["score"], epss["percentile"], now, cve_id)
                )
        summary["epss_updated"] = len(epss_map)

    # 데모 시드는 항상 존재 보장 (오프라인 테스트용)
    demo_rows = _demo_seed_rows()
    upsert_cves(demo_rows)

    logger.info("수집 완료: %s", summary)
    return summary
