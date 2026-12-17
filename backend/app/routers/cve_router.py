"""
FinTwin AI — 팀원 1 백엔드 REST API 라우터 (FR-07)
9개 엔드포인트 구현 + 이벤트/패치 상태/서버별 CVE
"""
from __future__ import annotations

import json
import random
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Body, HTTPException, Query
from pydantic import BaseModel, Field

from app.repositories.cve_repo import (
    get_cve,
    get_cve_public,
    get_priorities,
    list_cves,
    search_cves,
)
from app.services.matcher import get_all_servers, get_matches_for_cve as _get_matches, get_server
from app.models.database import get_connection

router = APIRouter(tags=["cve-backend"])


# ------------------------------------------------------------------
# Pydantic 응답 모델
# ------------------------------------------------------------------

class AffectedProduct(BaseModel):
    vendor: Optional[str] = None
    product: Optional[str] = None
    package: Optional[str] = None
    version_start_including: Optional[str] = None
    version_start_excluding: Optional[str] = None
    version_end_including: Optional[str] = None
    version_end_excluding: Optional[str] = None


class CveReference(BaseModel):
    url: str
    source: str = ""


class CveBase(BaseModel):
    cve_id: str
    description_en: Optional[str] = None
    published_at: Optional[str] = None
    modified_at: Optional[str] = None
    cwe_ids: List[str] = Field(default_factory=list)
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    cvss_version: Optional[str] = None
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    kev: bool = False
    kev_added_date: Optional[str] = None
    affected_products: List[AffectedProduct] = Field(default_factory=list)
    affected_server_count: int = 0
    needs_review_server_count: int = 0
    references: List[CveReference] = Field(default_factory=list)
    data_source: Optional[str] = None
    updated_at: Optional[str] = None


class CvePublic(BaseModel):
    """GPT 연동 전용 — 공개 데이터만 포함, 내부 자산 정보 없음"""
    cve_id: str
    description_en: Optional[str] = None
    published_at: Optional[str] = None
    modified_at: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    cvss_version: Optional[str] = None
    cwe_ids: List[str] = Field(default_factory=list)
    epss_score: Optional[float] = None
    kev: bool = False
    affected_products: List[AffectedProduct] = Field(default_factory=list)
    references: List[CveReference] = Field(default_factory=list)
    data_source: Optional[str] = None


class PriorityItem(CveBase):
    priority_rank: int
    sort_basis: str


class ServerMatch(BaseModel):
    hostname: str
    role: Optional[str] = None
    package: Optional[str] = None
    installed_ver: Optional[str] = None
    vuln_range: Optional[str] = None
    match_status: str
    match_reason: Optional[str] = None


class ServerRow(BaseModel):
    hostname: str
    role: Optional[str] = None
    os: Optional[str] = None
    package: str
    version: Optional[str] = None


class PaginatedCves(BaseModel):
    items: List[CveBase]
    total: int
    page: int
    per_page: int


class PaginatedSearch(BaseModel):
    items: List[CveBase]
    total: int
    page: int
    per_page: int
    query: str


# ------------------------------------------------------------------
# 헬퍼
# ------------------------------------------------------------------

def _to_cve_base(row: dict) -> dict:
    """DB row → Pydantic 호환 dict"""
    affected = row.get("affected_products") or []
    if isinstance(affected, str):
        import json
        affected = json.loads(affected)

    refs = row.get("references") or row.get("references_json") or []
    if isinstance(refs, str):
        import json
        refs = json.loads(refs)

    cwe = row.get("cwe_ids") or []
    if isinstance(cwe, str):
        import json
        cwe = json.loads(cwe)

    # 영향 서버 수 집계
    matches = _get_matches(row["cve_id"])
    pa = sum(1 for m in matches if m["match_status"] == "potentially_affected")
    nr = sum(1 for m in matches if m["match_status"] == "needs_review")

    return {
        **row,
        "cwe_ids": cwe,
        "affected_products": affected,
        "references": refs,
        "kev": bool(row.get("kev")),
        "affected_server_count": row.get("affected_server_count", pa),
        "needs_review_server_count": row.get("needs_review_server_count", nr),
    }


# ------------------------------------------------------------------
# 엔드포인트
# ------------------------------------------------------------------

@router.get("/api/health")
def health() -> dict:
    return {"status": "ok", "module": "cve-backend"}


@router.get("/api/cves", response_model=PaginatedCves)
def list_cves_api(
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=100),
    kev_only: bool = Query(False),
    min_cvss: Optional[float] = Query(None, ge=0, le=10),
) -> dict:
    rows, total = list_cves(page, per_page, kev_only, min_cvss)
    return {"items": [_to_cve_base(r) for r in rows], "total": total, "page": page, "per_page": per_page}


@router.get("/api/cves/{cve_id}", response_model=CveBase)
def get_cve_api(cve_id: str) -> dict:
    row = get_cve(cve_id.upper())
    if not row:
        raise HTTPException(404, f"CVE '{cve_id}' 없음")
    return _to_cve_base(row)


@router.get("/api/cves/{cve_id}/public", response_model=CvePublic)
def get_cve_public_api(cve_id: str) -> dict:
    """팀원 2 GPT 연동 전용 — 공개 CVE 데이터만 반환"""
    row = get_cve_public(cve_id.upper())
    if not row:
        raise HTTPException(404, f"CVE '{cve_id}' 없음")
    cwe = row.get("cwe_ids") or []
    if isinstance(cwe, str):
        import json
        cwe = json.loads(cwe)
    affected = row.get("affected_products") or []
    refs = row.get("references") or []
    return {**row, "cwe_ids": cwe, "affected_products": affected, "references": refs, "kev": bool(row.get("kev"))}


@router.get("/api/cves/{cve_id}/affected-servers", response_model=List[ServerMatch])
def get_affected_servers(cve_id: str) -> list:
    """CVE 영향 서버 매칭 결과 반환"""
    return _get_matches(cve_id.upper())


@router.get("/api/priorities", response_model=List[PriorityItem])
def get_priorities_api(limit: int = Query(10, ge=1, le=50)) -> list:
    """우선순위 Top N (FR-06): KEV → EPSS → CVSS → CVE ID"""
    rows = get_priorities(limit)
    return [_to_cve_base(r) for r in rows]


@router.get("/api/servers", response_model=List[ServerRow])
def list_servers() -> list:
    return get_all_servers()


@router.get("/api/servers/{hostname}", response_model=List[ServerRow])
def get_server_api(hostname: str) -> list:
    rows = get_server(hostname)
    if not rows:
        raise HTTPException(404, f"서버 '{hostname}' 없음")
    return rows


@router.get("/api/search", response_model=PaginatedSearch)
def search_api(
    q: str = Query(..., min_length=1),
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=100),
) -> dict:
    rows, total = search_cves(q, page, per_page)
    return {"items": [_to_cve_base(r) for r in rows], "total": total, "page": page, "per_page": per_page, "query": q}


# ------------------------------------------------------------------
# 가상 보안 이벤트 생성기 (Overview 대시보드용)
# ------------------------------------------------------------------

_EVENT_TEMPLATES = [
    {"type": "critical", "action": "KEV 취약점 탐지", "detail": "{cve_id} 취약점이 {hostname} 서버에서 탐지되었습니다."},
    {"type": "warning",  "action": "취약 패키지 감지", "detail": "{hostname}에 취약한 {package} {version}이 설치되어 있습니다."},
    {"type": "info",     "action": "패치 권고 발행",   "detail": "{cve_id} 보안 패치 적용을 권고합니다."},
    {"type": "critical", "action": "EPSS 고위험 CVE",  "detail": "{cve_id} EPSS 점수가 임계값을 초과했습니다."},
    {"type": "warning",  "action": "미조치 CVE 존재",  "detail": "{hostname}에 {cve_id} 미조치 상태가 지속되고 있습니다."},
    {"type": "info",     "action": "NVD 데이터 갱신",  "detail": "최신 NVD 데이터가 업데이트되었습니다."},
    {"type": "critical", "action": "KEV 신규 등재",    "detail": "{cve_id}가 CISA KEV에 신규 등재되었습니다."},
    {"type": "warning",  "action": "인증 서버 취약점", "detail": "인증 서버 {hostname}에서 고위험 취약점이 발견되었습니다."},
]

def _generate_events(limit: int = 10) -> List[dict]:
    """서버 인벤토리 + CVE 데이터를 기반으로 현실적인 이벤트를 생성한다."""
    servers = get_all_servers()
    with get_connection() as conn:
        cves = conn.execute(
            "SELECT cve_id, kev, epss_score FROM cves ORDER BY kev DESC, epss_score DESC LIMIT 20"
        ).fetchall()

    if not servers or not cves:
        return []

    events = []
    now = datetime.now(timezone.utc)
    for i in range(limit):
        tmpl = _EVENT_TEMPLATES[i % len(_EVENT_TEMPLATES)]
        srv = servers[i % len(servers)]
        cve = dict(cves[i % len(cves)])
        offset = timedelta(minutes=random.randint(1, 180) + i * 7)
        ts = (now - offset).strftime("%Y-%m-%dT%H:%M:%SZ")
        events.append({
            "id": i + 1,
            "timestamp": ts,
            "type": tmpl["type"],
            "action": tmpl["action"],
            "detail": tmpl["detail"].format(
                cve_id=cve["cve_id"],
                hostname=srv["hostname"],
                package=srv.get("package", "package"),
                version=srv.get("version", "unknown"),
            ),
            "cve_id": cve["cve_id"],
            "hostname": srv["hostname"],
        })
    return sorted(events, key=lambda e: e["timestamp"], reverse=True)


@router.get("/api/events/recent", tags=["events"])
def recent_events(limit: int = Query(10, ge=1, le=50)) -> dict:
    """Overview 대시보드용 최근 보안 이벤트 (인벤토리+CVE 기반 가상 이벤트)"""
    return {"events": _generate_events(limit), "simulated": True}


# ------------------------------------------------------------------
# 서버별 CVE 목록
# ------------------------------------------------------------------

@router.get("/api/servers/{hostname}/cves", tags=["cve-backend"])
def get_server_cves(hostname: str) -> list:
    """특정 서버에 영향을 주는 CVE 목록"""
    with get_connection() as conn:
        rows = conn.execute(
            """SELECT sm.cve_id, sm.match_status, sm.match_reason,
                      sm.package, sm.installed_ver, sm.vuln_range,
                      c.cvss_score, c.epss_score, c.kev, c.description_en
               FROM server_matches sm
               LEFT JOIN cves c ON sm.cve_id = c.cve_id
               WHERE sm.hostname=?
               ORDER BY c.kev DESC, c.epss_score DESC, c.cvss_score DESC""",
            (hostname,),
        ).fetchall()
    if not rows and not get_server(hostname):
        raise HTTPException(404, f"서버 '{hostname}' 없음")
    return [dict(r) for r in rows]


# ------------------------------------------------------------------
# 패치 상태 관리
# ------------------------------------------------------------------

class PatchStatusIn(BaseModel):
    hostname: str
    status: str = Field(..., pattern="^(open|patched|wontfix)$")


class PatchSummaryItem(BaseModel):
    cve_id: str
    total: int
    patched: int
    open: int
    wontfix: int


@router.post("/api/cves/{cve_id}/patch-status", tags=["patch"])
def set_patch_status(cve_id: str, body: PatchStatusIn) -> dict:
    """CVE+서버 조합의 패치 상태 설정"""
    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        conn.execute(
            """INSERT INTO patch_status (cve_id, hostname, status, updated_at)
               VALUES (?, ?, ?, ?)
               ON CONFLICT(cve_id, hostname) DO UPDATE SET
               status=excluded.status, updated_at=excluded.updated_at""",
            (cve_id.upper(), body.hostname, body.status, now),
        )
    return {"cve_id": cve_id.upper(), "hostname": body.hostname, "status": body.status, "updated_at": now}


@router.get("/api/patch/summary", response_model=List[PatchSummaryItem], tags=["patch"])
def patch_summary() -> list:
    """전체 패치 현황 요약"""
    with get_connection() as conn:
        rows = conn.execute(
            """SELECT cve_id,
                      COUNT(*) as total,
                      SUM(CASE WHEN status='patched' THEN 1 ELSE 0 END) as patched,
                      SUM(CASE WHEN status='open' THEN 1 ELSE 0 END) as open,
                      SUM(CASE WHEN status='wontfix' THEN 1 ELSE 0 END) as wontfix
               FROM patch_status
               GROUP BY cve_id
               ORDER BY open DESC""",
        ).fetchall()
    return [dict(r) for r in rows]


@router.get("/api/patch/status/{cve_id}", tags=["patch"])
def get_patch_status_for_cve(cve_id: str) -> list:
    """특정 CVE의 서버별 패치 현황"""
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM patch_status WHERE cve_id=? ORDER BY hostname",
            (cve_id.upper(),),
        ).fetchall()
    return [dict(r) for r in rows]
