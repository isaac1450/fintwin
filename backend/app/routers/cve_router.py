"""
FinTwin AI — 팀원 1 백엔드 REST API 라우터 (FR-07)
9개 엔드포인트 구현
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from app.repositories.cve_repo import (
    get_cve,
    get_cve_public,
    get_matches_for_cve as _get_matches,
    get_priorities,
    list_cves,
    search_cves,
)
from app.services.matcher import get_all_servers, get_server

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
