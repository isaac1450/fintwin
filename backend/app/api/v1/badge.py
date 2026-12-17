"""
FR-02: CVE 배지 엔드포인트
GET /api/v1/badge/top
"""
from fastapi import APIRouter, Query
from app.schemas.badge import TopBadgeResponse
from app.services.badge_service import get_top_badge_cves
from app.services.nvd_fetcher import fetch_recent_cves

router = APIRouter()


@router.get("/top", response_model=TopBadgeResponse)
async def get_top_badges(limit: int = Query(default=5, ge=1, le=20)):
    """
    KEV 등재·높은 EPSS·높은 CVSS 순으로 배지 CVE 목록을 반환합니다.
    FR-02: KEV 등재 시 '실제 악용 확인' 배지 표시.
    """
    cves = await fetch_recent_cves(days=7)
    items = await get_top_badge_cves(cves, limit=limit)
    return TopBadgeResponse(items=items)
