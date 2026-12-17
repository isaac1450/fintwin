"""
AI-FR03-03 (FR-06): Top 10 CVE 엔드포인트
GET /api/v1/top10/cve
"""
from typing import Optional
from fastapi import APIRouter, HTTPException, Query
from app.schemas.top10 import Top10Response
from app.services.top10_service import get_top10

router = APIRouter()


@router.get("/cve", response_model=Top10Response)
async def get_top10_cve(
    limit: int = Query(default=10, ge=1, le=20, description="반환할 CVE 수 (기본: 10, 최대: 20)"),
    date_range: Optional[str] = Query(
        default=None,
        description="날짜 범위 (YYYY-MM-DD,YYYY-MM-DD). 미입력 시 최근 7일",
    ),
):
    """
    이번 주 조치 우선순위 Top N CVE를 반환합니다.

    **정렬 순서**: KEV 등재 > EPSS 내림차순 > CVSS 내림차순 > 최신 발행일

    각 항목에:
    - `badge`: KEV | HIGH_EPSS | HIGH_CVSS | NORMAL
    - `sort_reason`: 이 CVE가 상위에 오른 이유 설명
    - `cached`: 캐시 응답 여부 (5분 TTL)
    """
    try:
        result = await get_top10(limit=limit, date_range=date_range)
        return result
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Top 10 조회 중 오류: {e}")
