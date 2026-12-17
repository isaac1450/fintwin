"""
FR-07: CVE 검색 엔드포인트
GET /api/v1/search?q=...
"""
from fastapi import APIRouter, Query, HTTPException
from app.schemas.search import SearchResponse
from app.services.search_service import search_cves

router = APIRouter()


@router.get("", response_model=SearchResponse)
async def search(
    q: str = Query(..., min_length=1, description="CVE ID 또는 제품명 키워드"),
    limit: int = Query(default=20, ge=1, le=100),
):
    """
    CVE ID 또는 제품명으로 검색합니다.
    - CVE-XXXX-XXXXX 형식이면 ID 직접 조회
    - 그 외에는 최근 7일 CVE 설명에서 키워드 검색
    """
    try:
        results = await search_cves(q, limit=limit)
        return SearchResponse(query=q, results=results, total=len(results))
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"검색 중 오류: {e}")
