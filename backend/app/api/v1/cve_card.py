"""
AI-FR03-01: CVE 카드 엔드포인트
GET /api/v1/cve/{cve_id}/card
"""
from fastapi import APIRouter, HTTPException
from app.schemas.cve_card import CveCardResponse
from app.services import cve_card_service

router = APIRouter()


@router.get("/{cve_id}/card", response_model=CveCardResponse)
async def get_cve_card(cve_id: str):
    """
    CVE ID로 한국어 요약·비유·단계 설명 카드를 반환합니다.
    - AI 생성 콘텐츠임을 `ai_generated` 필드로 표시
    - 원문 링크(`nvd_url`) 포함
    """
    try:
        card = await cve_card_service.generate_card(cve_id.upper())
        return card
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"외부 API 오류: {e}")
