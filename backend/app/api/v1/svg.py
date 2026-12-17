"""
AI-FR03-02: SVG 렌더링 엔드포인트
POST /api/v1/cve/{cve_id}/svg
"""
from fastapi import APIRouter, HTTPException
from app.schemas.svg import StageJsonPayload, SvgResponse
from app.services.svg_renderer import render_svg_b64

router = APIRouter()


@router.post("/{cve_id}/svg", response_model=SvgResponse)
async def generate_svg(cve_id: str, payload: StageJsonPayload):
    """
    단계 JSON을 받아 SVG 이미지(base64)를 반환합니다.
    - 취약 단계(is_vulnerable=True)는 붉은 색으로 강조
    - 각 단계 상단에 2px 구분선 포함
    """
    try:
        svg_b64 = render_svg_b64(payload.stages)
        return SvgResponse(cve_id=cve_id.upper(), svg_base64=svg_b64)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"SVG 생성 오류: {e}")
