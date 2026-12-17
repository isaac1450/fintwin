"""
AI-FR03-03 (FR-05): CSV 영향 서버 매칭 엔드포인트
POST /api/v1/match/cve-inventory
"""
from typing import List, Optional
from fastapi import APIRouter, UploadFile, File, Form, HTTPException
from app.schemas.match import MatchResponse
from app.services.inventory_matcher import match_inventory

router = APIRouter()

MAX_FILE_SIZE = 5 * 1024 * 1024  # 5 MB


@router.post("/cve-inventory", response_model=MatchResponse)
async def match_cve_inventory(
    file: UploadFile = File(..., description="서버 인벤토리 CSV (hostname, role, os, package, version)"),
    cve_ids: Optional[str] = Form(None, description="쉼표로 구분된 CVE ID 목록. 미입력 시 최근 7일 자동 조회"),
):
    """
    CSV 인벤토리를 업로드하면 각 CVE에 영향받는 서버 목록을 반환합니다.

    - 매칭 근거(match_reason)를 각 항목에 포함
    - CPE 버전 범위 기반 정확 매칭
    - 외부 API 장애 시 검증된 폴백 CVE 3건으로 대체
    """
    # 파일 크기 검증
    content = await file.read()
    if len(content) > MAX_FILE_SIZE:
        raise HTTPException(status_code=400, detail="파일 크기가 5MB를 초과합니다.")

    # Content-Type 검증
    if file.content_type and "text" not in file.content_type and "csv" not in file.content_type:
        raise HTTPException(status_code=400, detail="CSV 파일만 업로드 가능합니다.")

    # CVE ID 파싱
    parsed_ids = None
    if cve_ids:
        parsed_ids = [c.strip().upper() for c in cve_ids.split(",") if c.strip()]

    try:
        result = await match_inventory(content, parsed_ids)
        return result
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"매칭 처리 중 오류: {e}")
