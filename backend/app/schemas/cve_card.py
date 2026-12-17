from pydantic import BaseModel
from typing import List, Optional
from datetime import date


class AttackStage(BaseModel):
    step: int
    title: str
    description: str
    is_vulnerable: bool  # True이면 SVG에서 강조 표시


class CveCardResponse(BaseModel):
    cve_id: str
    summary_ko: str          # 한국어 요약
    analogy_ko: str          # 비유 설명
    stages: List[AttackStage]  # 단계 JSON
    cvss: Optional[float]
    epss: Optional[float]
    kev: bool
    published_date: Optional[date]
    nvd_url: str
    ai_generated: bool = True  # AI 생성 표시 (비기능 요건)
