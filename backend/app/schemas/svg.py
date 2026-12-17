from pydantic import BaseModel
from typing import List


class AttackStage(BaseModel):
    step: int
    title: str
    description: str
    is_vulnerable: bool


class StageJsonPayload(BaseModel):
    stages: List[AttackStage]


class SvgResponse(BaseModel):
    cve_id: str
    svg_base64: str   # base64 인코딩된 SVG 이미지
