from pydantic import BaseModel
from typing import List, Optional
from datetime import date


class TopCveItem(BaseModel):
    cve_id: str
    summary_en: str
    summary_ko: Optional[str] = None
    published_date: Optional[date]
    cvss: float
    epss: float
    kev: bool
    # KEV | HIGH_EPSS | HIGH_CVSS | NORMAL
    badge: str
    sort_reason: str  # FR-06 인수 기준: 정렬 이유 표시


class Top10Response(BaseModel):
    top10: List[TopCveItem]
    generated_at: str  # ISO 8601
    cached: bool = False
