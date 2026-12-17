from pydantic import BaseModel
from typing import List, Optional
from datetime import date


class NvdCveItem(BaseModel):
    cve_id: str
    summary_en: str
    cvss: Optional[float] = None
    published_date: Optional[str] = None
    nvd_url: str


class NvdLatestResponse(BaseModel):
    cves: List[NvdCveItem]
    total: int
    last_fetched_at: str
