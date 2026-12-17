from pydantic import BaseModel
from typing import Optional, List


class SearchResultItem(BaseModel):
    cve_id: str
    summary_en: str
    cvss: Optional[float] = None
    published_date: Optional[str] = None
    nvd_url: str


class SearchResponse(BaseModel):
    query: str
    results: List[SearchResultItem]
    total: int
