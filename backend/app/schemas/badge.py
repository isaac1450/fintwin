from pydantic import BaseModel
from typing import Optional


class BadgeCveItem(BaseModel):
    cve_id: str
    badge: str   # KEV | HIGH_EPSS | HIGH_CVSS | NORMAL
    cvss: float
    epss: float
    kev: bool


class TopBadgeResponse(BaseModel):
    items: list[BadgeCveItem]
