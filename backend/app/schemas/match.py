from pydantic import BaseModel
from typing import List, Optional, Literal


class MatchedItem(BaseModel):
    cve_id: str
    hostname: str
    role: str
    os: str
    package: str
    installed_version: str
    vulnerable_version: str
    match_reason: str
    # FR-05 AI-FR03-03 추가 필드
    match_type: Literal["exact_match", "close_match", "none"] = "none"
    cpe_uri: Optional[str] = None


class UnmatchedItem(BaseModel):
    cve_id: str
    reason: str


class MatchResponse(BaseModel):
    matched: List[MatchedItem]
    unmatched: List[UnmatchedItem]
    total_matched: int
    total_unmatched: int
