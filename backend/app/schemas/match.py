from pydantic import BaseModel
from typing import List, Optional


class MatchedItem(BaseModel):
    cve_id: str
    hostname: str
    role: str
    os: str
    package: str
    installed_version: str
    vulnerable_version: str
    match_reason: str


class UnmatchedItem(BaseModel):
    cve_id: str
    reason: str


class MatchResponse(BaseModel):
    matched: List[MatchedItem]
    unmatched: List[UnmatchedItem]
    total_matched: int
    total_unmatched: int
