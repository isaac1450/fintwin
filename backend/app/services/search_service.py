"""
FR-07: CVE 텍스트 검색 서비스
CVE ID 접두사 또는 제품명 키워드로 NVD 데이터를 검색한다.
"""
from typing import List
from app.services.nvd_fetcher import fetch_recent_cves, fetch_cve_detail, FALLBACK_DATA
from app.schemas.search import SearchResultItem
from app.core.logger import get_logger

logger = get_logger(__name__)


async def search_cves(query: str, limit: int = 20) -> List[SearchResultItem]:
    """
    query가 CVE-로 시작하면 ID 직접 조회,
    그 외에는 최근 7일 CVE 목록에서 제품명/설명 키워드 검색.
    """
    q = query.strip()
    if not q:
        return []

    results = []

    if q.upper().startswith("CVE-"):
        # CVE ID 직접 조회
        detail = await fetch_cve_detail(q.upper())
        if detail:
            results.append(_to_item(detail))
    else:
        # 키워드 검색: 최근 7일 + 폴백 데이터
        candidates = await fetch_recent_cves(days=7)
        # 폴백도 포함
        for fb in FALLBACK_DATA.values():
            if not any(c["cve_id"] == fb["cve_id"] for c in candidates):
                candidates.append(fb)

        q_lower = q.lower()
        for cve in candidates:
            summary = (cve.get("summary_en") or "").lower()
            cve_id = cve.get("cve_id", "").lower()
            if q_lower in summary or q_lower in cve_id:
                results.append(_to_item(cve))
                if len(results) >= limit:
                    break

    return results


def _to_item(cve: dict) -> SearchResultItem:
    return SearchResultItem(
        cve_id=cve["cve_id"],
        summary_en=(cve.get("summary_en") or "")[:200],
        cvss=cve.get("cvss"),
        published_date=cve.get("published_date", "")[:10] or None,
        nvd_url=cve.get("nvd_url", f"https://nvd.nist.gov/vuln/detail/{cve['cve_id']}"),
    )
