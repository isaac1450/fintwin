"""
FR-02: CVE 배지 결정 서비스
KEV / 높은 EPSS / 높은 CVSS 배지를 계산하고,
Top 5 배지 CVE 목록을 반환한다.
"""
from typing import List, Dict, Any
from app.services.kev_fetcher import fetch_kev_set
from app.services.epss_fetcher import fetch_epss
from app.schemas.badge import BadgeCveItem
from app.core.logger import get_logger

logger = get_logger(__name__)

EPSS_HIGH_THRESHOLD = 0.5
CVSS_HIGH_THRESHOLD = 9.0


async def compute_badge(cve_id: str, cvss: float, epss: float, is_kev: bool) -> str:
    """단일 CVE의 배지를 결정한다."""
    if is_kev:
        return "KEV"
    if epss >= EPSS_HIGH_THRESHOLD:
        return "HIGH_EPSS"
    if cvss >= CVSS_HIGH_THRESHOLD:
        return "HIGH_CVSS"
    return "NORMAL"


async def get_top_badge_cves(cves: List[Dict[str, Any]], limit: int = 5) -> List[BadgeCveItem]:
    """
    CVE 목록에서 배지 기준으로 상위 N건을 반환한다.
    FR-02: KEV 등재 배지(실제 악용 확인)를 최우선으로 표시.
    """
    if not cves:
        return []

    cve_ids = [c["cve_id"] for c in cves]
    epss_map = await fetch_epss(cve_ids)
    kev_set = await fetch_kev_set()

    result = []
    for cve in cves:
        cid = cve["cve_id"]
        epss = epss_map.get(cid, 0.0)
        is_kev = cid in kev_set
        cvss = cve.get("cvss") or 0.0
        badge = await compute_badge(cid, cvss, epss, is_kev)

        result.append(BadgeCveItem(
            cve_id=cid,
            badge=badge,
            cvss=cvss,
            epss=epss,
            kev=is_kev,
        ))

    # 배지 우선순위 정렬
    priority = {"KEV": 3, "HIGH_EPSS": 2, "HIGH_CVSS": 1, "NORMAL": 0}
    result.sort(key=lambda x: (priority[x.badge], x.epss, x.cvss), reverse=True)
    return result[:limit]
