"""
FR-01: NVD 최신 CVE 목록 엔드포인트
GET /api/v1/nvd/latest
"""
from fastapi import APIRouter
from app.schemas.nvd import NvdLatestResponse, NvdCveItem
from app.services.nvd_fetcher import fetch_recent_cves
from app.services.nvd_scheduler import get_last_fetched_at

router = APIRouter()


@router.get("/latest", response_model=NvdLatestResponse)
async def get_latest_cves(days: int = 7):
    """최근 N일 동안 발행된 CVE 목록을 반환합니다."""
    cves = await fetch_recent_cves(days=days)
    items = [
        NvdCveItem(
            cve_id=c["cve_id"],
            summary_en=(c.get("summary_en") or "")[:200],
            cvss=c.get("cvss"),
            published_date=(c.get("published_date") or "")[:10] or None,
            nvd_url=c.get("nvd_url", f"https://nvd.nist.gov/vuln/detail/{c['cve_id']}"),
        )
        for c in cves
    ]
    return NvdLatestResponse(
        cves=items,
        total=len(items),
        last_fetched_at=get_last_fetched_at(),
    )
