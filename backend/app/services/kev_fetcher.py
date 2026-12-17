"""
AI-FR03-01: CISA KEV 데이터 수집 래퍼
"""
import httpx
from typing import Set
from app.core.config import KEV_API_URL
from app.core.logger import get_logger

logger = get_logger(__name__)

_kev_cache: Set[str] = set()


async def fetch_kev_set() -> Set[str]:
    """CISA KEV 등재 CVE ID 집합을 반환한다."""
    global _kev_cache
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.get(KEV_API_URL)
            resp.raise_for_status()
            data = resp.json()
            _kev_cache = {
                v["cveID"] for v in data.get("vulnerabilities", [])
            }
            return _kev_cache
    except Exception as e:
        logger.warning(f"KEV fetch failed: {e} — using cached/empty set")
        return _kev_cache
