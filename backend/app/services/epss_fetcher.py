"""
AI-FR03-01: EPSS 데이터 수집 래퍼
"""
import httpx
from typing import Dict, List
from app.core.config import EPSS_API_URL
from app.core.logger import get_logger

logger = get_logger(__name__)


async def fetch_epss(cve_ids: List[str]) -> Dict[str, float]:
    """CVE ID 목록에 대한 EPSS 점수를 반환한다."""
    if not cve_ids:
        return {}
    cve_param = ",".join(cve_ids)
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.get(EPSS_API_URL, params={"cve": cve_param})
            resp.raise_for_status()
            data = resp.json()
            return {
                item["cve"]: float(item["epss"])
                for item in data.get("data", [])
            }
    except Exception as e:
        logger.warning(f"EPSS fetch failed: {e}")
        return {}
