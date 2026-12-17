"""
AI-FR03-03 (FR-06): 이번 주 조치 Top 10 정렬 서비스

정렬 우선순위: KEV 등재 > EPSS 내림차순 > CVSS 내림차순 > 최신 발행일
각 항목에 정렬 이유(sort_reason)와 배지(badge)를 표시한다.
"""
import asyncio
from datetime import datetime, timedelta, date
from typing import List, Dict, Any, Optional
from app.schemas.top10 import TopCveItem, Top10Response
from app.services.nvd_fetcher import fetch_recent_cves
from app.services.epss_fetcher import fetch_epss
from app.services.kev_fetcher import fetch_kev_set
from app.core.logger import get_logger

logger = get_logger(__name__)

# in-memory 캐시 (5분 TTL)
_cache: Dict[str, Any] = {}
_cache_ts: Optional[datetime] = None
CACHE_TTL = timedelta(minutes=5)


async def get_top10(limit: int = 10, date_range: Optional[str] = None) -> Top10Response:
    """
    KEV > EPSS > CVSS 순으로 정렬된 상위 CVE 목록을 반환한다.
    정렬 이유와 배지를 각 항목에 포함한다.
    """
    global _cache, _cache_ts
    cache_key = f"{limit}:{date_range}"

    # 캐시 확인 (5분 TTL)
    if _cache_ts and (datetime.utcnow() - _cache_ts) < CACHE_TTL and cache_key in _cache:
        logger.info("Top10 캐시 HIT")
        result = _cache[cache_key]
        result.cached = True
        return result

    # 날짜 범위 파싱
    days = 7
    if date_range:
        try:
            start_str, end_str = date_range.split(",")
            start = date.fromisoformat(start_str.strip())
            end = date.fromisoformat(end_str.strip())
            days = (end - start).days + 1
        except Exception:
            days = 7

    # 1. NVD에서 최근 CVE 수집
    cves = await fetch_recent_cves(days=days)
    if not cves:
        return Top10Response(
            top10=[],
            generated_at=datetime.utcnow().isoformat(),
            cached=False,
        )

    cve_ids = [c["cve_id"] for c in cves]

    # 2. EPSS, KEV 병렬 조회
    epss_map, kev_set = await asyncio.gather(
        fetch_epss(cve_ids),
        fetch_kev_set(),
    )

    # 3. 각 CVE에 EPSS, KEV 정보 병합
    enriched = []
    for cve in cves:
        cid = cve["cve_id"]
        epss_score = epss_map.get(cid, 0.0)
        is_kev = cid in kev_set
        cvss_score = cve.get("cvss") or 0.0

        # 배지 결정 (FR-06 인수 기준)
        badge, sort_reason = _determine_badge_and_reason(is_kev, epss_score, cvss_score)

        # 발행일 파싱
        pub_str = cve.get("published_date", "")
        pub_date = None
        if pub_str:
            try:
                pub_date = date.fromisoformat(pub_str[:10])
            except ValueError:
                pass

        enriched.append({
            "cve_id": cid,
            "summary_en": cve.get("summary_en", ""),
            "published_date": pub_date,
            "cvss": cvss_score,
            "epss": epss_score,
            "kev": is_kev,
            "badge": badge,
            "sort_reason": sort_reason,
            "_sort_key": (
                1 if is_kev else 0,       # KEV 우선
                epss_score,                # EPSS 내림차순
                cvss_score,                # CVSS 내림차순
                pub_date or date.min,      # 최신 발행일
            ),
        })

    # 4. 정렬: 키 값이 클수록 우선
    enriched.sort(key=lambda x: x["_sort_key"], reverse=True)
    top_items = enriched[:limit]

    top10_list = [
        TopCveItem(
            cve_id=item["cve_id"],
            summary_en=item["summary_en"],
            published_date=item["published_date"],
            cvss=item["cvss"],
            epss=item["epss"],
            kev=item["kev"],
            badge=item["badge"],
            sort_reason=item["sort_reason"],
        )
        for item in top_items
    ]

    result = Top10Response(
        top10=top10_list,
        generated_at=datetime.utcnow().isoformat(),
        cached=False,
    )

    # 캐시 저장
    _cache[cache_key] = result
    _cache_ts = datetime.utcnow()

    return result


def _determine_badge_and_reason(is_kev: bool, epss: float, cvss: float):
    """배지와 정렬 이유를 반환한다 (FR-06 인수 기준)."""
    if is_kev:
        return "KEV", "CISA KEV 등재 — 실제 악용 사례 확인됨. 즉시 조치 필요"
    if epss >= 0.5:
        return "HIGH_EPSS", f"EPSS {epss:.2%} — 향후 30일 내 악용 가능성 높음"
    if cvss >= 9.0:
        return "HIGH_CVSS", f"CVSS {cvss:.1f} — Critical 등급, 광범위한 영향 가능"
    if cvss >= 7.0:
        return "HIGH_CVSS", f"CVSS {cvss:.1f} — High 등급"
    return "NORMAL", f"CVSS {cvss:.1f}, EPSS {epss:.2%}"
