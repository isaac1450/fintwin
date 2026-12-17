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
from app.repositories.cve_repo import get_priorities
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

    # 2a. DB priorities 병합 (KEV 항목 상단 보장)
    db_rows = get_priorities(50)
    db_map: Dict[str, Dict] = {
        r["cve_id"]: {
            "cve_id": r["cve_id"],
            "summary_en": r.get("description_en") or r.get("summary_en", ""),
            "published_date": r.get("published_at", ""),
            "cvss": r.get("cvss_score") or 0.0,
            "epss": r.get("epss_score") or 0.0,
            "kev": bool(r.get("kev")),
        }
        for r in db_rows
    }

    # NVD 결과가 없어도 DB만으로 계속
    nvd_map: Dict[str, Dict] = {c["cve_id"]: c for c in cves}
    # DB 우선 병합 (DB 덮어쓰기)
    merged_map: Dict[str, Dict] = {**nvd_map, **db_map}
    for cid in nvd_map:
        if cid not in db_map:
            merged_map[cid] = nvd_map[cid]
    cves = list(merged_map.values())

    if not cves:
        return Top10Response(
            top10=[],
            generated_at=datetime.utcnow().isoformat(),
            cached=False,
        )

    cve_ids = [c["cve_id"] for c in cves]

    # 3. EPSS, KEV 병렬 조회
    epss_map, kev_set = await asyncio.gather(
        fetch_epss(cve_ids),
        fetch_kev_set(),
    )

    # 4. 각 CVE에 EPSS, KEV 정보 병합
    enriched = []
    for cve in cves:
        cid = cve["cve_id"]
        # DB 행에 이미 epss/kev 있으면 우선 사용, 없으면 실시간 조회
        db_entry = db_map.get(cid)
        epss_score = db_entry["epss"] if db_entry and db_entry.get("epss") else epss_map.get(cid, 0.0)
        is_kev = db_entry["kev"] if db_entry else (cid in kev_set)
        cvss_score = cve.get("cvss") or 0.0

        # 배지 및 조치 권고 결정 (FR-06 인수 기준)
        badge, sort_reason = _determine_badge_and_reason(is_kev, epss_score, cvss_score)
        recommendation = _build_recommendation(is_kev, epss_score, cvss_score)
        source_url = f"https://nvd.nist.gov/vuln/detail/{cid}"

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
            "recommendation": recommendation,
            "source_url": source_url,
            "_sort_key": (
                1 if is_kev else 0,       # KEV 우선
                epss_score,                # EPSS 내림차순
                cvss_score,                # CVSS 내림차순
                pub_date or date.min,      # 최신 발행일
            ),
        })

    # 5. 정렬: 키 값이 클수록 우선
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
            recommendation=item["recommendation"],
            source_url=item["source_url"],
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


def _build_recommendation(is_kev: bool, epss: float, cvss: float) -> str:
    """
    FR-06 AI-FR03-03: 위험도 수준에 따른 한국어 조치 권고 텍스트를 반환한다.
    외부 LLM 미사용 — 규칙 기반으로 즉시 반환하여 3초 이내 응답 보장.
    """
    if is_kev:
        return (
            "CISA KEV 등재 취약점입니다. 즉시 패치를 적용하거나 해당 시스템을 격리하세요. "
            "벤더 보안 공지를 확인하고 패치가 없는 경우 취약한 기능을 비활성화하세요."
        )
    if epss >= 0.7:
        return (
            "향후 30일 내 악용 가능성이 매우 높습니다(EPSS 70% 이상). "
            "최신 보안 패치를 즉시 적용하고, 패치 불가 시 네트워크 접근을 제한하세요."
        )
    if epss >= 0.5:
        return (
            "향후 30일 내 악용 가능성이 높습니다(EPSS 50% 이상). "
            "이번 주 내 패치 계획을 수립하고 모니터링을 강화하세요."
        )
    if cvss >= 9.0:
        return (
            "Critical 등급 취약점(CVSS 9.0 이상)입니다. "
            "원격 코드 실행 또는 권한 상승 위험이 있으므로 긴급 패치를 적용하세요."
        )
    if cvss >= 7.0:
        return (
            "High 등급 취약점(CVSS 7.0 이상)입니다. "
            "정기 패치 주기에 포함하고 영향받는 시스템을 우선 점검하세요."
        )
    return (
        "중·저위험 취약점입니다. "
        "다음 정기 패치 사이클에 포함하여 업데이트를 계획하세요."
    )
