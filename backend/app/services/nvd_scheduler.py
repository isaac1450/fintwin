"""
FR-01: NVD 주기적 수집 스케줄러
APScheduler 기반, 앱 시작 시 자동 등록.
팀원 3이 구현할 수집 로직의 통합 진입점.
"""
import asyncio
from datetime import datetime
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.interval import IntervalTrigger
from app.services.nvd_fetcher import fetch_recent_cves
from app.core.logger import get_logger

logger = get_logger(__name__)

scheduler = BackgroundScheduler()
_last_fetched_at: str = "미수집"


def _run_fetch():
    """동기 래퍼 — BackgroundScheduler는 async 함수를 직접 실행 불가."""
    global _last_fetched_at
    try:
        loop = asyncio.new_event_loop()
        cves = loop.run_until_complete(fetch_recent_cves(days=7))
        _last_fetched_at = datetime.utcnow().isoformat()
        logger.info(f"[스케줄러] NVD 수집 완료: {len(cves)}건 at {_last_fetched_at}")
    except Exception as e:
        logger.warning(f"[스케줄러] NVD 수집 실패: {e}")
    finally:
        loop.close()


def start_scheduler(interval_minutes: int = 60):
    """스케줄러를 시작한다. app startup 이벤트에서 호출."""
    scheduler.add_job(
        _run_fetch,
        trigger=IntervalTrigger(minutes=interval_minutes),
        id="nvd_fetch",
        replace_existing=True,
    )
    scheduler.start()
    logger.info(f"[스케줄러] NVD 수집 스케줄 등록 ({interval_minutes}분마다)")
    # 첫 실행은 즉시
    _run_fetch()


def stop_scheduler():
    if scheduler.running:
        scheduler.shutdown()


def get_last_fetched_at() -> str:
    return _last_fetched_at
