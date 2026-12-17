"""
FinTwin AI — FastAPI 통합 앱 (팀원 1 + 팀원 2 + 팀원 3)
"""
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

# 팀원 2: AI 카드, SVG, CSV 매칭, Top10
from app.api.v1 import cve_card, svg, match, top10
# 팀원 2: NVD 스케줄러 뼈대 (팀원 1 collector로 대체됨)
from app.api.v1 import nvd, badge, search
# 팀원 3: 디지털 트윈 (FR-09, FR-12~15)
from app.twin.router import router as twin_router
# 팀원 1: CVE 수집 + DB + 서버 매칭 + 우선순위 (FR-01, FR-02, FR-05, FR-06, FR-07)
from app.routers.cve_router import router as cve_router
from app.models.database import init_db
from app.services.matcher import load_inventory_to_db
from app.collectors.cve_collector import run_collection
from app.services.nvd_scheduler import start_scheduler, stop_scheduler

app = FastAPI(
    title="FinTwin AI API",
    description="Stop the Attack, Not the Bank. — CVE 취약점 분석 및 금융 디지털 트윈 플랫폼",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── 팀원 1 라우터 (FR-01~02, FR-05~07) ─────────────────────────
app.include_router(cve_router)

# ── 팀원 2 라우터 (FR-03, FR-04, FR-05 BE, FR-06) ───────────────
app.include_router(cve_card.router, prefix="/api/v1/cve",   tags=["CVE Card (FR-03)"])
app.include_router(svg.router,      prefix="/api/v1/cve",   tags=["SVG (FR-04)"])
app.include_router(match.router,    prefix="/api/v1/match", tags=["Inventory Match (FR-05)"])
app.include_router(top10.router,    prefix="/api/v1/top10", tags=["Top 10 (FR-06)"])
app.include_router(nvd.router,      prefix="/api/v1/nvd",   tags=["NVD (FR-01)"])
app.include_router(badge.router,    prefix="/api/v1/badge", tags=["Badge (FR-02)"])
app.include_router(search.router,   prefix="/api/v1/search",tags=["Search (FR-07)"])

# ── 팀원 3 라우터 (FR-09, FR-12~15) ────────────────────────────
app.include_router(twin_router)


@app.on_event("startup")
def on_startup() -> None:
    # 1. 팀원 1: SQLite 스키마 초기화
    init_db()
    # 2. 팀원 1: inventory.csv → DB 로드
    load_inventory_to_db()
    # 3. 팀원 1: 데모 시드 CVE 로드 (NVD 장애 시 폴백 보장)
    run_collection(force_demo=True)
    # 4. 팀원 2: NVD 주기 수집 스케줄러 시작 (1시간마다)
    start_scheduler(interval_minutes=60)


@app.on_event("shutdown")
def on_shutdown() -> None:
    stop_scheduler()


@app.get("/health", tags=["Health"])
def health() -> dict:
    return {"status": "ok", "version": "1.0.0"}
