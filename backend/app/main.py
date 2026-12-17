from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.db.models import init_db
from app.api.v1 import cve_card, svg, match, top10, nvd, badge, search
from app.services.nvd_scheduler import start_scheduler, stop_scheduler
from app.twin.router import router as twin_router

app = FastAPI(
    title="FinTwin AI API",
    description="Stop the Attack, Not the Bank. — CVE 취약점 분석 및 영향 서버 매핑 플랫폼",
    version="0.2.0",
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

# 팀원 2 (AI-FR03-01~03)
app.include_router(cve_card.router, prefix="/api/v1/cve", tags=["CVE Card (FR-03)"])
app.include_router(svg.router,      prefix="/api/v1/cve", tags=["SVG (FR-04)"])
app.include_router(match.router,    prefix="/api/v1/match", tags=["Inventory Match (FR-05)"])
app.include_router(top10.router,    prefix="/api/v1/top10", tags=["Top 10 (FR-06)"])

# 통합 (FR-01, FR-02, FR-07) — 팀원 3 코드 연동 준비
app.include_router(nvd.router,    prefix="/api/v1/nvd",    tags=["NVD Collect (FR-01)"])
app.include_router(badge.router,  prefix="/api/v1/badge",  tags=["Badge (FR-02)"])
app.include_router(search.router, prefix="/api/v1/search", tags=["Search (FR-07)"])

# 디지털 트윈 (FR-09, FR-12~15) — 팀원 3 구현
app.include_router(twin_router)


@app.on_event("startup")
def on_startup():
    init_db()
    start_scheduler(interval_minutes=60)  # NVD 1시간마다 수집


@app.on_event("shutdown")
def on_shutdown():
    stop_scheduler()


@app.get("/health", tags=["Health"])
def health():
    return {"status": "ok", "version": "0.2.0"}
