"""
FinTwin AI — FastAPI 앱 엔트리포인트
"""
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.twin.router import router as twin_router

app = FastAPI(
    title="FinTwin AI API",
    description="금융 디지털 트윈 — 모의 보안 이벤트 및 What-if 시뮬레이션 (모의 데이터)",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(twin_router)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "simulated": True}
