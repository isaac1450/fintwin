# FinTwin AI

**Stop the Attack, Not the Bank.**

공개 CVE를 한국어와 그림으로 설명하고, 금융권 서버 영향 및 조치 우선순위를 제공하는 웹 플랫폼.

---

## 전체 프로젝트 구조

```
fintwin-ai/
├── backend/                       # Python FastAPI (팀원 2 주도)
│   ├── app/
│   │   ├── main.py                # FastAPI 앱 v0.2 — 라우터 7개 + 스케줄러
│   │   ├── core/
│   │   │   ├── config.py          # 환경변수, 외부 API URL, 폴백 CVE 목록
│   │   │   └── logger.py
│   │   ├── api/v1/
│   │   │   ├── cve_card.py        # GET  /cve/{id}/card         (FR-03)
│   │   │   ├── svg.py             # POST /cve/{id}/svg          (FR-04)
│   │   │   ├── match.py           # POST /match/cve-inventory   (FR-05)
│   │   │   ├── top10.py           # GET  /top10/cve             (FR-06)
│   │   │   ├── nvd.py             # GET  /nvd/latest            (FR-01)
│   │   │   ├── badge.py           # GET  /badge/top             (FR-02)
│   │   │   └── search.py          # GET  /search                (FR-07)
│   │   ├── services/
│   │   │   ├── cve_card_service.py    # LLM 호출 + 폴백 카드
│   │   │   ├── svg_renderer.py        # 단계JSON→SVG
│   │   │   ├── inventory_matcher.py   # CSV×CPE 매칭
│   │   │   ├── top10_service.py       # KEV>EPSS>CVSS 정렬 + 5분 캐시
│   │   │   ├── nvd_fetcher.py         # NVD API 래퍼
│   │   │   ├── epss_fetcher.py        # EPSS API 래퍼
│   │   │   ├── kev_fetcher.py         # KEV API 래퍼
│   │   │   ├── nvd_scheduler.py       # APScheduler 1시간 주기 수집
│   │   │   ├── badge_service.py       # 배지 계산 로직
│   │   │   └── search_service.py      # 텍스트 검색
│   │   ├── schemas/               # Pydantic 모델 (cve_card, svg, match, top10, nvd, badge, search)
│   │   └── db/models.py           # SQLite CveRecord
│   ├── tests/fixtures/
│   │   └── sample_inventory.csv   # 가상 서버 20대
│   ├── requirements.txt
│   └── .env.example
│
├── frontend/                      # React + TypeScript (팀원 1·2 공동)
│   ├── src/
│   │   ├── App.tsx                # 라우터: / /cve/:id /match /search
│   │   ├── api/client.ts          # 모든 엔드포인트 호출 함수
│   │   ├── types/index.ts         # FR-01~07 전체 TypeScript 타입
│   │   ├── components/
│   │   │   ├── TopBar.tsx         # 네비게이션 (Top10 / 서버매칭 / CVE검색)
│   │   │   ├── VulnFlowSvg.tsx    # SVG 렌더링 컴포넌트 (FR-04)
│   │   │   └── BadgeChip.tsx      # 배지 칩 (FR-02)
│   │   └── pages/
│   │       ├── Top10Page.tsx      # Top 10 목록 (FR-06)
│   │       ├── CveDetailPage.tsx  # CVE 상세 (FR-03/04)
│   │       ├── MatchPage.tsx      # 서버 매칭 (FR-05)
│   │       └── SearchPage.tsx     # CVE 검색 (FR-07)
│   ├── package.json
│   ├── vite.config.ts             # /api → localhost:8000 프록시
│   └── tsconfig.json
│
├── Dockerfile.backend
├── Dockerfile.frontend
└── docker-compose.yml
```

---

## API 엔드포인트 전체

| FR | Method | Path | 설명 |
|----|--------|------|------|
| FR-01 | GET  | `/api/v1/nvd/latest` | 최근 N일 CVE 목록 + 마지막 수집 시각 |
| FR-02 | GET  | `/api/v1/badge/top` | 배지 우선순위 Top CVE |
| FR-03 | GET  | `/api/v1/cve/{id}/card` | 한국어 CVE 카드 (요약/비유/단계) |
| FR-04 | POST | `/api/v1/cve/{id}/svg` | 단계JSON → SVG base64 |
| FR-05 | POST | `/api/v1/match/cve-inventory` | CSV 업로드 → 영향 서버 매칭 |
| FR-06 | GET  | `/api/v1/top10/cve` | KEV→EPSS→CVSS 정렬 Top N |
| FR-07 | GET  | `/api/v1/search?q=...` | CVE ID / 제품명 검색 |

API 문서: http://localhost:8000/docs

---

## 로컬 개발 실행

### 백엔드

```bash
cd backend
cp .env.example .env     # LLM_API_KEY 등 설정
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

### 프론트엔드

```bash
cd frontend
npm install
npm run dev              # http://localhost:5173
```

---

## Docker Compose 실행

```bash
docker-compose up -d --build
# 백엔드: http://localhost:8000
# 프론트엔드: http://localhost:3000
```

---

## 오프라인 폴백 CVE (LLM 없이 데모 가능)

| CVE | 취약점 | 비고 |
|-----|--------|------|
| CVE-2021-44228 | Apache Log4Shell | CVSS 10.0, KEV 등재 |
| CVE-2024-6387  | OpenSSH regreSSHion | CVSS 8.1 |
| CVE-2023-23397 | MS Outlook 권한 상승 | CVSS 9.8 |

---

## 팀 역할 분담

| 팀원 | 담당 FR | 주요 파일 |
|------|---------|----------|
| **팀원 1** | FR-05 UI, FR-06 배지 UI | `MatchPage.tsx`, `BadgeChip.tsx` |
| **팀원 2** | FR-03, FR-04, FR-05 BE, FR-06 BE | `cve_card_service`, `svg_renderer`, `inventory_matcher`, `top10_service` |
| **팀원 3** | FR-01, FR-02, FR-07 | `nvd_scheduler`, `badge_service`, `search_service` |

---

## 보안 주의사항

- CSV 인벤토리는 메모리에서만 처리, 디스크 저장 없음
- 외부 LLM에는 **공개 CVE 데이터만** 전달 (서버명/IP/내부 정보 전달 금지)
- API Key는 `.env`에서만 관리, 소스코드 하드코딩 금지
- 금융권 폐쇄망 환경: `Dockerfile.backend`에 `ca-certificates` 포함
