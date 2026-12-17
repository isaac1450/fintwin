# FinTwin AI — Project Audit

> **Stop the Attack, Not the Bank.**
> 금융 인프라 CVE 취약점 분석 및 디지털 트윈 보안 관제 플랫폼

---

## 프로젝트 개요

| 항목 | 내용 |
|------|------|
| 프로젝트명 | FinTwin AI |
| 버전 | 1.0.0 |
| 감사일 | 2026-12-17 |
| 백엔드 | FastAPI, Python 3.13, SQLite |
| 프론트엔드 | React 18, Vite, TypeScript |
| LLM | Groq API (openai/gpt-oss-120b) |
| 외부 연동 | NVD, EPSS, CISA KEV |

---

## 아키텍처

```
fintwin-ai/
├── backend/
│   ├── app/
│   │   ├── main.py                    # FastAPI 통합 앱
│   │   ├── core/                      # config, logger
│   │   ├── api/v1/                    # cve_card, svg, match, top10, nvd, badge, search
│   │   ├── collectors/                # NVD CVE 수집기
│   │   ├── models/database.py         # SQLite 스키마 (5개 테이블)
│   │   ├── repositories/cve_repo.py   # CVE DB 쿼리
│   │   ├── routers/cve_router.py      # 메인 REST API (19개 엔드포인트)
│   │   ├── services/                  # 비즈니스 로직
│   │   │   ├── cve_card_service.py    # AI 카드 생성 + DB 캐시
│   │   │   ├── matcher.py             # 서버-CVE 매칭 엔진
│   │   │   ├── nvd_fetcher.py         # NVD API
│   │   │   ├── epss_fetcher.py        # EPSS API
│   │   │   └── kev_fetcher.py         # CISA KEV API
│   │   └── twin/                      # 디지털 트윈 엔진
│   │       ├── topology.py            # NetworkX 의존성 그래프
│   │       ├── simulation.py          # What-if 시뮬레이션
│   │       ├── event_engine.py        # 모의 공격 이벤트
│   │       └── router.py              # Twin API 라우터
│   └── data/
│       ├── inventory.csv              # 21대 금융 서버 인벤토리
│       ├── fintwin.db                 # SQLite DB
│       └── twin/                      # 토폴로지/시나리오 JSON
└── frontend/
    └── src/
        ├── App.tsx                    # 사이드바 레이아웃 라우터
        ├── api/client.ts              # Axios API 클라이언트
        ├── components/Sidebar.tsx     # 다크 테마 사이드바
        └── pages/
            ├── OverviewPage.tsx       # 보안 대시보드
            ├── CveIntelligencePage.tsx # CVE 목록/검색/필터
            ├── VulnerabilityPage.tsx  # CVE 상세 + AI 카드 + 패치
            ├── InventoryPage.tsx      # 서버 인벤토리 + CVE
            ├── SimulationPage.tsx     # What-if 시뮬레이션
            ├── AiAnalystPage.tsx      # AI 분석 대시보드
            └── PatchPage.tsx          # 패치 현황 관리
```

---

## 구현된 API 엔드포인트 (총 28개)

### 기존 엔드포인트
| 메서드 | 경로 | 설명 |
|--------|------|------|
| GET | /health | 헬스 체크 |
| GET | /api/health | 모듈 헬스 체크 |
| GET | /api/cves | CVE 목록 (페이지네이션, 필터) |
| GET | /api/cves/{cve_id} | CVE 상세 |
| GET | /api/cves/{cve_id}/public | CVE 공개 데이터 (GPT용) |
| GET | /api/cves/{cve_id}/affected-servers | CVE 영향 서버 |
| GET | /api/priorities | 우선순위 Top N (KEV→EPSS→CVSS) |
| GET | /api/servers | 서버 인벤토리 목록 |
| GET | /api/servers/{hostname} | 서버 상세 |
| GET | /api/search | CVE 검색 |
| GET | /api/v1/cve/{cve_id}/card | AI 한국어 카드 (캐시 적용) |
| POST | /api/v1/cve/{cve_id}/svg | 취약점 흐름도 SVG |
| GET | /api/v1/match/cve-inventory | CSV 인벤토리 매칭 |
| GET | /api/v1/top10/cve | Top 10 우선순위 CVE |
| GET | /api/v1/nvd/latest | NVD 최신 CVE |
| GET | /api/v1/badge/top | 배지 Top CVE |
| GET | /api/v1/search | CVE 검색 (v1) |
| GET | /api/twin/topology | 디지털 트윈 토폴로지 |
| GET | /api/twin/events | 트윈 이벤트 목록 |
| POST | /api/twin/events/simulate | 모의 공격 이벤트 발생 |
| POST | /api/twin/simulate | What-if 시뮬레이션 |
| POST | /api/twin/reset | 트윈 상태 초기화 |

### 신규 추가 엔드포인트
| 메서드 | 경로 | 설명 |
|--------|------|------|
| GET | /api/events/recent | 최근 보안 이벤트 (인벤토리 기반) |
| GET | /api/servers/{hostname}/cves | 서버별 CVE 목록 |
| POST | /api/cves/{cve_id}/patch-status | 패치 상태 설정 |
| GET | /api/patch/summary | 전체 패치 현황 요약 |
| GET | /api/patch/status/{cve_id} | CVE별 패치 현황 |

---

## 데이터베이스 스키마

| 테이블 | 설명 |
|--------|------|
| `cves` | NVD + EPSS + KEV 통합 CVE 데이터 |
| `servers` | 서버 인벤토리 (hostname, role, os, package, version) |
| `server_matches` | CVE-서버 매칭 결과 |
| `ai_cards` | AI 생성 한국어 카드 캐시 (LLM 재호출 방지) |
| `patch_status` | 서버별 패치 조치 현황 |

---

## 서버 인벤토리 (21대)

| 역할 | 서버 |
|------|------|
| web | fin-web-01, fin-web-02 |
| gateway | fin-apigw-01, fin-apigw-02 |
| auth | fin-auth-01, fin-auth-02 |
| account | fin-acct-01, fin-acct-02 |
| transfer | fin-tx-01, fin-tx-02 |
| payment | fin-pay-01, fin-pay-02 |
| database | fin-db-01, fin-db-02 |
| dr | fin-dr-01 |
| backup | fin-backup-01 |
| mobile | fin-mobile-01, fin-mobile-02 |
| internet-banking | fin-ib-01 |
| siem | fin-siem-01 |
| waf | fin-waf-01 |

---

## 프론트엔드 페이지

| 페이지 | 경로 | 주요 기능 |
|--------|------|-----------|
| Overview | `/` | 통계 카드, Top 5 우선순위 CVE, 최근 보안 이벤트 |
| CVE Intelligence | `/cve` | CVE 목록, 페이지네이션, KEV 필터, CVSS 필터, 검색 |
| Vulnerabilities | `/vuln/:cveId` | AI 한국어 카드, 공격 흐름도 SVG, 영향 서버, 패치 조치 |
| Asset Inventory | `/inventory` | 서버 목록, 역할/OS/패키지, 서버별 CVE 사이드패널 |
| Response Simulation | `/simulation` | What-if 시뮬레이션, 전략 3종 비교, 거래 유지율 |
| AI Analyst | `/ai-analyst` | 위험 요약, KEV 영향 분석, 서버 노출 면적 분석 |
| Patch Management | `/patch` | 패치 현황 집계, 진행률 바, CVE별 조치 현황 |

---

## 보안 원칙 준수

- **내부 정보 보호**: LLM 호출 시 서버명/IP 미전송, 공개 CVE 데이터만 사용
- **AI 카드 고지**: `ai_generated: true` 플래그 + NVD 원문 링크 필수 표시
- **시뮬레이션 고지**: 모든 What-if 결과에 `simulated: true` 명시
- **데이터 기반**: 하드코딩 없이 실제 DB 데이터 사용

---

## 테스트 결과

| 항목 | 결과 |
|------|------|
| 백엔드 임포트 | ✅ OK |
| /health API | ✅ OK |
| /api/servers API | ✅ 21대 서버 정상 |
| /api/priorities API | ✅ 3개 CVE 반환 |
| /api/events/recent | ✅ 이벤트 생성 정상 |
| /api/patch/summary | ✅ 패치 상태 저장/조회 정상 |
| 프론트엔드 빌드 | ✅ tsc + vite build 성공 |

---

*FinTwin AI — 금융 보안 관제 플랫폼 MVP*
