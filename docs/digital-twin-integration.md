# FinTwin AI — 디지털 트윈 모듈 통합 문서

> **담당**: 팀원 3 | **브랜치**: `feature/digital-twin`  
> **기능 범위**: FR-09, FR-12, FR-13, FR-14, FR-15

---

## 1. 모듈 개요

금융 디지털 트윈은 가상 금융 서버 인프라를 그래프로 모델링하고,  
모의 보안 이벤트 발생 시 서비스 영향을 분석하며,  
대응 후보 3종의 위험·거래량 영향을 비교하는 시뮬레이션 모듈이다.

**GPT API 없이 독립 실행 가능하며**, 외부 LLM에 내부 서버 정보를 전송하지 않는다.

---

## 2. 담당 파일 목록

### 백엔드

```
backend/
├── app/
│   ├── main.py                    # FastAPI 앱 엔트리포인트
│   └── twin/
│       ├── __init__.py
│       ├── topology.py            # NetworkX 의존성 그래프 (FR-09, FR-13)
│       ├── event_engine.py        # 모의 공격 이벤트 엔진 (FR-12)
│       ├── simulation.py          # What-if 시뮬레이션 계산 (FR-14)
│       ├── analysis.py            # 규칙 기반 대응 분석 (FR-15)
│       ├── schemas.py             # Pydantic 요청/응답 스키마
│       └── router.py              # FastAPI 라우터
├── data/twin/
│   ├── topology.json              # 가상 서버 인벤토리 (모의 데이터)
│   ├── attack_scenarios.json      # 모의 공격 시나리오
│   └── risk_weights.json          # 위험 점수 가중치 설정
├── tests/twin/
│   └── test_twin.py               # pytest 단위 테스트 (31개)
├── requirements.txt
└── requirements-dev.txt
```

### 프론트엔드

```
frontend/src/features/digital-twin/
├── api/
│   └── twinApi.ts                 # REST API 클라이언트
├── types/
│   ├── index.ts                   # TypeScript 타입 정의
│   └── constants.ts               # 색상 및 테마 상수
└── components/
    ├── DigitalTwinPage.tsx        # 메인 페이지 (React Flow 통합)
    ├── ServerNode.tsx             # 커스텀 React Flow 노드
    ├── NodeDetailPanel.tsx        # 서버 선택 상세 패널
    ├── EventTimeline.tsx          # 이벤트 타임라인
    └── WhatIfComparison.tsx       # 대응 후보 비교 카드
```

---

## 3. REST API 명세

### GET `/api/twin/topology`

현재 금융 디지털 트윈 토폴로지 반환

**응답**
```json
{
  "nodes": [{ "node_id": "web-01", "hostname": "fin-web-01", ... }],
  "edges": [{ "source": "web-01", "target": "apigw-01", ... }],
  "financial_services": [{ "service_id": "internet-banking", "name": "인터넷뱅킹", ... }],
  "simulated": true
}
```

---

### GET `/api/twin/events`

현재 세션 모의 이벤트 목록 및 시나리오 반환

---

### POST `/api/twin/events/simulate`

모의 공격 이벤트 발생

**요청**
```json
{ "scenario_id": "SC-001" }
```

**응답**
```json
{
  "event": { "event_id": "EVT-...", "hostname": "fin-web-01", "cve_id": "CVE-2021-44228", ... },
  "state_changes": { "suspected": ["web-01"], "potentially_affected": [] },
  "affected_financial_services": [...],
  "simulated": true
}
```

---

### POST `/api/twin/simulate`

What-if 대응 후보 비교 시뮬레이션

**요청**
```json
{
  "scenario_id": "SC-001",
  "target_node_id": "web-01",
  "transaction_demand_tpm": 12000,
  "strategy_ids": ["isolate", "throttle", "failover_isolate"],
  "risk_threshold": 40.0
}
```

**응답 (요약)**
```json
{
  "scenario_id": "SC-001",
  "target_node_id": "web-01",
  "transaction_demand_tpm": 12000,
  "baseline": { ... },
  "strategies": [
    {
      "strategy_id": "isolate",
      "strategy_name": "A. 침해 의심 서버 격리",
      "feasible": true,
      "residual_risk_score": 18.4,
      "transaction_retention_pct": 83.3,
      "expected_success_tpm": 10000,
      "expected_failure_tpm": 2000,
      "pros": [...],
      "cons": [...],
      "risk_basis": [...]
    },
    ...
  ],
  "recommended_strategy": "failover_isolate",
  "recommendation_reason": "...",
  "assumptions": [...],
  "limitations": [...],
  "simulated": true
}
```

---

### POST `/api/twin/reset`

토폴로지 및 이벤트 초기화

---

## 4. 계산 모델

### 거래 유지율

```
거래_유지율 = min(처리_가능_tpm, 요청_tpm) / 요청_tpm × 100
처리_가능_tpm = 가용_서버_중_최소_용량(병목)
분당_예상_실패_거래 = 요청_tpm - 처리_가능_tpm
```

- **공유 서버 중복 계산 방지**: 모든 서비스가 공통으로 사용하는 서버의 용량을 중복 합산하지 않고 병목 기준으로 계산
- 범위: 0~100%
- 요청량 0 입력 시 `ValueError` 발생

### 잔여 위험 점수 (0~100, 휴리스틱)

```
raw = 심각도_기준_점수 + 외부_노출_보너스 + 영향_서버_수 × 가중치 + 영향_업무_수 × 가중치
after_mitigation = raw × (1 - 완화_계수)
final = clamp(after_mitigation + 잔여_경로_패널티, 0, 100)
```

- 가중치는 `backend/data/twin/risk_weights.json`으로 분리 관리
- **이 점수는 실제 침해 확률이 아닌 설명 가능한 휴리스틱 추정치**

### 대응 후보 선정 순서

1. 실행 가능 여부 (`feasible=True`)
2. 경고 없는 후보 우선
3. 잔여 위험 ≤ `risk_threshold` 충족
4. 거래 유지율 높은 순
5. 예상 실패 거래 낮은 순

---

## 5. 설치 및 실행

### 백엔드

```bash
cd fintwin/backend

# 의존성 설치 (기존 프로젝트 venv 사용 가능)
pip install -r requirements.txt

# 개발 서버 실행
uvicorn app.main:app --reload --port 8000

# API 문서
# http://localhost:8000/docs
```

### 프론트엔드

```bash
cd fintwin/frontend

npm install
npm run dev        # 개발: http://localhost:3000
npm run build      # 프로덕션 빌드
npm run typecheck  # TypeScript 타입 검사
```

### 테스트

```bash
cd fintwin/backend
pytest tests/twin/test_twin.py -v
# 31 passed
```

---

## 6. 팀원 1 서버 인벤토리 연동

현재 `backend/data/twin/topology.json`의 `hostname` 필드가 팀원 1 인벤토리 기준입니다.

| node_id     | hostname       |
|-------------|---------------|
| web-01      | fin-web-01    |
| apigw-01    | fin-apigw-01  |
| auth-01     | fin-auth-01   |
| acct-01     | fin-acct-01   |
| tx-01       | fin-tx-01     |
| pay-01      | fin-pay-01    |
| db-01       | fin-db-01     |
| dr-01       | fin-dr-01     |
| backup-01   | fin-backup-01 |

팀원 1의 실제 인벤토리 hostname과 불일치 시 `topology.json`의 `hostname` 필드만 수정하면 됩니다.

---

## 7. 팀원 2 GPT 설명 엔진 연결

`backend/app/twin/analysis.py`에 `AIExplanationProvider` Protocol 인터페이스가 정의되어 있습니다.

```python
class AIExplanationProvider(Protocol):
    def explain(self, context: dict) -> str: ...
```

**현재 미연결 상태** (`ai_provider=None`).  
팀원 2의 GPT 설명 엔진을 연결하려면:

1. `AIExplanationProvider`를 구현하는 클래스 작성
2. `AnalysisEngine(ai_provider=your_provider)` 인스턴스 주입
3. 연결 시 `context` dict에 **공개 CVE 정보만 포함** (내부 서버명/IP 금지)

---

## 8. 모듈 한계 및 미구현 사항

- 서버 의존성 그래프는 가상 데이터이며 실제 금융 인프라를 반영하지 않음
- 거래 유지율은 단순 용량 모델로 실제 운영 성능과 다를 수 있음
- 트래픽 제한 전략의 효과는 50% 용량 감소로 단순 모델링됨
- WebSocket 기반 실시간 상태 갱신 미구현 (폴링 필요)
- 서버 간 보안 전파 경로는 서비스 의존성 경로로 대체됨 (실제 공격 전파 모델 아님)
- CVE 상세 연동은 `NodeDetailPanel`의 `onViewCve` 콜백으로 준비됨 (팀원 1/2와 협의 필요)

---

## 9. 보안 원칙 준수 확인

| 원칙 | 상태 |
|------|------|
| 외부 LLM에 내부 서버 정보 미전송 | ✅ 현재 GPT 연결 없음, Provider 인터페이스만 준비 |
| 실제 공격/격리/패치 미실행 | ✅ 모든 이벤트 `simulated: true` 명시 |
| 시뮬레이션 결과 하드코딩 없음 | ✅ 입력값 기반 계산 |
| 동일 입력 → 동일 결과 | ✅ 테스트로 검증 (`test_deterministic_output`) |
| 거래량 0 예외 처리 | ✅ `ValueError` 발생 |
| 모의/실제 데이터 구분 | ✅ 모든 응답에 `simulated: true` 포함 |
