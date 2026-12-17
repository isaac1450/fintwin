# FinTwin AI — 백엔드 API 계약서

> **담당**: 팀원 1 | **브랜치**: `feature/backend`  
> **기능 범위**: FR-01, FR-02, FR-05, FR-06, FR-07

---

## 1. 담당 파일 목록

```
backend/
├── app/
│   ├── __init__.py
│   ├── main.py                          # 라우터 등록 (twin + cve-backend)
│   ├── collectors/
│   │   └── cve_collector.py             # NVD/KEV/EPSS 수집 + 데모 폴백 (FR-01, FR-02)
│   ├── models/
│   │   └── database.py                  # SQLite 스키마 초기화
│   ├── repositories/
│   │   └── cve_repo.py                  # CVE 조회, 우선순위, 검색 (FR-06)
│   ├── services/
│   │   └── matcher.py                   # 인벤토리 로더 + 영향 서버 매칭 (FR-05)
│   └── routers/
│       └── cve_router.py                # REST API 9개 엔드포인트 (FR-07)
├── data/
│   ├── inventory.csv                    # 가상 서버 인벤토리 (31개 행, 31개 패키지)
│   └── cve/
│       └── demo_seed.json               # 오프라인 데모 CVE 3건 (공식 NVD 기반)
└── tests/core/
    └── test_backend.py                  # pytest 28개 테스트
```

---

## 2. 가상 서버 인벤토리 스키마

**파일**: `backend/data/inventory.csv`

| 컬럼 | 타입 | 설명 |
|------|------|------|
| hostname | string | 서버 식별자 (팀원 3 디지털 트윈과 동일) |
| role | string | web / gateway / auth / account / transfer / payment / database / dr / backup |
| os | string | Ubuntu 22.04 / Ubuntu 20.04 / RHEL 8.5 |
| package | string | 설치된 패키지명 |
| version | string | 설치 버전 |

> hostname 중복 허용 (서버 1대에 패키지 여러 개)

**팀원 3 디지털 트윈과 공유 hostname:**

| 디지털 트윈 node_id | inventory hostname |
|---------------------|-------------------|
| web-01 | fin-web-01 |
| apigw-01 | fin-apigw-01 |
| auth-01 | fin-auth-01 |
| acct-01 | fin-acct-01 |
| tx-01 | fin-tx-01 |
| pay-01 | fin-pay-01 |
| db-01 | fin-db-01 |
| dr-01 | fin-dr-01 |
| backup-01 | fin-backup-01 |

---

## 3. REST API 명세

### GET `/api/health`
```json
{ "status": "ok", "module": "cve-backend" }
```

---

### GET `/api/cves`
CVE 목록 (페이지네이션)

**쿼리 파라미터**
| 파라미터 | 기본값 | 설명 |
|---------|--------|------|
| page | 1 | 페이지 번호 |
| per_page | 20 | 페이지당 개수 (최대 100) |
| kev_only | false | KEV 등재 항목만 |
| min_cvss | null | CVSS 최솟값 (0~10) |

**응답**
```json
{
  "items": [{ "cve_id": "CVE-2021-44228", "cvss_score": 10.0, "epss_score": 0.976, "kev": true, ... }],
  "total": 3,
  "page": 1,
  "per_page": 20
}
```

---

### GET `/api/cves/{cve_id}`
CVE 상세 (내부용 — 영향 서버 수 포함)

---

### GET `/api/cves/{cve_id}/public`
**팀원 2 GPT 연동 전용**

공개 CVE 데이터만 반환. 서버명/IP/인벤토리/금융 거래 정보 미포함.

```json
{
  "cve_id": "CVE-2021-44228",
  "description_en": "Apache Log4j2 ...",
  "cvss_score": 10.0,
  "cvss_vector": "CVSS:3.1/AV:N/AC:L/...",
  "cwe_ids": ["CWE-917", "CWE-502"],
  "epss_score": 0.97565,
  "kev": true,
  "affected_products": [...],
  "references": [...]
}
```

---

### GET `/api/cves/{cve_id}/affected-servers`
영향 서버 매칭 결과

```json
[
  {
    "hostname": "fin-web-01",
    "role": "web",
    "package": "log4j",
    "installed_ver": "2.14.1",
    "vuln_range": ">=2.0-beta9, <2.15.0",
    "match_status": "potentially_affected",
    "match_reason": "설치 버전 2.14.1이 취약 범위(>=2.0-beta9, <2.15.0) 내에 있습니다."
  }
]
```

**match_status 값:**
- `potentially_affected` — 범위 내 (잠재 영향, 실제 침해 아님)
- `needs_review` — 자동 판단 불가, 수동 검토 필요
- `not_affected` — 범위 외

---

### GET `/api/priorities?limit=10`
우선순위 Top N (FR-06)

**정렬 기준 (순서):**
1. KEV 등재 여부 DESC
2. EPSS 내림차순 (NULL → 0)
3. CVSS 내림차순 (NULL → 0)
4. CVE ID ASC (동점 일관성)

```json
[
  {
    "priority_rank": 1,
    "cve_id": "CVE-2021-44228",
    "kev": true,
    "epss_score": 0.97565,
    "cvss_score": 10.0,
    "affected_server_count": 5,
    "needs_review_server_count": 0,
    "sort_basis": "KEV 등재 > EPSS 0.9757 > CVSS 10.0"
  }
]
```

---

### GET `/api/servers`
전체 가상 서버 인벤토리

---

### GET `/api/servers/{hostname}`
특정 서버 패키지 목록

---

### GET `/api/search?q={keyword}`
CVE ID 또는 제품명 검색

---

## 4. CVE 데이터 계약

| 필드 | 타입 | 설명 |
|------|------|------|
| cve_id | string | CVE-YYYY-NNNNNN |
| description_en | string | 공식 NVD 영문 설명 |
| published_at | string (ISO8601) | 공개일 |
| modified_at | string (ISO8601) | 수정일 |
| cwe_ids | string[] | ["CWE-79", ...] |
| cvss_score | float \| null | 0~10, 없으면 null |
| epss_score | float \| null | 0~1 원본값 (화면에서 % 변환) |
| kev | bool | CISA KEV 등재 여부 |
| affected_products | object[] | 영향 제품 목록 |
| affected_server_count | int | potentially_affected 서버 수 |
| needs_review_server_count | int | needs_review 서버 수 |
| references | object[] | {url, source} |
| data_source | string | "nvd_api" \| "demo_seed" \| "demo_seed_fallback" |

> EPSS는 0~1 원본값. 화면에서 `(epss_score * 100).toFixed(1) + '%'` 로 변환.  
> CVSS/EPSS 미수집 시 null — 실제 0과 구분 필요.

---

## 5. 설치 및 실행

```bash
cd fintwin/backend

# 의존성 설치
pip install -r requirements.txt    # fastapi, uvicorn, networkx, pydantic, httpx, packaging

# 서버 실행 (시작 시 DB 초기화 + 인벤토리 로드 + 데모 CVE 자동 시드)
uvicorn app.main:app --reload --port 8000

# NVD 실시간 수집 (별도 실행, API 키 없이도 동작)
python -c "from app.collectors.cve_collector import run_collection; run_collection(days=7)"

# 영향 서버 재매칭
python -c "from app.services.matcher import run_all_matches; run_all_matches()"

# 테스트
pytest tests/core/test_backend.py -v   # 28 passed
```

---

## 6. 팀원 2 연동 가이드

```
GET /api/cves/{cve_id}/public
```
- 이 엔드포인트만 GPT에 전달 가능
- 내부 서버명, IP, 인벤토리 정보 없음
- `description_en`, `cvss_score`, `cwe_ids`, `affected_products` 포함

---

## 7. 팀원 3 연동 가이드

`backend/data/inventory.csv`의 `hostname` 컬럼이 디지털 트윈 `topology.json`의 `hostname`과 동일합니다.  
매칭 결과(`/api/cves/{cve_id}/affected-servers`)를 디지털 트윈 노드 상태 업데이트에 활용할 수 있습니다.

---

## 8. 알려진 제한사항

- NVD API 무료 호출 제한: 5회/30초 (API 키 없을 때). `NVD_API_KEY` 환경변수 설정 권장
- Linux 벤더 백포트 버전은 `needs_review` 처리 — 수동 검토 필요
- CPE 복합 OR 조건 완전 처리 미구현
- EPSS/KEV API 장애 시 기존 DB 값 유지 (갱신 미수행)
