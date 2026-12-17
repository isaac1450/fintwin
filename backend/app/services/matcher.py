"""
FinTwin AI — 서버 인벤토리 로더 및 영향 서버 매칭 엔진 (FR-05)
버전 비교는 packaging.version 사용 (단순 문자열 비교 금지)
"""
from __future__ import annotations

import csv
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from app.models.database import get_connection

logger = logging.getLogger(__name__)

INVENTORY_CSV = Path(__file__).parent.parent.parent / "data" / "inventory.csv"

# 버전 비교 — packaging 없을 경우 graceful 폴백
try:
    from packaging.version import Version, InvalidVersion
    _HAS_PACKAGING = True
except ImportError:
    _HAS_PACKAGING = False
    logger.warning("packaging 라이브러리 없음 — 버전 범위 매칭 불가, needs_review 처리")


def _parse_ver(v: str):
    if not _HAS_PACKAGING or not v:
        return None
    try:
        return Version(v)
    except Exception:
        return None


def _in_range(installed: str, ap: dict) -> Optional[bool]:
    """
    None  → 판단 불가 (needs_review)
    True  → 범위 내 (potentially_affected)
    False → 범위 외 (not_affected)
    """
    iv = _parse_ver(installed)
    if iv is None:
        return None  # 버전 파싱 실패 → needs_review

    vsi = _parse_ver(ap.get("version_start_including"))
    vse = _parse_ver(ap.get("version_start_excluding"))
    vei = _parse_ver(ap.get("version_end_including"))
    vee = _parse_ver(ap.get("version_end_excluding"))

    # 버전 범위 정보가 아예 없으면 판단 불가
    if all(v is None for v in [vsi, vse, vei, vee]):
        return None

    # 하한 체크
    if vsi and iv < vsi:
        return False
    if vse and iv <= vse:
        return False

    # 상한 체크
    if vei and iv > vei:
        return False
    if vee and iv >= vee:
        return False

    return True


# ------------------------------------------------------------------
# 인벤토리 로드 → DB
# ------------------------------------------------------------------

def load_inventory_to_db() -> int:
    """CSV 인벤토리를 servers 테이블에 로드"""
    rows = []
    with open(INVENTORY_CSV, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            rows.append({
                "hostname": row["hostname"],
                "role": row.get("role", ""),
                "os": row.get("os", ""),
                "package": row["package"],
                "version": row.get("version", ""),
            })

    with get_connection() as conn:
        conn.executemany(
            """INSERT INTO servers (hostname, role, os, package, version)
               VALUES (:hostname, :role, :os, :package, :version)
               ON CONFLICT(hostname, package) DO UPDATE SET
               role=excluded.role, os=excluded.os, version=excluded.version""",
            rows,
        )
    return len(rows)


def get_all_servers() -> List[dict]:
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM servers ORDER BY hostname, package").fetchall()
    return [dict(r) for r in rows]


def get_server(hostname: str) -> List[dict]:
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM servers WHERE hostname=? ORDER BY package", (hostname,)
        ).fetchall()
    return [dict(r) for r in rows]


# ------------------------------------------------------------------
# 매칭 엔진
# ------------------------------------------------------------------

def match_servers_for_cve(cve_id: str) -> List[dict]:
    """
    CVE의 affected_products와 서버 인벤토리를 비교하여 영향 서버 계산.
    결과: potentially_affected | needs_review | not_affected
    
    주의: 잠재 영향 ≠ 실제 침해
    """
    with get_connection() as conn:
        cve_row = conn.execute("SELECT * FROM cves WHERE cve_id=?", (cve_id,)).fetchone()
        if not cve_row:
            return []
        servers = conn.execute("SELECT * FROM servers").fetchall()

    affected_products = json.loads(cve_row["affected_products"] or "[]")
    if not affected_products:
        return []

    now = datetime.now(timezone.utc).isoformat()
    results: List[dict] = []
    seen: Dict[tuple, bool] = {}  # (hostname, package) 중복 방지

    for srv in servers:
        hostname = srv["hostname"]
        package = srv["package"]
        installed_ver = srv["version"] or ""
        role = srv["role"] or ""

        for ap in affected_products:
            ap_package = (ap.get("package") or "").lower().replace("_", "-")
            srv_package = package.lower().replace("_", "-")

            if ap_package and ap_package != srv_package:
                continue  # 패키지명 불일치 — 스킵

            key = (hostname, package, cve_id)
            if key in seen:
                continue
            seen[key] = True

            # 버전 범위 판단
            in_range = _in_range(installed_ver, ap)

            vuln_range = _describe_range(ap)

            if in_range is True:
                status = "potentially_affected"
                reason = f"설치 버전 {installed_ver}이 취약 범위({vuln_range}) 내에 있습니다."
            elif in_range is False:
                status = "not_affected"
                reason = f"설치 버전 {installed_ver}이 취약 범위({vuln_range}) 밖입니다."
            else:
                status = "needs_review"
                reason = (
                    f"패키지명({package})이 일치하나 버전 범위를 자동 검증할 수 없습니다. "
                    "Linux 벤더 백포트 또는 복합 CPE 조건일 수 있으므로 수동 검토가 필요합니다."
                )

            results.append({
                "cve_id": cve_id,
                "hostname": hostname,
                "role": role,
                "package": package,
                "installed_ver": installed_ver,
                "vuln_range": vuln_range,
                "match_status": status,
                "match_reason": reason,
                "updated_at": now,
            })

    return results


def _describe_range(ap: dict) -> str:
    parts = []
    if ap.get("version_start_including"):
        parts.append(f">={ap['version_start_including']}")
    if ap.get("version_start_excluding"):
        parts.append(f">{ap['version_start_excluding']}")
    if ap.get("version_end_excluding"):
        parts.append(f"<{ap['version_end_excluding']}")
    if ap.get("version_end_including"):
        parts.append(f"<={ap['version_end_including']}")
    return ", ".join(parts) if parts else "버전 범위 미상"


def save_matches(matches: List[dict]) -> int:
    if not matches:
        return 0
    with get_connection() as conn:
        # 기존 매칭 삭제 후 재삽입
        if matches:
            cve_id = matches[0]["cve_id"]
            conn.execute("DELETE FROM server_matches WHERE cve_id=?", (cve_id,))
        conn.executemany(
            """INSERT INTO server_matches
               (cve_id, hostname, role, package, installed_ver, vuln_range,
                match_status, match_reason, updated_at)
               VALUES (:cve_id, :hostname, :role, :package, :installed_ver,
                       :vuln_range, :match_status, :match_reason, :updated_at)""",
            matches,
        )
    return len(matches)


def get_matches_for_cve(cve_id: str) -> List[dict]:
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM server_matches WHERE cve_id=? ORDER BY match_status, hostname",
            (cve_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def run_all_matches() -> int:
    """전체 CVE에 대해 매칭 실행"""
    with get_connection() as conn:
        cve_ids = [r[0] for r in conn.execute("SELECT cve_id FROM cves").fetchall()]
    total = 0
    for cve_id in cve_ids:
        matches = match_servers_for_cve(cve_id)
        save_matches(matches)
        total += len(matches)
    return total
