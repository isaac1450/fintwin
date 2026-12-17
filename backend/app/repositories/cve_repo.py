"""
FinTwin AI — CVE 조회 Repository
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

from app.models.database import get_connection


def get_cve(cve_id: str) -> Optional[dict]:
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM cves WHERE cve_id=?", (cve_id,)).fetchone()
    return _enrich(dict(row)) if row else None


def list_cves(
    page: int = 1,
    per_page: int = 20,
    kev_only: bool = False,
    min_cvss: Optional[float] = None,
) -> Tuple[List[dict], int]:
    where, params = _build_where(kev_only, min_cvss)
    with get_connection() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM cves {where}", params).fetchone()[0]
        rows = conn.execute(
            f"SELECT * FROM cves {where} ORDER BY published_at DESC LIMIT ? OFFSET ?",
            params + [per_page, (page - 1) * per_page],
        ).fetchall()
    return [_enrich(dict(r)) for r in rows], total


def search_cves(q: str, page: int = 1, per_page: int = 20) -> Tuple[List[dict], int]:
    pattern = f"%{q}%"
    with get_connection() as conn:
        total = conn.execute(
            "SELECT COUNT(*) FROM cves WHERE cve_id LIKE ? OR affected_products LIKE ?",
            (pattern, pattern),
        ).fetchone()[0]
        rows = conn.execute(
            "SELECT * FROM cves WHERE cve_id LIKE ? OR affected_products LIKE ?"
            " ORDER BY published_at DESC LIMIT ? OFFSET ?",
            (pattern, pattern, per_page, (page - 1) * per_page),
        ).fetchall()
    return [_enrich(dict(r)) for r in rows], total


def get_priorities(limit: int = 10) -> List[dict]:
    """
    우선순위 정렬 (FR-06):
    1. KEV 등재 여부 DESC
    2. EPSS 내림차순 (NULL → 0)
    3. CVSS 내림차순 (NULL → 0)
    4. CVE ID ASC (동점 일관성)
    """
    with get_connection() as conn:
        rows = conn.execute(
            """SELECT c.*, COUNT(CASE WHEN m.match_status='potentially_affected' THEN 1 END) as pa_count,
                      COUNT(CASE WHEN m.match_status='needs_review' THEN 1 END) as nr_count
               FROM cves c
               LEFT JOIN server_matches m ON c.cve_id = m.cve_id
               GROUP BY c.cve_id
               ORDER BY c.kev DESC,
                        COALESCE(c.epss_score, 0) DESC,
                        COALESCE(c.cvss_score, 0) DESC,
                        c.cve_id ASC
               LIMIT ?""",
            (limit,),
        ).fetchall()
    result = []
    for i, row in enumerate(rows, 1):
        d = _enrich(dict(row))
        d["priority_rank"] = i
        d["affected_server_count"] = row["pa_count"]
        d["needs_review_server_count"] = row["nr_count"]
        d["sort_basis"] = _sort_basis(d)
        result.append(d)
    return result


def _sort_basis(d: dict) -> str:
    parts = []
    if d.get("kev"):
        parts.append("KEV 등재")
    if d.get("epss_score") is not None:
        parts.append(f"EPSS {d['epss_score']:.4f}")
    if d.get("cvss_score") is not None:
        parts.append(f"CVSS {d['cvss_score']}")
    return " > ".join(parts) if parts else "정렬 기준 없음"


def get_cve_public(cve_id: str) -> Optional[dict]:
    """
    팀원 2 GPT 연동 전용 — 공개 CVE 데이터만 반환.
    서버명, 내부 IP, 인벤토리, 금융 거래 정보 미포함.
    """
    cve = get_cve(cve_id)
    if not cve:
        return None
    return {
        "cve_id": cve["cve_id"],
        "description_en": cve["description_en"],
        "published_at": cve["published_at"],
        "modified_at": cve["modified_at"],
        "cvss_score": cve["cvss_score"],
        "cvss_vector": cve["cvss_vector"],
        "cvss_version": cve["cvss_version"],
        "cwe_ids": cve["cwe_ids"],
        "epss_score": cve["epss_score"],
        "kev": cve["kev"],
        "affected_products": cve["affected_products"],
        "references": cve["references"],
        "data_source": cve["data_source"],
        # 내부 자산 정보 미포함
    }


def _enrich(row: dict) -> dict:
    for field in ("cwe_ids", "cpe_list", "affected_products", "references_json"):
        if isinstance(row.get(field), str):
            try:
                row[field] = json.loads(row[field])
            except Exception:
                row[field] = []
    row.setdefault("references", row.pop("references_json", []))
    return row


def _build_where(kev_only: bool, min_cvss: Optional[float]) -> Tuple[str, list]:
    clauses, params = [], []
    if kev_only:
        clauses.append("kev=1")
    if min_cvss is not None:
        clauses.append("cvss_score >= ?")
        params.append(min_cvss)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    return where, params
