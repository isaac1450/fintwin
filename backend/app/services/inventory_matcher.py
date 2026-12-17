"""
AI-FR03-03 (FR-05): CSV 인벤토리 ↔ CVE 영향 서버 매칭 서비스

매칭 로직:
  1. NVD CPE 정보에서 affected package 이름과 버전 범위 추출
  2. CSV 각 행의 (package, version)과 비교
  3. 패키지 이름이 일치하고 버전이 취약 범위 내에 있으면 매칭
"""
import csv
import io
from typing import List, Dict, Any, Optional, Tuple
from packaging.version import Version, InvalidVersion
from app.schemas.match import MatchedItem, UnmatchedItem, MatchResponse
from app.services.nvd_fetcher import fetch_recent_cves, fetch_cve_detail
from app.core.logger import get_logger

logger = get_logger(__name__)

# CPE product 이름 → 일반 패키지 이름 매핑 (NVD CPE는 vendor:product 형식)
CPE_PACKAGE_ALIASES: Dict[str, List[str]] = {
    "openssl": ["openssl"],
    "openssh": ["openssh-server", "openssh", "openssh-client"],
    "log4j": ["log4j", "log4j-core", "log4j2"],
    "postgresql": ["postgresql", "postgresql-server"],
    "activemq": ["activemq"],
    "nginx": ["nginx"],
    "bind": ["bind", "bind9"],
    "postfix": ["postfix"],
    "python": ["python3", "python"],
}


def parse_csv(content: bytes) -> List[Dict[str, str]]:
    """CSV bytes를 파싱해 행 목록을 반환한다."""
    text = content.decode("utf-8-sig")  # BOM 처리
    reader = csv.DictReader(io.StringIO(text))
    required = {"hostname", "role", "os", "package", "version"}
    rows = []
    for row in reader:
        keys = {k.strip().lower() for k in row.keys()}
        if not required.issubset(keys):
            raise ValueError(f"CSV 필수 컬럼 누락: {required - keys}")
        rows.append({k.strip().lower(): v.strip() for k, v in row.items()})
    return rows


async def match_inventory(
    csv_content: bytes,
    cve_ids: Optional[List[str]] = None,
) -> MatchResponse:
    """
    CSV 인벤토리와 CVE 목록을 매칭한다.
    cve_ids가 None이면 최근 7일 CVE를 자동 사용한다.
    """
    # 1. CSV 파싱
    inventory = parse_csv(csv_content)

    # 2. CVE 목록 준비
    if cve_ids:
        cves = []
        for cid in cve_ids:
            detail = await fetch_cve_detail(cid)
            if detail:
                cves.append(detail)
    else:
        cves = await fetch_recent_cves(days=7)

    matched: List[MatchedItem] = []
    unmatched: List[UnmatchedItem] = []

    for cve in cves:
        cve_id = cve["cve_id"]
        cpe_matches = cve.get("cpe_matches", [])

        # CPE에서 vulnerable package 정보 추출
        vuln_packages = _extract_vuln_packages(cpe_matches)

        if not vuln_packages:
            unmatched.append(UnmatchedItem(cve_id=cve_id, reason="CPE 정보 없음 — 자동 매칭 불가"))
            continue

        found_any = False
        for server in inventory:
            pkg_name = server["package"].lower()
            installed_ver = server["version"]

            for vuln_pkg in vuln_packages:
                if not _package_name_matches(pkg_name, vuln_pkg["product"]):
                    continue

                matched_ver, reason, mtype = _version_matches(
                    installed_ver,
                    vuln_pkg.get("version_end_excluding"),
                    vuln_pkg.get("version_end_including"),
                    vuln_pkg.get("version_start_including"),
                )
                if matched_ver:
                    matched.append(MatchedItem(
                        cve_id=cve_id,
                        hostname=server["hostname"],
                        role=server["role"],
                        os=server["os"],
                        package=server["package"],
                        installed_version=installed_ver,
                        vulnerable_version=vuln_pkg.get("version_range_str", "알 수 없음"),
                        match_reason=reason,
                        match_type=mtype,
                        cpe_uri=vuln_pkg.get("cpe_uri"),
                    ))
                    found_any = True

        if not found_any:
            unmatched.append(UnmatchedItem(cve_id=cve_id, reason="인벤토리에 해당 패키지 없음"))

    return MatchResponse(
        matched=matched,
        unmatched=unmatched,
        total_matched=len(matched),
        total_unmatched=len(unmatched),
    )


def _extract_vuln_packages(cpe_matches: List[Dict]) -> List[Dict]:
    """CPE 매칭 목록에서 취약 패키지 정보를 추출한다."""
    result = []
    for cpe in cpe_matches:
        if not cpe.get("vulnerable", True):
            continue
        criteria = cpe.get("criteria", "")
        # cpe:2.3:a:vendor:product:version:...
        parts = criteria.split(":")
        if len(parts) < 5:
            continue
        product = parts[4].lower()

        ver_end_excl = cpe.get("versionEndExcluding")
        ver_end_incl = cpe.get("versionEndIncluding")
        ver_start_incl = cpe.get("versionStartIncluding")

        # 사람이 읽을 수 있는 버전 범위 문자열
        if ver_end_excl:
            ver_range = f"< {ver_end_excl}"
        elif ver_end_incl:
            ver_range = f"<= {ver_end_incl}"
        else:
            ver_range = "모든 버전"

        result.append({
            "product": product,
            "version_end_excluding": ver_end_excl,
            "version_end_including": ver_end_incl,
            "version_start_including": ver_start_incl,
            "version_range_str": ver_range,
            "cpe_uri": criteria,       # 원본 CPE URI 보존
        })
    return result


def _package_name_matches(installed_pkg: str, cpe_product: str) -> bool:
    """설치된 패키지 이름이 CPE product와 일치하는지 확인한다."""
    if cpe_product in installed_pkg or installed_pkg in cpe_product:
        return True
    for canonical, aliases in CPE_PACKAGE_ALIASES.items():
        if cpe_product == canonical and installed_pkg in aliases:
            return True
    return False


def _version_matches(
    installed: str,
    end_excl: Optional[str],
    end_incl: Optional[str],
    start_incl: Optional[str],
) -> Tuple[bool, str, str]:
    """
    설치된 버전이 취약 버전 범위 내에 있는지 확인한다.
    반환: (매칭 여부, 이유 설명, match_type)
      match_type: "exact_match" | "close_match" | "none"
      - exact_match : 취약 버전 범위 경계값과 버전이 정확히 일치
      - close_match : 범위 내에 있고 경계값과 major.minor 동일 & patch diff ≤ 1
      - none        : 범위 외
    """
    try:
        inst_v = _parse_version(installed)
    except InvalidVersion:
        return True, f"버전 형식 불명확 ({installed}) — 보수적 매칭 적용", "close_match"

    boundary: Optional[str] = end_excl or end_incl

    if end_excl:
        try:
            end_v = _parse_version(end_excl)
            if inst_v < end_v:
                start_msg = f">= {start_incl} " if start_incl else ""
                mtype = _classify_match(inst_v, end_v)
                return True, f"설치 버전 {installed} 이 취약 범위 {start_msg}< {end_excl} 에 해당", mtype
            return False, "", "none"
        except InvalidVersion:
            pass

    if end_incl:
        try:
            end_v = _parse_version(end_incl)
            if inst_v <= end_v:
                mtype = _classify_match(inst_v, end_v)
                return True, f"설치 버전 {installed} 이 취약 범위 <= {end_incl} 에 해당", mtype
            return False, "", "none"
        except InvalidVersion:
            pass

    # 버전 범위 정보 없으면 보수적으로 매칭
    return True, "버전 범위 정보 없음 — 패키지 이름 일치로 매칭", "close_match"


def _classify_match(inst_v: "Version", boundary_v: "Version") -> str:
    """
    버전 차이에 따라 match_type을 분류한다.
    - exact_match : major.minor.micro 완전 일치
    - close_match : major.minor 동일, micro(patch) diff ≤ 1
    - none        : 그 외 (범위 내이지만 거리가 멀어 주의 수준)
    """
    i_parts = inst_v.release  # e.g. (1, 1, 1)
    b_parts = boundary_v.release

    # 길이 맞추기
    max_len = max(len(i_parts), len(b_parts))
    i_p = i_parts + (0,) * (max_len - len(i_parts))
    b_p = b_parts + (0,) * (max_len - len(b_parts))

    if i_p == b_p:
        return "exact_match"
    if len(i_p) >= 3 and len(b_p) >= 3:
        if i_p[0] == b_p[0] and i_p[1] == b_p[1] and abs(i_p[2] - b_p[2]) <= 1:
            return "close_match"
    return "close_match"  # 범위 내이면 최소 close_match


def _parse_version(ver_str: str) -> Version:
    """버전 문자열에서 숫자 부분만 추출해 파싱한다."""
    import re
    # "1.1.1k-9" → "1.1.1" 형태로 정규화
    cleaned = re.split(r"[-_~+]", ver_str)[0]
    return Version(cleaned)
