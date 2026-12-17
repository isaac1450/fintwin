"""
FinTwin AI — What-if 시뮬레이션 엔진 (FR-14)
대응 후보 3종 비교 계산 (GPT 없이 독립 실행)
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set

from .topology import TwinTopology

DATA_DIR = Path(__file__).parent.parent.parent / "data" / "twin"
WEIGHTS_FILE = DATA_DIR / "risk_weights.json"

STRATEGY_ISOLATE = "isolate"
STRATEGY_THROTTLE = "throttle"
STRATEGY_FAILOVER_ISOLATE = "failover_isolate"
ALL_STRATEGIES = [STRATEGY_ISOLATE, STRATEGY_THROTTLE, STRATEGY_FAILOVER_ISOLATE]


@dataclass
class ServiceCapacity:
    service_id: str
    name: str
    available_tpm: int
    bottleneck_node: Optional[str]
    unavailable: bool


@dataclass
class StrategyResult:
    strategy_id: str
    strategy_name: str
    residual_risk_score: float
    residual_risk_basis: List[str]
    transaction_retention_pct: float
    expected_success_tpm: int
    expected_failure_tpm: int
    affected_financial_services: List[dict]
    service_capacities: List[ServiceCapacity]
    prerequisites: List[str]
    feasible: bool
    feasibility_reason: str
    warnings: List[str]
    simulated: bool = True


class SimulationEngine:
    """
    What-if 시뮬레이션 엔진.
    - 모든 대응 후보는 동일한 초기 상태를 기준으로 독립 계산
    - 시뮬레이션이 원본 토폴로지 상태를 영구 변경하지 않음
    - GPT API 없이 독립 실행 가능
    """

    def __init__(self, topology: TwinTopology) -> None:
        self._topology = topology
        raw = json.loads(WEIGHTS_FILE.read_text(encoding="utf-8"))
        self._weights = raw
        self._external_nodes: Set[str] = set(raw.get("external_exposed_nodes", []))

    # ------------------------------------------------------------------
    # 공개 API
    # ------------------------------------------------------------------

    def run(
        self,
        compromised_node_id: str,
        severity: str,
        transaction_demand_tpm: int,
        strategy_ids: Optional[List[str]] = None,
    ) -> List[StrategyResult]:
        """
        지정 전략 목록에 대해 What-if 계산 수행.
        원본 토폴로지는 변경하지 않음.
        """
        if transaction_demand_tpm <= 0:
            raise ValueError("transaction_demand_tpm은 0보다 커야 합니다.")

        strategies = strategy_ids or ALL_STRATEGIES
        results = []
        for sid in strategies:
            result = self._calculate(compromised_node_id, severity, transaction_demand_tpm, sid)
            results.append(result)
        return results

    # ------------------------------------------------------------------
    # 전략별 계산
    # ------------------------------------------------------------------

    def _calculate(
        self,
        node_id: str,
        severity: str,
        demand_tpm: int,
        strategy_id: str,
    ) -> StrategyResult:
        """각 전략별 독립 계산 (토폴로지 복사본 사용)"""
        # 토폴로지 상태를 복사해 사용 — 원본 불변
        nodes_snapshot: Dict[str, dict] = {
            nid: dict(n) for nid, n in {
                nid: self._topology.get_node(nid)
                for nid in [n["node_id"] for n in self._topology.get_all_nodes()]
            }.items()
            if n is not None
        }

        warnings: List[str] = []
        prerequisites: List[str] = []
        feasible = True
        feasibility_reason = ""

        if strategy_id == STRATEGY_ISOLATE:
            strategy_name = "A. 침해 의심 서버 격리"
            prerequisites = ["격리 절차 승인", "관련 서비스 사전 공지"]
            unavailable = self._apply_isolate(node_id, nodes_snapshot)

        elif strategy_id == STRATEGY_THROTTLE:
            strategy_name = "B. 트래픽 제한"
            prerequisites = ["WAF/로드밸런서 접근 권한"]
            unavailable = self._apply_throttle(node_id, nodes_snapshot)

        elif strategy_id == STRATEGY_FAILOVER_ISOLATE:
            strategy_name = "C. 대체 서버 전환 후 격리"
            prerequisites = ["대체 서버 안전성 검증 완료", "격리 절차 승인"]
            peer_id = self._topology.get_redundancy_peer(node_id)
            if peer_id is None:
                feasible = False
                feasibility_reason = "대체 서버가 없습니다."
                warnings.append("이 서버에 대한 대체 서버를 찾을 수 없어 전환 후 격리를 수행할 수 없습니다.")
                unavailable = {node_id}
            else:
                peer = nodes_snapshot.get(peer_id, {})
                if not peer.get("security_verified", False):
                    feasible = False
                    feasibility_reason = f"대체 서버({peer_id})의 안전성이 검증되지 않았습니다."
                    warnings.append("안전성이 검증되지 않은 대체 서버로의 전환은 권장하지 않습니다.")
                unavailable = self._apply_failover_isolate(node_id, peer_id, nodes_snapshot)
                peer_cap = nodes_snapshot.get(peer_id, {}).get("capacity_tpm", 0)
                orig_demand = nodes_snapshot.get(node_id, {}).get("demand_tpm", 0)
                if peer_cap < orig_demand:
                    warnings.append(
                        f"대체 서버 처리 용량({peer_cap} TPM)이 원래 수요({orig_demand} TPM)보다 부족합니다."
                    )
        else:
            raise ValueError(f"알 수 없는 전략: {strategy_id}")

        # 서비스 가용 용량 계산 (공유 서버 중복 계산 방지)
        service_capacities = self._calc_service_capacities(nodes_snapshot, unavailable)

        # 거래 유지율 계산
        total_available_tpm = self._calc_total_available_tpm(nodes_snapshot, unavailable)
        total_available_tpm = min(total_available_tpm, demand_tpm)
        retention_pct = round(total_available_tpm / demand_tpm * 100, 1)
        retention_pct = max(0.0, min(100.0, retention_pct))
        success_tpm = int(total_available_tpm)
        failure_tpm = demand_tpm - success_tpm

        # 잔여 위험 점수 계산
        risk_score, risk_basis = self._calc_residual_risk(
            node_id, severity, unavailable, strategy_id, nodes_snapshot
        )

        # 영향받는 금융 업무
        affected_svcs = self._topology.get_affected_financial_services(unavailable)

        return StrategyResult(
            strategy_id=strategy_id,
            strategy_name=strategy_name,
            residual_risk_score=risk_score,
            residual_risk_basis=risk_basis,
            transaction_retention_pct=retention_pct,
            expected_success_tpm=success_tpm,
            expected_failure_tpm=failure_tpm,
            affected_financial_services=affected_svcs,
            service_capacities=service_capacities,
            prerequisites=prerequisites,
            feasible=feasible,
            feasibility_reason=feasibility_reason,
            warnings=warnings,
        )

    # ------------------------------------------------------------------
    # 전략별 상태 적용 (복사본 수정)
    # ------------------------------------------------------------------

    def _apply_isolate(self, node_id: str, nodes: Dict[str, dict]) -> Set[str]:
        nodes[node_id]["status"] = "isolated"
        return {node_id}

    def _apply_throttle(self, node_id: str, nodes: Dict[str, dict]) -> Set[str]:
        """트래픽 제한: 처리 용량을 50% 감소, 서버는 살아있음"""
        node = nodes.get(node_id)
        if node:
            node["capacity_tpm"] = int(node.get("capacity_tpm", 0) * 0.5)
        return set()  # 격리 없음 — 용량만 감소

    def _apply_failover_isolate(
        self, node_id: str, peer_id: Optional[str], nodes: Dict[str, dict]
    ) -> Set[str]:
        nodes[node_id]["status"] = "isolated"
        if peer_id and peer_id in nodes:
            nodes[peer_id]["status"] = "active_failover"
        return {node_id}

    # ------------------------------------------------------------------
    # 용량 계산 (공유 서버 중복 계산 방지)
    # ------------------------------------------------------------------

    def _calc_total_available_tpm(
        self, nodes: Dict[str, dict], unavailable: Set[str]
    ) -> int:
        """
        병목 처리: 모든 서비스가 공통으로 사용하는 서버의 용량을 중복 합산하지 않음.
        전체 가용 TPM = 가용 서버 중 가장 낮은 병목 용량
        """
        bottleneck = None
        for nid, node in nodes.items():
            if nid in unavailable or node.get("status") == "isolated":
                continue
            cap = node.get("capacity_tpm", 0)
            if bottleneck is None or cap < bottleneck:
                bottleneck = cap
        return bottleneck or 0

    def _calc_service_capacities(
        self, nodes: Dict[str, dict], unavailable: Set[str]
    ) -> List[ServiceCapacity]:
        results = []
        for svc in self._topology.get_financial_services():
            bottleneck_tpm = None
            bottleneck_node = None
            is_unavailable = False

            for nid in svc["critical_path"]:
                node = nodes.get(nid)
                if not node or nid in unavailable or node.get("status") == "isolated":
                    is_unavailable = True
                    bottleneck_node = nid
                    break
                cap = node.get("capacity_tpm", 0)
                if bottleneck_tpm is None or cap < bottleneck_tpm:
                    bottleneck_tpm = cap
                    bottleneck_node = nid

            results.append(ServiceCapacity(
                service_id=svc["service_id"],
                name=svc["name"],
                available_tpm=0 if is_unavailable else (bottleneck_tpm or 0),
                bottleneck_node=bottleneck_node,
                unavailable=is_unavailable,
            ))
        return results

    # ------------------------------------------------------------------
    # 잔여 위험 점수 (FR-15, 설명 가능한 휴리스틱)
    # ------------------------------------------------------------------

    def _calc_residual_risk(
        self,
        node_id: str,
        severity: str,
        unavailable: Set[str],
        strategy_id: str,
        nodes: Dict[str, dict],
    ) -> tuple[float, List[str]]:
        w = self._weights
        basis: List[str] = []

        # 1) 심각도 기반 초기 점수
        base = float(w["severity_base"].get(severity, w["severity_base"]["medium"]))
        basis.append(f"심각도({severity}) 기준 초기 점수: {base}")

        # 2) 외부 노출 보너스
        exposure_bonus = 0.0
        if node_id in self._external_nodes:
            exposure_bonus = float(w["external_exposure_bonus"])
            basis.append(f"외부 노출 서버 추가 위험: +{exposure_bonus}")

        # 3) 연결된 잠재 영향 서버 수
        potential = self._topology.get_potential_impact_nodes(node_id)
        server_bonus = len(potential) * float(w["per_affected_server_bonus"])
        basis.append(f"잠재 영향 서버 {len(potential)}개: +{server_bonus}")

        # 4) 영향받는 금융 업무 수
        all_affected = set([node_id] + potential)
        affected_svcs = self._topology.get_affected_financial_services(all_affected)
        svc_bonus = len(affected_svcs) * float(w["per_affected_service_bonus"])
        basis.append(f"영향 금융 업무 {len(affected_svcs)}개: +{svc_bonus}")

        raw_score = base + exposure_bonus + server_bonus + svc_bonus

        # 5) 대응 완화 계수 적용
        mitigation = float(w["strategy_mitigation"].get(strategy_id, 0.5))
        after_mitigation = raw_score * (1.0 - mitigation)
        basis.append(f"전략({strategy_id}) 완화 계수 {mitigation*100:.0f}%: 완화 후 {after_mitigation:.1f}")

        # 6) 잔여 위험 경로 패널티 (격리 후에도 남은 연결 경로)
        remaining_paths = 0
        for nid, node in nodes.items():
            if nid not in unavailable and node.get("status") not in ("isolated",):
                if nid in potential:
                    remaining_paths += 1
        path_penalty = remaining_paths * float(w["remaining_path_penalty"])
        if path_penalty > 0:
            basis.append(f"잔여 위험 경로 {remaining_paths}개: +{path_penalty}")

        final = max(
            float(w["min_score"]),
            min(float(w["max_score"]), after_mitigation + path_penalty)
        )
        basis.append(f"최종 잔여 위험 점수: {final:.1f} (실제 침해 확률이 아닌 휴리스틱 추정치)")

        return round(final, 1), basis
