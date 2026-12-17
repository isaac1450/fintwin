"""
FinTwin AI — 디지털 트윈 토폴로지 엔진
NetworkX 기반 금융 서버 의존성 그래프 관리
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

import networkx as nx

DATA_DIR = Path(__file__).parent.parent.parent / "data" / "twin"
TOPOLOGY_FILE = DATA_DIR / "topology.json"


class TwinTopology:
    """금융 디지털 트윈 — 서버 의존성 그래프"""

    def __init__(self) -> None:
        raw = json.loads(TOPOLOGY_FILE.read_text(encoding="utf-8"))
        self._nodes: Dict[str, dict] = {n["node_id"]: n for n in raw["nodes"]}
        self._edges: List[dict] = raw["edges"]
        self._financial_services: Dict[str, dict] = {
            s["service_id"]: s for s in raw["financial_services"]
        }
        # 서버 의존성 그래프 (방향: source → target = "source가 target에 의존")
        self._graph: nx.DiGraph = self._build_graph()

    # ------------------------------------------------------------------
    # 그래프 빌드
    # ------------------------------------------------------------------

    def _build_graph(self) -> nx.DiGraph:
        G = nx.DiGraph()
        for node in self._nodes.values():
            G.add_node(node["node_id"], **node)
        for edge in self._edges:
            G.add_edge(
                edge["source"],
                edge["target"],
                dependency_type=edge["dependency_type"],
                required=edge["required"],
                failover_available=edge["failover_available"],
            )
        return G

    # ------------------------------------------------------------------
    # 상태 관리
    # ------------------------------------------------------------------

    def get_node(self, node_id: str) -> Optional[dict]:
        return dict(self._nodes[node_id]) if node_id in self._nodes else None

    def get_all_nodes(self) -> List[dict]:
        return [dict(n) for n in self._nodes.values()]

    def get_all_edges(self) -> List[dict]:
        return list(self._edges)

    def get_financial_services(self) -> List[dict]:
        return [dict(s) for s in self._financial_services.values()]

    def set_node_status(self, node_id: str, status: str) -> None:
        if node_id in self._nodes:
            self._nodes[node_id]["status"] = status
            self._graph.nodes[node_id]["status"] = status

    def reset(self) -> None:
        """그래프를 초기 상태로 완전 복원"""
        raw = json.loads(TOPOLOGY_FILE.read_text(encoding="utf-8"))
        self._nodes = {n["node_id"]: n for n in raw["nodes"]}
        self._graph = self._build_graph()

    # ------------------------------------------------------------------
    # 의존성 분석
    # ------------------------------------------------------------------

    def get_upstream_dependents(self, node_id: str) -> List[str]:
        """
        node_id에 의존하는 서버 목록 (서비스 의존성 관점).
        그래프 방향: source → target = source가 target에 의존.
        따라서 "node_id를 가리키는(의존하는) 노드" = node_id의 조상(ancestors).
        """
        return list(nx.ancestors(self._graph, node_id))

    def get_downstream_dependencies(self, node_id: str) -> List[str]:
        """node_id가 의존하는 서버 목록 (node_id의 자손)"""
        return list(nx.descendants(self._graph, node_id))

    def get_affected_financial_services(self, unavailable_node_ids: Set[str]) -> List[dict]:
        """
        주어진 서버 집합이 중단될 때 영향을 받는 금융 업무 계산.
        단, 서비스 의존성 ≠ 보안 영향 경로 — 여기서는 서비스 가용성만 판단.
        """
        affected = []
        for svc in self._financial_services.values():
            required_nodes = set(svc["depends_on"])
            # 중단된 서버 중 required 서버가 포함되면 서비스 영향
            impacted = required_nodes & unavailable_node_ids
            if impacted:
                affected.append({
                    "service_id": svc["service_id"],
                    "name": svc["name"],
                    "impacted_nodes": sorted(impacted),
                    "all_required_nodes": sorted(required_nodes),
                })
        return affected

    def get_potential_impact_nodes(self, compromised_node_id: str) -> List[str]:
        """
        침해 의심 서버의 잠재 보안 영향 경로 (상위 의존 서버).
        주의: 서비스 의존성 경로이며 실제 공격 전파를 의미하지 않음.
        """
        return self.get_upstream_dependents(compromised_node_id)

    def get_node_neighbors(self, node_id: str) -> Dict[str, List[str]]:
        """선택 서버의 연결 서버 (상·하위 모두)"""
        return {
            "upstream": list(self._graph.predecessors(node_id)),
            "downstream": list(self._graph.successors(node_id)),
        }

    def get_redundancy_peer(self, node_id: str) -> Optional[str]:
        """같은 redundancy_group의 대기 서버 반환"""
        node = self._nodes.get(node_id)
        if not node:
            return None
        group = node.get("redundancy_group")
        for nid, n in self._nodes.items():
            if nid != node_id and n.get("redundancy_group") == group and n.get("status") in ("standby", "normal"):
                return nid
        return None

    def topology_snapshot(self) -> dict:
        """현재 토폴로지 전체 스냅샷"""
        return {
            "nodes": self.get_all_nodes(),
            "edges": self.get_all_edges(),
            "financial_services": self.get_financial_services(),
            "simulated": True,
        }
