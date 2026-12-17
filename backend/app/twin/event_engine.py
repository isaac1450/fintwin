"""
FinTwin AI — 모의 공격 이벤트 엔진 (FR-12)
실제 공격을 실행하지 않는 가상 보안 이벤트 관리
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from .topology import TwinTopology

DATA_DIR = Path(__file__).parent.parent.parent / "data" / "twin"
SCENARIOS_FILE = DATA_DIR / "attack_scenarios.json"


class EventEngine:
    """모의 공격 이벤트 엔진 — 모든 이벤트는 시뮬레이션"""

    def __init__(self, topology: TwinTopology) -> None:
        self._topology = topology
        self._scenarios: Dict[str, dict] = {}
        self._events: List[dict] = []
        self._load_scenarios()

    def _load_scenarios(self) -> None:
        raw = json.loads(SCENARIOS_FILE.read_text(encoding="utf-8"))
        self._scenarios = {s["scenario_id"]: s for s in raw["scenarios"]}

    def get_scenarios(self) -> List[dict]:
        return list(self._scenarios.values())

    def get_events(self) -> List[dict]:
        return list(self._events)

    def simulate_event(self, scenario_id: str) -> dict:
        """
        시나리오 기반 모의 이벤트 발생.
        반환: 발생 이벤트 + 상태 변화 요약
        """
        scenario = self._scenarios.get(scenario_id)
        if not scenario:
            raise ValueError(f"시나리오 '{scenario_id}'를 찾을 수 없습니다.")

        target_id = scenario["target_node_id"]
        target_node = self._topology.get_node(target_id)
        if not target_node:
            raise ValueError(f"대상 서버 '{target_id}'를 찾을 수 없습니다.")

        # 이벤트 레코드 생성
        event: dict = {
            "event_id": f"EVT-{uuid.uuid4().hex[:8].upper()}",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "hostname": target_node["hostname"],
            "node_id": target_id,
            "cve_id": scenario["cve_id"],
            "cve_description": scenario["cve_description"],
            "severity": scenario["severity"],
            "event_type": scenario["event_type"],
            "description": scenario["description"],
            "simulated": True,
        }
        self._events.append(event)

        # 상태 변경: 대상 → 침해 의심
        self._topology.set_node_status(target_id, "suspected")

        # 잠재 영향 서버 계산 및 상태 변경
        potential_ids = self._topology.get_potential_impact_nodes(target_id)
        for pid in potential_ids:
            node = self._topology.get_node(pid)
            if node and node["status"] in ("normal", "standby"):
                self._topology.set_node_status(pid, "potentially_affected")

        # 영향받는 금융 업무
        all_affected_ids = set([target_id] + potential_ids)
        affected_services = self._topology.get_affected_financial_services(all_affected_ids)

        return {
            "event": event,
            "state_changes": {
                "suspected": [target_id],
                "potentially_affected": potential_ids,
            },
            "affected_financial_services": affected_services,
            "simulated": True,
        }

    def reset(self) -> None:
        """이벤트 목록 초기화"""
        self._events.clear()
        self._topology.reset()
