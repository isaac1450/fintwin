"""
FinTwin AI — 디지털 트윈 FastAPI 라우터
"""
from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, HTTPException

from .analysis import AnalysisEngine
from .event_engine import EventEngine
from .schemas import (
    ResetResponse,
    SimulateEventRequest,
    SimulateEventResponse,
    SimulateRequest,
    SimulationResponse,
    TopologyResponse,
)
from .simulation import SimulationEngine
from .topology import TwinTopology

router = APIRouter(prefix="/api/twin", tags=["digital-twin"])

# 단일 인스턴스 (FastAPI 앱 수명과 동일)
_topology = TwinTopology()
_event_engine = EventEngine(_topology)
_sim_engine = SimulationEngine(_topology)


# ------------------------------------------------------------------
# GET /api/twin/topology
# ------------------------------------------------------------------

@router.get("/topology", response_model=TopologyResponse)
def get_topology() -> Dict[str, Any]:
    """현재 금융 디지털 트윈 토폴로지 반환 (모의 데이터)"""
    snap = _topology.topology_snapshot()
    return snap


# ------------------------------------------------------------------
# GET /api/twin/events
# ------------------------------------------------------------------

@router.get("/events")
def get_events() -> dict:
    """현재 세션의 모의 이벤트 목록 반환"""
    return {"events": _event_engine.get_events(), "scenarios": _event_engine.get_scenarios()}


# ------------------------------------------------------------------
# POST /api/twin/events/simulate
# ------------------------------------------------------------------

@router.post("/events/simulate", response_model=SimulateEventResponse)
def simulate_event(body: SimulateEventRequest) -> Dict[str, Any]:
    """
    모의 공격 이벤트 발생.
    실제 공격을 실행하지 않으며 모든 결과는 시뮬레이션입니다.
    """
    try:
        result = _event_engine.simulate_event(body.scenario_id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return result


# ------------------------------------------------------------------
# POST /api/twin/simulate
# ------------------------------------------------------------------

@router.post("/simulate", response_model=SimulationResponse)
def run_simulation(body: SimulateRequest) -> Dict[str, Any]:
    """
    What-if 시뮬레이션 — 대응 후보 3종 비교.
    GPT API 없이 독립 실행됩니다.
    """
    # 대상 서버 존재 확인
    target_node = _topology.get_node(body.target_node_id)
    if not target_node:
        raise HTTPException(
            status_code=400,
            detail=f"서버 '{body.target_node_id}'를 찾을 수 없습니다.",
        )

    # 시나리오에서 심각도 조회 (없으면 high 기본값)
    scenarios = {s["scenario_id"]: s for s in _event_engine.get_scenarios()}
    scenario = scenarios.get(body.scenario_id)
    severity = scenario["severity"] if scenario else "high"

    # 시뮬레이션 실행
    try:
        strategy_results = _sim_engine.run(
            compromised_node_id=body.target_node_id,
            severity=severity,
            transaction_demand_tpm=body.transaction_demand_tpm,
            strategy_ids=body.strategy_ids,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    # 대응 분석
    analysis_engine = AnalysisEngine(risk_threshold=body.risk_threshold)
    analysis = analysis_engine.analyze(strategy_results)

    # 전략 결과를 응답 형식으로 변환
    comparison = analysis["comparison"]
    comparison_map = {c["strategy_id"]: c for c in comparison}

    strategies_response = []
    for sr in strategy_results:
        c = comparison_map.get(sr.strategy_id, {})
        strategies_response.append({
            "strategy_id": sr.strategy_id,
            "strategy_name": sr.strategy_name,
            "feasible": sr.feasible,
            "feasibility_reason": sr.feasibility_reason,
            "residual_risk_score": sr.residual_risk_score,
            "transaction_retention_pct": sr.transaction_retention_pct,
            "expected_success_tpm": sr.expected_success_tpm,
            "expected_failure_tpm": sr.expected_failure_tpm,
            "affected_financial_services": sr.affected_financial_services,
            "service_capacities": [
                {
                    "service_id": sc.service_id,
                    "name": sc.name,
                    "available_tpm": sc.available_tpm,
                    "bottleneck_node": sc.bottleneck_node,
                    "unavailable": sc.unavailable,
                }
                for sc in sr.service_capacities
            ],
            "prerequisites": sr.prerequisites,
            "warnings": sr.warnings,
            "pros": c.get("pros", []),
            "cons": c.get("cons", []),
            "risk_basis": sr.residual_risk_basis,
            "simulated": True,
        })

    baseline = {
        "node": target_node,
        "potential_impact_nodes": _topology.get_potential_impact_nodes(body.target_node_id),
        "affected_services": _topology.get_affected_financial_services(
            set([body.target_node_id] + _topology.get_potential_impact_nodes(body.target_node_id))
        ),
    }

    return {
        "scenario_id": body.scenario_id,
        "target_node_id": body.target_node_id,
        "transaction_demand_tpm": body.transaction_demand_tpm,
        "baseline": baseline,
        "strategies": strategies_response,
        "recommended_strategy": analysis["recommended_strategy"],
        "recommendation_reason": analysis["recommendation_reason"],
        "assumptions": analysis["assumptions"],
        "limitations": analysis["model_limitations"],
        "simulated": True,
    }


# ------------------------------------------------------------------
# POST /api/twin/reset
# ------------------------------------------------------------------

@router.post("/reset", response_model=ResetResponse)
def reset() -> dict:
    """토폴로지 및 이벤트 초기화"""
    _event_engine.reset()
    return {"message": "디지털 트윈 상태가 초기화되었습니다.", "simulated": True}
