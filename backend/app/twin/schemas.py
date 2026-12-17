"""
FinTwin AI — Pydantic 요청/응답 스키마
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, field_validator


# ------------------------------------------------------------------
# 공통
# ------------------------------------------------------------------

class SimulatedFlag(BaseModel):
    simulated: bool = Field(True, description="모의 데이터 여부 — 항상 True")


# ------------------------------------------------------------------
# 요청 스키마
# ------------------------------------------------------------------

class SimulateEventRequest(BaseModel):
    scenario_id: str = Field(..., description="모의 공격 시나리오 ID (예: SC-001)")


class SimulateRequest(BaseModel):
    scenario_id: str = Field(..., description="시나리오 ID")
    target_node_id: str = Field(..., description="침해 의심 서버 node_id")
    transaction_demand_tpm: int = Field(
        12000, ge=1, description="전체 거래 요청량 (TPM, 1 이상)"
    )
    strategy_ids: Optional[List[str]] = Field(
        None, description="비교할 전략 ID 목록 (None이면 전체 3종)"
    )
    risk_threshold: float = Field(
        40.0, ge=0, le=100, description="허용 가능한 잔여 위험 점수 기준 (0~100)"
    )

    @field_validator("strategy_ids")
    @classmethod
    def validate_strategy_ids(cls, v: Optional[List[str]]) -> Optional[List[str]]:
        valid = {"isolate", "throttle", "failover_isolate"}
        if v is not None:
            invalid = set(v) - valid
            if invalid:
                raise ValueError(f"유효하지 않은 전략 ID: {invalid}")
        return v


# ------------------------------------------------------------------
# 응답 스키마
# ------------------------------------------------------------------

class NodeResponse(BaseModel):
    node_id: str
    hostname: str
    node_type: str
    role: str
    status: str
    capacity_tpm: int
    demand_tpm: int
    redundancy_group: str
    criticality: str
    security_verified: bool


class EdgeResponse(BaseModel):
    source: str
    target: str
    dependency_type: str
    required: bool
    failover_available: bool


class FinancialServiceResponse(BaseModel):
    service_id: str
    name: str
    depends_on: List[str]
    critical_path: List[str]


class TopologyResponse(BaseModel):
    nodes: List[NodeResponse]
    edges: List[EdgeResponse]
    financial_services: List[FinancialServiceResponse]
    simulated: bool


class EventRecord(BaseModel):
    event_id: str
    timestamp: str
    hostname: str
    node_id: str
    cve_id: str
    cve_description: str
    severity: str
    event_type: str
    description: str
    simulated: bool


class StateChange(BaseModel):
    suspected: List[str]
    potentially_affected: List[str]


class AffectedService(BaseModel):
    service_id: str
    name: str
    impacted_nodes: List[str]
    all_required_nodes: List[str]


class SimulateEventResponse(BaseModel):
    event: EventRecord
    state_changes: StateChange
    affected_financial_services: List[AffectedService]
    simulated: bool


class ServiceCapacityResponse(BaseModel):
    service_id: str
    name: str
    available_tpm: int
    bottleneck_node: Optional[str]
    unavailable: bool


class StrategyResultResponse(BaseModel):
    strategy_id: str
    strategy_name: str
    feasible: bool
    feasibility_reason: str
    residual_risk_score: float
    transaction_retention_pct: float
    expected_success_tpm: int
    expected_failure_tpm: int
    affected_financial_services: List[AffectedService]
    service_capacities: List[ServiceCapacityResponse]
    prerequisites: List[str]
    warnings: List[str]
    pros: List[str]
    cons: List[str]
    risk_basis: List[str]
    simulated: bool


class SimulationResponse(BaseModel):
    scenario_id: str
    target_node_id: str
    transaction_demand_tpm: int
    baseline: Dict[str, Any]
    strategies: List[StrategyResultResponse]
    recommended_strategy: Optional[str]
    recommendation_reason: str
    assumptions: List[str]
    limitations: List[str]
    simulated: bool


class ResetResponse(BaseModel):
    message: str
    simulated: bool
