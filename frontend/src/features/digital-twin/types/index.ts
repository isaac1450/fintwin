// FinTwin AI — 디지털 트윈 타입 정의

export type NodeStatus =
  | 'normal'
  | 'suspected'
  | 'potentially_affected'
  | 'isolated'
  | 'standby'
  | 'active_failover';

export interface TwinNode {
  node_id: string;
  hostname: string;
  node_type: string;
  role: string;
  status: NodeStatus;
  capacity_tpm: number;
  demand_tpm: number;
  redundancy_group: string;
  criticality: string;
  security_verified: boolean;
}

export interface TwinEdge {
  source: string;
  target: string;
  dependency_type: string;
  required: boolean;
  failover_available: boolean;
}

export interface FinancialService {
  service_id: string;
  name: string;
  depends_on: string[];
  critical_path: string[];
}

export interface TopologyResponse {
  nodes: TwinNode[];
  edges: TwinEdge[];
  financial_services: FinancialService[];
  simulated: boolean;
}

export interface EventRecord {
  event_id: string;
  timestamp: string;
  hostname: string;
  node_id: string;
  cve_id: string;
  cve_description: string;
  severity: string;
  event_type: string;
  description: string;
  simulated: boolean;
}

export interface Scenario {
  scenario_id: string;
  name: string;
  target_node_id: string;
  cve_id: string;
  cve_description: string;
  severity: string;
  event_type: string;
  description: string;
  simulated: boolean;
}

export interface AffectedService {
  service_id: string;
  name: string;
  impacted_nodes: string[];
  all_required_nodes: string[];
}

export interface SimulateEventResponse {
  event: EventRecord;
  state_changes: {
    suspected: string[];
    potentially_affected: string[];
  };
  affected_financial_services: AffectedService[];
  simulated: boolean;
}

export interface ServiceCapacity {
  service_id: string;
  name: string;
  available_tpm: number;
  bottleneck_node: string | null;
  unavailable: boolean;
}

export interface StrategyResult {
  strategy_id: string;
  strategy_name: string;
  feasible: boolean;
  feasibility_reason: string;
  residual_risk_score: number;
  transaction_retention_pct: number;
  expected_success_tpm: number;
  expected_failure_tpm: number;
  affected_financial_services: AffectedService[];
  service_capacities: ServiceCapacity[];
  prerequisites: string[];
  warnings: string[];
  pros: string[];
  cons: string[];
  risk_basis: string[];
  simulated: boolean;
}

export interface SimulationResponse {
  scenario_id: string;
  target_node_id: string;
  transaction_demand_tpm: number;
  baseline: Record<string, unknown>;
  strategies: StrategyResult[];
  recommended_strategy: string | null;
  recommendation_reason: string;
  assumptions: string[];
  limitations: string[];
  simulated: boolean;
}

export interface SimulateRequest {
  scenario_id: string;
  target_node_id: string;
  transaction_demand_tpm: number;
  strategy_ids?: string[];
  risk_threshold?: number;
}
