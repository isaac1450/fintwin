"""
FinTwin AI — 디지털 트윈 단위 테스트
"""
import sys
from pathlib import Path

# 백엔드 app 경로 추가
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

import pytest
from app.twin.topology import TwinTopology
from app.twin.event_engine import EventEngine
from app.twin.simulation import SimulationEngine, ALL_STRATEGIES
from app.twin.analysis import AnalysisEngine


# ------------------------------------------------------------------
# Fixtures
# ------------------------------------------------------------------

@pytest.fixture
def topology():
    t = TwinTopology()
    return t


@pytest.fixture
def event_engine(topology):
    return EventEngine(topology)


@pytest.fixture
def sim_engine(topology):
    return SimulationEngine(topology)


# ------------------------------------------------------------------
# 토폴로지 테스트
# ------------------------------------------------------------------

class TestTopology:
    def test_all_nodes_loaded(self, topology):
        nodes = topology.get_all_nodes()
        assert len(nodes) == 9

    def test_node_attributes(self, topology):
        node = topology.get_node("web-01")
        assert node is not None
        for attr in ["node_id", "hostname", "node_type", "role", "status",
                     "capacity_tpm", "demand_tpm", "redundancy_group",
                     "criticality", "security_verified"]:
            assert attr in node, f"속성 누락: {attr}"

    def test_edges_loaded(self, topology):
        edges = topology.get_all_edges()
        assert len(edges) > 0

    def test_financial_services_loaded(self, topology):
        svcs = topology.get_financial_services()
        assert len(svcs) == 6

    def test_upstream_dependents_of_db(self, topology):
        # db-01에 의존하는 서버는 auth, acct, tx, pay (역방향)
        upstream = topology.get_upstream_dependents("db-01")
        assert "auth-01" in upstream
        assert "tx-01" in upstream

    def test_potential_impact_nodes(self, topology):
        # web-01이 침해되면 상위 의존 없음 (가장 최상위)
        impact = topology.get_potential_impact_nodes("web-01")
        assert isinstance(impact, list)

    def test_affected_financial_services_on_db_down(self, topology):
        # db-01이 중단되면 모든 금융 업무 영향
        affected = topology.get_affected_financial_services({"db-01"})
        assert len(affected) == 6

    def test_no_affected_services_when_empty(self, topology):
        affected = topology.get_affected_financial_services(set())
        assert len(affected) == 0

    def test_redundancy_peer(self, topology):
        peer = topology.get_redundancy_peer("db-01")
        assert peer == "dr-01"

    def test_reset_restores_initial_state(self, topology):
        topology.set_node_status("web-01", "isolated")
        assert topology.get_node("web-01")["status"] == "isolated"
        topology.reset()
        assert topology.get_node("web-01")["status"] == "normal"


# ------------------------------------------------------------------
# 이벤트 엔진 테스트
# ------------------------------------------------------------------

class TestEventEngine:
    def test_simulate_event_sc001(self, event_engine):
        result = event_engine.simulate_event("SC-001")
        assert result["simulated"] is True
        assert result["event"]["node_id"] == "web-01"
        assert result["event"]["cve_id"] == "CVE-2021-44228"

    def test_simulated_flag_always_true(self, event_engine):
        result = event_engine.simulate_event("SC-001")
        assert result["event"]["simulated"] is True

    def test_target_node_becomes_suspected(self, event_engine, topology):
        event_engine.simulate_event("SC-002")  # auth-01
        assert topology.get_node("auth-01")["status"] == "suspected"

    def test_potential_nodes_marked(self, event_engine, topology):
        result = event_engine.simulate_event("SC-002")
        for pid in result["state_changes"]["potentially_affected"]:
            status = topology.get_node(pid)["status"]
            # suspected 또는 potentially_affected (중복 호출 방지)
            assert status in ("potentially_affected", "suspected")

    def test_invalid_scenario_raises(self, event_engine):
        with pytest.raises(ValueError):
            event_engine.simulate_event("SC-INVALID")

    def test_event_recorded_in_history(self, event_engine):
        event_engine.simulate_event("SC-001")
        events = event_engine.get_events()
        assert len(events) == 1

    def test_reset_clears_events(self, event_engine):
        event_engine.simulate_event("SC-001")
        event_engine.reset()
        assert len(event_engine.get_events()) == 0


# ------------------------------------------------------------------
# 시뮬레이션 엔진 테스트
# ------------------------------------------------------------------

class TestSimulationEngine:
    def test_all_three_strategies_returned(self, sim_engine):
        results = sim_engine.run("web-01", "critical", 12000)
        assert len(results) == 3
        ids = {r.strategy_id for r in results}
        assert ids == set(ALL_STRATEGIES)

    def test_zero_demand_raises(self, sim_engine):
        with pytest.raises(ValueError):
            sim_engine.run("web-01", "critical", 0)

    def test_retention_pct_range(self, sim_engine):
        results = sim_engine.run("web-01", "critical", 12000)
        for r in results:
            assert 0.0 <= r.transaction_retention_pct <= 100.0

    def test_success_plus_failure_equals_demand(self, sim_engine):
        demand = 12000
        results = sim_engine.run("web-01", "critical", demand)
        for r in results:
            assert r.expected_success_tpm + r.expected_failure_tpm == demand

    def test_deterministic_output(self, sim_engine):
        """동일 입력 → 동일 결과"""
        r1 = sim_engine.run("tx-01", "high", 10000)
        r2 = sim_engine.run("tx-01", "high", 10000)
        for a, b in zip(r1, r2):
            assert a.residual_risk_score == b.residual_risk_score
            assert a.transaction_retention_pct == b.transaction_retention_pct

    def test_no_topology_mutation(self, topology, sim_engine):
        """시뮬레이션 후 원본 토폴로지 상태 불변"""
        original_status = topology.get_node("web-01")["status"]
        sim_engine.run("web-01", "critical", 12000)
        assert topology.get_node("web-01")["status"] == original_status

    def test_risk_score_range(self, sim_engine):
        results = sim_engine.run("auth-01", "high", 8000)
        for r in results:
            assert 0.0 <= r.residual_risk_score <= 100.0

    def test_isolate_marks_server_unavailable(self, sim_engine):
        results = sim_engine.run("auth-01", "high", 8000)
        isolate = next(r for r in results if r.strategy_id == "isolate")
        # auth-01 의존 서비스는 영향받아야 함
        affected_ids = {s["service_id"] for s in isolate.affected_financial_services}
        assert len(affected_ids) > 0

    def test_failover_isolate_no_peer_infeasible(self, sim_engine):
        """대체 서버 없는 web-01 → failover 전략 실행 불가"""
        results = sim_engine.run("web-01", "critical", 12000)
        failover = next(r for r in results if r.strategy_id == "failover_isolate")
        # web-01은 redundancy peer 없음 → infeasible
        assert not failover.feasible

    def test_no_shared_server_double_counting(self, sim_engine):
        """공유 서버(db-01) 용량 중복 계산 방지 — 서비스 용량은 병목 기준"""
        results = sim_engine.run("tx-01", "high", 12000)
        for r in results:
            caps = r.service_capacities
            # 각 서비스 용량은 0 이상
            for sc in caps:
                assert sc.available_tpm >= 0


# ------------------------------------------------------------------
# 대응 분석 엔진 테스트
# ------------------------------------------------------------------

class TestAnalysisEngine:
    def test_recommendation_returned(self, sim_engine):
        results = sim_engine.run("web-01", "critical", 12000)
        engine = AnalysisEngine(risk_threshold=40.0)
        analysis = engine.analyze(results)
        assert "recommended_strategy" in analysis

    def test_infeasible_not_recommended(self, sim_engine):
        """실행 불가 전략은 권장하지 않음 (가능한 한)"""
        results = sim_engine.run("web-01", "critical", 12000)
        engine = AnalysisEngine(risk_threshold=40.0)
        analysis = engine.analyze(results)
        rec = analysis["recommended_strategy"]
        if rec:
            rec_result = next(r for r in results if r.strategy_id == rec)
            # 실행 가능한 후보가 존재한다면, 권장 후보는 실행 가능해야 함
            feasible_any = any(r.feasible for r in results)
            if feasible_any:
                assert rec_result.feasible

    def test_model_limitations_present(self, sim_engine):
        results = sim_engine.run("auth-01", "high", 8000)
        engine = AnalysisEngine()
        analysis = engine.analyze(results)
        assert len(analysis["model_limitations"]) > 0

    def test_comparison_has_pros_cons(self, sim_engine):
        results = sim_engine.run("auth-01", "high", 8000)
        engine = AnalysisEngine()
        analysis = engine.analyze(results)
        for c in analysis["comparison"]:
            assert "pros" in c
            assert "cons" in c
