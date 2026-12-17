// FinTwin AI — 디지털 트윈 메인 페이지
// 팀원 2 다크 네이비 테마 적용, 1분 내 시연 가능한 구성

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import ReactFlow, {
  Background,
  Controls,
  MiniMap,
  useEdgesState,
  useNodesState,
  type Node,
  type Edge,
} from 'reactflow';
import 'reactflow/dist/style.css';

import type {
  EventRecord,
  FinancialService,
  Scenario,
  SimulationResponse,
  TwinNode,
} from '../types';
import { NODE_STATUS_COLOR, THEME } from '../types/constants';
import {
  fetchEvents,
  fetchTopology,
  resetTwin,
  runSimulation,
  simulateEvent,
} from '../api/twinApi';
import ServerNode from './ServerNode';
import NodeDetailPanel from './NodeDetailPanel';
import EventTimeline from './EventTimeline';
import WhatIfComparison from './WhatIfComparison';

const nodeTypes = { serverNode: ServerNode };

const DEFAULT_DEMAND_TPM = 12000;

// React Flow 레이아웃 위치 (고정 레이아웃)
const NODE_POSITIONS: Record<string, { x: number; y: number }> = {
  'web-01':    { x: 350, y: 20 },
  'apigw-01':  { x: 350, y: 130 },
  'auth-01':   { x: 100, y: 240 },
  'acct-01':   { x: 280, y: 240 },
  'tx-01':     { x: 460, y: 240 },
  'pay-01':    { x: 640, y: 240 },
  'db-01':     { x: 350, y: 360 },
  'dr-01':     { x: 560, y: 460 },
  'backup-01': { x: 180, y: 460 },
};

const DigitalTwinPage: React.FC = () => {
  const [rfNodes, setRfNodes, onNodesChange] = useNodesState([]);
  const [rfEdges, setRfEdges, onEdgesChange] = useEdgesState([]);

  const [twinNodes, setTwinNodes] = useState<TwinNode[]>([]);
  const [financialServices, setFinancialServices] = useState<FinancialService[]>([]);
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [events, setEvents] = useState<EventRecord[]>([]);

  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [activeScenarioId, setActiveScenarioId] = useState<string>('SC-001');
  const [demandTpm, setDemandTpm] = useState<number>(DEFAULT_DEMAND_TPM);
  const [simResult, setSimResult] = useState<SimulationResponse | null>(null);
  const [isSimulating, setIsSimulating] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // ------------------------------------------------------------------
  // 초기 로드
  // ------------------------------------------------------------------

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [topo, evtData] = await Promise.all([fetchTopology(), fetchEvents()]);
      setTwinNodes(topo.nodes);
      setFinancialServices(topo.financial_services);
      setScenarios(evtData.scenarios);
      setEvents(evtData.events);
      buildReactFlowGraph(topo.nodes, topo.edges);
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { loadData(); }, [loadData]);

  // ------------------------------------------------------------------
  // React Flow 그래프 빌드
  // ------------------------------------------------------------------

  const buildReactFlowGraph = (nodes: TwinNode[], edges: Array<{ source: string; target: string; dependency_type: string; required: boolean; failover_available: boolean }>) => {
    const rfN = nodes.map(n => ({
      id: n.node_id,
      type: 'serverNode',
      position: NODE_POSITIONS[n.node_id] ?? { x: 0, y: 0 },
      data: n,
    }));
    const rfE = edges.map((e, i) => ({
      id: `e-${i}`,
      source: e.source,
      target: e.target,
      style: {
        stroke: e.dependency_type === 'failover' ? THEME.accent
          : e.dependency_type === 'backup' ? THEME.border
          : e.required ? '#475569' : '#334155',
        strokeDasharray: e.dependency_type === 'failover' ? '5 3' : undefined,
        strokeWidth: e.required ? 2 : 1,
      },
      animated: e.dependency_type === 'failover',
    }));
    setRfNodes(rfN);
    setRfEdges(rfE);
  };

  // 노드 상태 변경 시 React Flow 갱신
  const refreshNodeColors = useCallback((updatedNodes: TwinNode[]) => {
    setRfNodes((prev: Node[]) => prev.map((rfn: Node) => {
      const updated = updatedNodes.find(n => n.node_id === rfn.id);
      if (!updated) return rfn;
      return {
        ...rfn,
        data: updated,
        style: {
          ...rfn.style,
          borderColor: NODE_STATUS_COLOR[updated.status],
        },
      };
    }));
  }, [setRfNodes]);

  // ------------------------------------------------------------------
  // 이벤트 시뮬레이션
  // ------------------------------------------------------------------

  const handleSimulateEvent = async () => {
    setIsSimulating(true);
    setError(null);
    try {
      const result = await simulateEvent(activeScenarioId);
      setEvents(prev => [...prev, result.event]);

      // 토폴로지 상태 갱신
      const topoData = await fetchTopology();
      setTwinNodes(topoData.nodes);
      refreshNodeColors(topoData.nodes);

      // 자동으로 What-if 시뮬레이션 실행
      const scenario = scenarios.find(s => s.scenario_id === activeScenarioId);
      const simRes = await runSimulation({
        scenario_id: activeScenarioId,
        target_node_id: scenario?.target_node_id ?? result.event.node_id,
        transaction_demand_tpm: demandTpm,
      });
      setSimResult(simRes);
    } catch (e) {
      setError(String(e));
    } finally {
      setIsSimulating(false);
    }
  };

  // ------------------------------------------------------------------
  // 거래량 변경 시 재계산
  // ------------------------------------------------------------------

  const handleDemandChange = async (newDemand: number) => {
    setDemandTpm(newDemand);
    if (!simResult) return;
    try {
      const res = await runSimulation({
        scenario_id: simResult.scenario_id,
        target_node_id: simResult.target_node_id,
        transaction_demand_tpm: newDemand,
      });
      setSimResult(res);
    } catch (e) {
      setError(String(e));
    }
  };

  // ------------------------------------------------------------------
  // 초기화
  // ------------------------------------------------------------------

  const handleReset = async () => {
    await resetTwin();
    setSimResult(null);
    setEvents([]);
    setSelectedNodeId(null);
    await loadData();
  };

  // ------------------------------------------------------------------
  // 선택된 노드 정보
  // ------------------------------------------------------------------

  const selectedNode = twinNodes.find(n => n.node_id === selectedNodeId) ?? null;
  const selectedNeighbors = useMemo(() => {
    if (!selectedNodeId) return { upstream: [], downstream: [] };
    const ups: string[] = [];
    const downs: string[] = [];
    // topology 엣지에서 계산
    rfEdges.forEach((e: Edge) => {
      if (e.target === selectedNodeId) ups.push(e.source);
      if (e.source === selectedNodeId) downs.push(e.target);
    });
    return { upstream: ups, downstream: downs };
  }, [selectedNodeId, rfEdges]);

  const affectedServicesForNode = useMemo(() => {
    if (!selectedNodeId) return [];
    return financialServices.filter(s => s.depends_on.includes(selectedNodeId));
  }, [selectedNodeId, financialServices]);

  // ------------------------------------------------------------------
  // 대시보드 수치
  // ------------------------------------------------------------------

  const suspectedCount = twinNodes.filter(n => n.status === 'suspected').length;
  const potentialCount = twinNodes.filter(n => n.status === 'potentially_affected').length;
  const affectedServiceCount = useMemo(() => {
    const affectedNodes = new Set(
      twinNodes.filter(n => ['suspected', 'potentially_affected', 'isolated'].includes(n.status)).map(n => n.node_id)
    );
    return financialServices.filter(s => s.depends_on.some(n => affectedNodes.has(n))).length;
  }, [twinNodes, financialServices]);

  // ------------------------------------------------------------------
  // 렌더
  // ------------------------------------------------------------------

  if (loading) return (
    <div style={{ background: THEME.bg, color: THEME.textPrimary, minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
      디지털 트윈 로딩 중…
    </div>
  );

  return (
    <div style={{ background: THEME.bg, color: THEME.textPrimary, minHeight: '100vh', fontFamily: 'Inter, system-ui, sans-serif' }}>

      {/* ── 상단: 대시보드 수치 ── */}
      <div style={{ padding: '16px 24px', borderBottom: `1px solid ${THEME.border}`, display: 'flex', alignItems: 'center', gap: 32, flexWrap: 'wrap' }}>
        <div style={{ fontSize: 18, fontWeight: 700, color: THEME.textPrimary }}>
          FinTwin AI <span style={{ fontSize: 13, color: THEME.textSecondary, fontWeight: 400 }}>디지털 트윈</span>
          {' '}
          <span style={{ fontSize: 12, color: THEME.textSecondary, background: THEME.border, padding: '2px 8px' }}>
            모의 시나리오 전용 — 실제 인벤토리와 별개
          </span>
        </div>
        <MetricBox label="현재 거래 요청량" value={`${demandTpm.toLocaleString()} TPM`} />
        <MetricBox label="침해 의심 서버" value={String(suspectedCount)} color={suspectedCount > 0 ? THEME.danger : THEME.success} />
        <MetricBox label="잠재 영향 서버" value={String(potentialCount)} color={potentialCount > 0 ? THEME.warning : THEME.textPrimary} />
        <MetricBox label="영향 금융 업무" value={String(affectedServiceCount)} color={affectedServiceCount > 0 ? THEME.warning : THEME.textPrimary} />
        <div style={{ marginLeft: 'auto', display: 'flex', gap: 8 }}>
          <button onClick={handleReset} style={btnStyle(THEME.border, THEME.textSecondary)}>초기화</button>
        </div>
      </div>

      {error && (
        <div style={{ background: THEME.danger + '22', color: THEME.danger, padding: '8px 24px', fontSize: 13 }}>
          오류: {error}
        </div>
      )}

      {/* ── 중앙: 그래프 + 컨트롤 ── */}
      <div style={{ display: 'flex', gap: 0 }}>
        {/* 그래프 영역 */}
        <div style={{ flex: 1, height: 520, position: 'relative' }}>
          <ReactFlow
            nodes={rfNodes}
            edges={rfEdges}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            nodeTypes={nodeTypes}
            onNodeClick={(_event: React.MouseEvent, node: Node) => setSelectedNodeId(node.id)}
            fitView
            style={{ background: THEME.bg }}
          >
            <Background color={THEME.border} gap={24} />
            <Controls style={{ background: THEME.surface, border: `1px solid ${THEME.border}` }} />
            <MiniMap nodeColor={(n: Node) => NODE_STATUS_COLOR[(n.data as TwinNode)?.status] ?? '#6b7280'} style={{ background: THEME.surface }} position="bottom-right" />
          </ReactFlow>

          {/* 선택된 서버 패널 */}
          {selectedNode && (
            <NodeDetailPanel
              node={selectedNode}
              neighbors={selectedNeighbors}
              affectedServices={affectedServicesForNode}
              potentialImpact={[]}
              onClose={() => setSelectedNodeId(null)}
            />
          )}
        </div>

        {/* 우측 컨트롤 패널 */}
        <div style={{ width: 280, background: THEME.surface, borderLeft: `1px solid ${THEME.border}`, padding: 16, display: 'flex', flexDirection: 'column', gap: 16 }}>
          {/* 시나리오 선택 */}
          <div>
            <label style={{ fontSize: 12, color: THEME.textSecondary, display: 'block', marginBottom: 6 }}>모의 공격 시나리오</label>
            <select
              value={activeScenarioId}
              onChange={e => setActiveScenarioId(e.target.value)}
              style={{ width: '100%', background: THEME.bg, color: THEME.textPrimary, border: `1px solid ${THEME.border}`, borderRadius: 4, padding: '6px 8px', fontSize: 13 }}
            >
              {scenarios.map(s => (
                <option key={s.scenario_id} value={s.scenario_id}>{s.name}</option>
              ))}
            </select>
            {scenarios.find(s => s.scenario_id === activeScenarioId) && (
              <div style={{ fontSize: 11, color: THEME.textSecondary, marginTop: 4 }}>
                CVE: {scenarios.find(s => s.scenario_id === activeScenarioId)?.cve_id}
              </div>
            )}
          </div>

          {/* 거래량 조절 */}
          <div>
            <label style={{ fontSize: 12, color: THEME.textSecondary, display: 'block', marginBottom: 6 }}>
              거래 요청량 (TPM): {demandTpm.toLocaleString()}
            </label>
            <input
              type="range"
              min={1000}
              max={30000}
              step={1000}
              value={demandTpm}
              onChange={e => handleDemandChange(Number(e.target.value))}
              style={{ width: '100%' }}
            />
            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, color: THEME.textSecondary }}>
              <span>1,000</span><span>30,000</span>
            </div>
          </div>

          {/* 이벤트 발생 버튼 */}
          <button
            onClick={handleSimulateEvent}
            disabled={isSimulating}
            style={btnStyle(THEME.danger, '#fff', isSimulating)}
          >
            {isSimulating ? '시뮬레이션 중…' : '⚡ 모의 공격 이벤트 발생'}
          </button>

          {/* 범례 */}
          <div>
            <div style={{ fontSize: 12, color: THEME.textSecondary, marginBottom: 8 }}>서버 상태 범례</div>
            {Object.entries({ '정상': '#22c55e', '침해 의심': '#ef4444', '잠재 영향': '#f97316', '격리': '#6b7280', '대체': '#3b82f6' }).map(([label, color]) => (
              <div key={label} style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 4 }}>
                <span style={{ width: 10, height: 10, borderRadius: '50%', background: color, flexShrink: 0 }} />
                <span style={{ fontSize: 12, color: THEME.textSecondary }}>{label}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* ── 하단: 이벤트 타임라인 + What-if 비교 ── */}
      <div style={{ padding: '0 24px 24px' }}>
        {/* 이벤트 타임라인 */}
        <Section title="이벤트 타임라인">
          <EventTimeline events={events} />
        </Section>

        {/* What-if 대응 비교 */}
        {simResult && (
          <Section title="대응 후보 비교 (What-if 시뮬레이션)">
            <div style={{ fontSize: 12, color: THEME.textSecondary, marginBottom: 12 }}>
              대상 서버: <strong style={{ color: THEME.textPrimary }}>{simResult.target_node_id}</strong>
              &nbsp;|&nbsp;요청량: <strong style={{ color: THEME.textPrimary }}>{simResult.transaction_demand_tpm.toLocaleString()} TPM</strong>
              &nbsp;|&nbsp;<span style={{ color: THEME.warning }}>※ 모의 시뮬레이션 — 규칙 기반 분석 (GPT 미사용)</span>
            </div>
            <WhatIfComparison
              strategies={simResult.strategies}
              recommendedId={simResult.recommended_strategy}
              recommendationReason={simResult.recommendation_reason}
              limitations={simResult.limitations}
              assumptions={simResult.assumptions}
            />
          </Section>
        )}
      </div>
    </div>
  );
};

// ------------------------------------------------------------------
// 유틸리티 컴포넌트
// ------------------------------------------------------------------

const MetricBox: React.FC<{ label: string; value: string; color?: string }> = ({ label, value, color }) => (
  <div>
    <div style={{ fontSize: 11, color: THEME.textSecondary }}>{label}</div>
    <div style={{ fontSize: 20, fontWeight: 700, color: color ?? THEME.textPrimary }}>{value}</div>
  </div>
);

const Section: React.FC<{ title: string; children: React.ReactNode }> = ({ title, children }) => (
  <div style={{ marginTop: 24 }}>
    <div style={{ fontSize: 14, fontWeight: 700, color: THEME.textPrimary, marginBottom: 12, paddingBottom: 8, borderBottom: `1px solid ${THEME.border}` }}>
      {title}
    </div>
    {children}
  </div>
);

function btnStyle(bg: string, color: string, disabled = false): React.CSSProperties {
  return {
    background: disabled ? THEME.border : bg,
    color: disabled ? THEME.textSecondary : color,
    border: 'none',
    borderRadius: 4,
    padding: '8px 14px',
    fontSize: 13,
    fontWeight: 600,
    cursor: disabled ? 'not-allowed' : 'pointer',
    width: '100%',
  };
}

export default DigitalTwinPage;
