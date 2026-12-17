// FinTwin AI — 디지털 트윈 API 클라이언트

import type {
  EventRecord,
  Scenario,
  SimulateEventResponse,
  SimulateRequest,
  SimulationResponse,
  TopologyResponse,
} from '../types';

const BASE = '/api/twin';

export async function fetchTopology(): Promise<TopologyResponse> {
  const res = await fetch(`${BASE}/topology`);
  if (!res.ok) throw new Error('토폴로지 로드 실패');
  return res.json();
}

export async function fetchEvents(): Promise<{ events: EventRecord[]; scenarios: Scenario[] }> {
  const res = await fetch(`${BASE}/events`);
  if (!res.ok) throw new Error('이벤트 로드 실패');
  return res.json();
}

export async function simulateEvent(scenarioId: string): Promise<SimulateEventResponse> {
  const res = await fetch(`${BASE}/events/simulate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ scenario_id: scenarioId }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail ?? '이벤트 시뮬레이션 실패');
  }
  return res.json();
}

export async function runSimulation(req: SimulateRequest): Promise<SimulationResponse> {
  const res = await fetch(`${BASE}/simulate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(req),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail ?? 'What-if 시뮬레이션 실패');
  }
  return res.json();
}

export async function resetTwin(): Promise<{ message: string }> {
  const res = await fetch(`${BASE}/reset`, { method: 'POST' });
  if (!res.ok) throw new Error('초기화 실패');
  return res.json();
}
