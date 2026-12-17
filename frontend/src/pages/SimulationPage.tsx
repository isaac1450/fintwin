import { useState } from 'react'
import axios from 'axios'

const NODES = [
  { id: 'web-01',    label: 'fin-web-01',    role: '웹 서버' },
  { id: 'apigw-01',  label: 'fin-apigw-01',  role: 'API Gateway' },
  { id: 'auth-01',   label: 'fin-auth-01',   role: '인증 서버' },
  { id: 'acct-01',   label: 'fin-acct-01',   role: '계좌 조회' },
  { id: 'tx-01',     label: 'fin-tx-01',     role: '거래 처리' },
  { id: 'pay-01',    label: 'fin-pay-01',    role: '결제 서버' },
  { id: 'db-01',     label: 'fin-db-01',     role: 'DB 서버' },
]

const SCENARIOS = [
  { id: 'SC-001', label: 'SC-001: 웹 서버 Log4Shell (web-01)', node: 'web-01', severity: 'critical' },
  { id: 'SC-002', label: 'SC-002: 인증 서버 OpenSSH RCE (auth-01)', node: 'auth-01', severity: 'high' },
  { id: 'SC-003', label: 'SC-003: 거래 서버 Spring RCE (tx-01)', node: 'tx-01', severity: 'high' },
  { id: 'SC-004', label: 'SC-004: API Gateway 침해 (apigw-01)', node: 'apigw-01', severity: 'critical' },
]

const RISK_COLOR = (s: number) => s >= 70 ? '#ef4444' : s >= 40 ? '#f59e0b' : '#10b981'

function StrategyCard({ s, recommended }: { s: any; recommended: boolean }) {
  const riskColor = RISK_COLOR(s.residual_risk_score)
  return (
    <div style={{
      background: '#1a1f2e',
      border: `1px solid ${recommended ? '#3b82f6' : '#2d3748'}`,
      borderRadius: 10, padding: '18px 20px',
      outline: recommended ? '1px solid #3b82f626' : 'none',
    }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 12 }}>
        <div>
          <div style={{ fontSize: 14, fontWeight: 700, color: '#f1f5f9' }}>{s.strategy_name}</div>
          {recommended && (
            <span style={{ background: '#1e3a8a', color: '#93c5fd', fontSize: 10, padding: '2px 8px', borderRadius: 4, marginTop: 4, display: 'inline-block' }}>
              ★ 권장 전략
            </span>
          )}
        </div>
        <div style={{ textAlign: 'right' }}>
          <div style={{ fontSize: 24, fontWeight: 700, color: riskColor }}>{s.residual_risk_score}</div>
          <div style={{ fontSize: 10, color: '#475569' }}>잔여 위험 점수</div>
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10, marginBottom: 14 }}>
        <div style={{ background: '#12161f', borderRadius: 7, padding: '10px 12px' }}>
          <div style={{ fontSize: 10, color: '#475569', letterSpacing: 1, marginBottom: 4 }}>거래 유지율</div>
          <div style={{ fontSize: 20, fontWeight: 700, color: s.transaction_retention_pct >= 80 ? '#10b981' : '#f59e0b' }}>
            {s.transaction_retention_pct}%
          </div>
        </div>
        <div style={{ background: '#12161f', borderRadius: 7, padding: '10px 12px' }}>
          <div style={{ fontSize: 10, color: '#475569', letterSpacing: 1, marginBottom: 4 }}>실행 가능 여부</div>
          <div style={{ fontSize: 14, fontWeight: 700, color: s.feasible ? '#10b981' : '#ef4444' }}>
            {s.feasible ? '✓ 실행 가능' : '✗ 불가'}
          </div>
        </div>
      </div>

      {s.warnings?.length > 0 && (
        <div style={{ marginBottom: 10 }}>
          {s.warnings.map((w: string, i: number) => (
            <div key={i} style={{ fontSize: 11, color: '#fcd34d', background: '#451a0320', borderRadius: 4, padding: '4px 8px', marginBottom: 4 }}>
              ⚠ {w}
            </div>
          ))}
        </div>
      )}

      {s.prerequisites?.length > 0 && (
        <div>
          <div style={{ fontSize: 11, color: '#475569', marginBottom: 4 }}>전제조건</div>
          {s.prerequisites.map((p: string, i: number) => (
            <div key={i} style={{ fontSize: 11, color: '#64748b' }}>• {p}</div>
          ))}
        </div>
      )}

      {s.affected_financial_services?.length > 0 && (
        <div style={{ marginTop: 10 }}>
          <div style={{ fontSize: 11, color: '#475569', marginBottom: 4 }}>영향 금융 서비스</div>
          {s.affected_financial_services.map((svc: any, i: number) => (
            <div key={i} style={{ fontSize: 11, color: '#fca5a5' }}>• {svc.name}</div>
          ))}
        </div>
      )}
    </div>
  )
}

export default function SimulationPage() {
  const [scenarioId, setScenarioId] = useState('SC-001')
  const [targetNode, setTargetNode] = useState('web-01')
  const [tpm, setTpm] = useState(12000)
  const [riskThreshold, setRiskThreshold] = useState(40)
  const [result, setResult] = useState<any>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const handleScenarioChange = (sid: string) => {
    setScenarioId(sid)
    const sc = SCENARIOS.find(s => s.id === sid)
    if (sc) setTargetNode(sc.node)
  }

  const runSim = async () => {
    setLoading(true)
    setError(null)
    setResult(null)
    try {
      const { data } = await axios.post('/api/twin/simulate', {
        scenario_id: scenarioId,
        target_node_id: targetNode,
        transaction_demand_tpm: tpm,
        risk_threshold: riskThreshold,
      })
      setResult(data)
    } catch (e: any) {
      setError(e?.response?.data?.detail ?? '시뮬레이션 실패')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div style={{ padding: '28px 32px' }}>
      <div style={{ marginBottom: 24 }}>
        <h1 style={{ fontSize: 22, fontWeight: 700, color: '#f1f5f9', margin: 0 }}>Response Simulation</h1>
        <p style={{ fontSize: 13, color: '#64748b', marginTop: 4 }}>What-if 시뮬레이션 — 대응 전략 3종 비교 (모의 데이터)</p>
      </div>

      {/* Config */}
      <div style={{ background: '#1a1f2e', border: '1px solid #2d3748', borderRadius: 10, padding: '20px 24px', marginBottom: 24 }}>
        <div style={{ fontSize: 14, fontWeight: 600, color: '#94a3b8', marginBottom: 16 }}>⚙ 시뮬레이션 설정</div>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: 16 }}>
          <div>
            <label style={{ fontSize: 12, color: '#64748b', display: 'block', marginBottom: 6 }}>공격 시나리오</label>
            <select
              value={scenarioId}
              onChange={e => handleScenarioChange(e.target.value)}
              style={{ width: '100%', padding: '8px 12px', borderRadius: 6, background: '#0f1117', border: '1px solid #2d3748', color: '#e2e8f0', fontSize: 13 }}
            >
              {SCENARIOS.map(s => <option key={s.id} value={s.id}>{s.label}</option>)}
            </select>
          </div>
          <div>
            <label style={{ fontSize: 12, color: '#64748b', display: 'block', marginBottom: 6 }}>대상 서버</label>
            <select
              value={targetNode}
              onChange={e => setTargetNode(e.target.value)}
              style={{ width: '100%', padding: '8px 12px', borderRadius: 6, background: '#0f1117', border: '1px solid #2d3748', color: '#e2e8f0', fontSize: 13 }}
            >
              {NODES.map(n => <option key={n.id} value={n.id}>{n.label} ({n.role})</option>)}
            </select>
          </div>
          <div>
            <label style={{ fontSize: 12, color: '#64748b', display: 'block', marginBottom: 6 }}>
              거래 요청량 (TPM): <span style={{ color: '#93c5fd' }}>{tpm.toLocaleString()}</span>
            </label>
            <input
              type="range" min={1000} max={30000} step={1000} value={tpm}
              onChange={e => setTpm(Number(e.target.value))}
              style={{ width: '100%', accentColor: '#3b82f6' }}
            />
          </div>
          <div>
            <label style={{ fontSize: 12, color: '#64748b', display: 'block', marginBottom: 6 }}>
              허용 위험 점수: <span style={{ color: RISK_COLOR(riskThreshold) }}>{riskThreshold}</span>
            </label>
            <input
              type="range" min={0} max={100} step={5} value={riskThreshold}
              onChange={e => setRiskThreshold(Number(e.target.value))}
              style={{ width: '100%', accentColor: '#f59e0b' }}
            />
          </div>
        </div>

        <button
          onClick={runSim}
          disabled={loading}
          style={{
            marginTop: 20, padding: '10px 28px', borderRadius: 7,
            background: loading ? '#1e3a5f' : '#1d4ed8',
            color: loading ? '#64748b' : '#fff',
            border: 'none', fontSize: 14, fontWeight: 600, cursor: loading ? 'default' : 'pointer',
            transition: 'background 0.2s',
          }}
        >
          {loading ? '시뮬레이션 중…' : '⚡ 시뮬레이션 실행'}
        </button>
      </div>

      {error && (
        <div style={{ background: '#7f1d1d', color: '#fca5a5', padding: '14px 18px', borderRadius: 8, fontSize: 13, marginBottom: 20 }}>
          {error}
        </div>
      )}

      {result && (
        <>
          {/* Recommendation */}
          <div style={{ background: '#0f172a', border: '1px solid #1e3a8a', borderRadius: 10, padding: '16px 20px', marginBottom: 20 }}>
            <div style={{ fontSize: 13, fontWeight: 700, color: '#93c5fd', marginBottom: 6 }}>
              ★ 권장 전략: {result.strategies?.find((s: any) => s.strategy_id === result.recommended_strategy)?.strategy_name ?? result.recommended_strategy}
            </div>
            <div style={{ fontSize: 12, color: '#64748b' }}>{result.recommendation_reason}</div>
            {result.assumptions?.length > 0 && (
              <div style={{ marginTop: 10, fontSize: 11, color: '#475569' }}>
                <div style={{ marginBottom: 4 }}>가정 사항:</div>
                {result.assumptions.map((a: string, i: number) => <div key={i}>• {a}</div>)}
              </div>
            )}
          </div>

          {/* Strategy cards */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 16 }}>
            {result.strategies?.map((s: any) => (
              <StrategyCard
                key={s.strategy_id}
                s={s}
                recommended={s.strategy_id === result.recommended_strategy}
              />
            ))}
          </div>

          <div style={{ marginTop: 16, fontSize: 11, color: '#334155' }}>
            ⚠ 모든 시뮬레이션 결과는 가상 데이터이며 실제 금융 의사결정에 사용할 수 없습니다.
          </div>
        </>
      )}
    </div>
  )
}
