import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { getPriorities, listServers, listCves, getRecentEvents } from '@/api/client'

const S = {
  page: { padding: '28px 32px' } as React.CSSProperties,
  header: { marginBottom: 28 } as React.CSSProperties,
  title: { fontSize: 22, fontWeight: 700, color: '#f1f5f9', margin: 0 } as React.CSSProperties,
  subtitle: { fontSize: 13, color: '#64748b', marginTop: 4 } as React.CSSProperties,
  statsRow: { display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 16, marginBottom: 28 } as React.CSSProperties,
  statCard: {
    background: '#1a1f2e', border: '1px solid #2d3748', borderRadius: 10,
    padding: '18px 20px',
  } as React.CSSProperties,
  statLabel: { fontSize: 11, color: '#64748b', letterSpacing: 1, textTransform: 'uppercase' as const, marginBottom: 8 },
  statValue: { fontSize: 32, fontWeight: 700, color: '#f1f5f9', lineHeight: 1 },
  statSub: { fontSize: 12, color: '#475569', marginTop: 6 },
  section: { marginBottom: 28 } as React.CSSProperties,
  sectionTitle: { fontSize: 15, fontWeight: 600, color: '#94a3b8', marginBottom: 14 } as React.CSSProperties,
  grid2: { display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 20 } as React.CSSProperties,
  card: { background: '#1a1f2e', border: '1px solid #2d3748', borderRadius: 10, padding: '18px 20px' } as React.CSSProperties,
  cveRow: {
    display: 'flex', alignItems: 'flex-start', gap: 12,
    padding: '12px 0', borderBottom: '1px solid #1e2535', cursor: 'pointer',
  } as React.CSSProperties,
  badge: (type: string): React.CSSProperties => ({
    display: 'inline-block', padding: '2px 8px', borderRadius: 4, fontSize: 11, fontWeight: 600,
    background: type === 'KEV' ? '#7f1d1d' : type === 'HIGH_EPSS' ? '#451a03' : '#1e1b4b',
    color: type === 'KEV' ? '#fca5a5' : type === 'HIGH_EPSS' ? '#fcd34d' : '#a5b4fc',
  }),
  eventDot: (type: string): React.CSSProperties => ({
    width: 8, height: 8, borderRadius: '50%', marginTop: 5, flexShrink: 0,
    background: type === 'critical' ? '#ef4444' : type === 'warning' ? '#f59e0b' : '#3b82f6',
  }),
}

function StatCard({ label, value, sub, accent }: { label: string; value: string | number; sub?: string; accent?: string }) {
  return (
    <div style={{ ...S.statCard, borderTop: `3px solid ${accent || '#3b82f6'}` }}>
      <div style={S.statLabel}>{label}</div>
      <div style={{ ...S.statValue, color: accent || '#f1f5f9' }}>{value}</div>
      {sub && <div style={S.statSub}>{sub}</div>}
    </div>
  )
}

export default function OverviewPage() {
  const navigate = useNavigate()
  const [priorities, setPriorities] = useState<any[]>([])
  const [serverCount, setServerCount] = useState(0)
  const [cveTotal, setCveTotal] = useState(0)
  const [kevCount, setKevCount] = useState(0)
  const [events, setEvents] = useState<any[]>([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    setLoading(true)
    Promise.allSettled([
      getPriorities(5).then(setPriorities),
      listServers().then(s => {
        const uniq = new Set(s.map((r: any) => r.hostname))
        setServerCount(uniq.size)
      }),
      listCves({ per_page: 1 }).then(r => setCveTotal(r.total)),
      listCves({ per_page: 100, kev_only: true }).then(r => setKevCount(r.total)),
      getRecentEvents(10).then(r => setEvents(r.events)),
    ]).finally(() => setLoading(false))
  }, [])

  const criticalCount = priorities.filter((p: any) => p.cvss_score >= 9.0).length

  return (
    <div style={S.page}>
      <div style={S.header}>
        <h1 style={S.title}>Security Overview</h1>
        <p style={S.subtitle}>금융 인프라 보안 현황 — 실시간 모니터링</p>
      </div>

      {/* Stats */}
      <div style={S.statsRow}>
        <StatCard label="모니터링 서버" value={loading ? '—' : serverCount} sub="전체 인벤토리" accent="#3b82f6" />
        <StatCard label="미조치 CVE" value={loading ? '—' : cveTotal} sub="DB 수집 총계" accent="#f59e0b" />
        <StatCard label="KEV 등재 CVE" value={loading ? '—' : kevCount} sub="CISA KEV 목록" accent="#ef4444" />
        <StatCard label="CVSS ≥9 긴급" value={loading ? '—' : criticalCount} sub="우선 조치 필요" accent="#7c5cd8" />
      </div>

      <div style={S.grid2}>
        {/* Top Priority CVEs */}
        <div style={S.card}>
          <div style={{ ...S.sectionTitle, marginBottom: 8 }}>⚠ 조치 우선순위 Top 5</div>
          {loading ? (
            <div style={{ color: '#475569', fontSize: 13 }}>불러오는 중…</div>
          ) : priorities.length === 0 ? (
            <div style={{ color: '#475569', fontSize: 13 }}>데이터 없음</div>
          ) : (
            priorities.map((p: any) => (
              <div
                key={p.cve_id}
                style={S.cveRow}
                onClick={() => navigate(`/vuln/${p.cve_id}`)}
              >
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 4 }}>
                    <span style={{ color: '#93c5fd', fontSize: 13, fontWeight: 600 }}>{p.cve_id}</span>
                    {p.kev && <span style={S.badge('KEV')}>KEV</span>}
                    {!p.kev && p.epss_score > 0.1 && <span style={S.badge('HIGH_EPSS')}>고위험</span>}
                  </div>
                  <div style={{ fontSize: 12, color: '#64748b', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {p.description_en ? p.description_en.substring(0, 80) + '…' : 'CVE 상세 정보 없음'}
                  </div>
                </div>
                <div style={{ textAlign: 'right', flexShrink: 0 }}>
                  <div style={{ fontSize: 18, fontWeight: 700, color: p.cvss_score >= 9 ? '#ef4444' : p.cvss_score >= 7 ? '#f59e0b' : '#94a3b8' }}>
                    {p.cvss_score?.toFixed(1) ?? 'N/A'}
                  </div>
                  <div style={{ fontSize: 10, color: '#475569' }}>CVSS</div>
                </div>
              </div>
            ))
          )}
          <button
            onClick={() => navigate('/cve')}
            style={{
              marginTop: 12, width: '100%', padding: '8px', borderRadius: 6,
              background: 'transparent', border: '1px solid #2d3748',
              color: '#3b82f6', fontSize: 12, cursor: 'pointer',
            }}
          >전체 CVE 보기 →</button>
        </div>

        {/* Recent Events */}
        <div style={S.card}>
          <div style={{ ...S.sectionTitle, marginBottom: 8 }}>
            🔔 최근 보안 이벤트
            <span style={{ fontSize: 10, color: '#475569', marginLeft: 8 }}>시뮬레이션</span>
          </div>
          {loading ? (
            <div style={{ color: '#475569', fontSize: 13 }}>불러오는 중…</div>
          ) : events.length === 0 ? (
            <div style={{ color: '#475569', fontSize: 13 }}>이벤트 없음</div>
          ) : (
            events.slice(0, 8).map((ev: any) => (
              <div key={ev.id} style={{ display: 'flex', gap: 10, padding: '8px 0', borderBottom: '1px solid #1e2535' }}>
                <div style={S.eventDot(ev.type)} />
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ fontSize: 12, fontWeight: 600, color: '#cbd5e1' }}>{ev.action}</div>
                  <div style={{ fontSize: 11, color: '#64748b', marginTop: 2, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {ev.detail}
                  </div>
                  <div style={{ fontSize: 10, color: '#334155', marginTop: 2 }}>{ev.timestamp.replace('T', ' ').replace('Z', ' UTC')}</div>
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  )
}
