import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { getPatchSummary, listCves } from '@/api/client'

function ProgressBar({ patched, open, wontfix }: { patched: number; open: number; wontfix: number }) {
  const total = patched + open + wontfix || 1
  return (
    <div style={{ display: 'flex', height: 6, borderRadius: 3, overflow: 'hidden', background: '#12161f', width: 120 }}>
      <div style={{ width: `${(patched / total) * 100}%`, background: '#10b981' }} />
      <div style={{ width: `${(open / total) * 100}%`, background: '#6366f1' }} />
      <div style={{ width: `${(wontfix / total) * 100}%`, background: '#78716c' }} />
    </div>
  )
}

export default function PatchPage() {
  const navigate = useNavigate()
  const [summary, setSummary] = useState<any[]>([])
  const [cveMap, setCveMap] = useState<Record<string, any>>({})
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    setLoading(true)
    Promise.allSettled([
      getPatchSummary().then(setSummary),
      listCves({ per_page: 100 }).then(r => {
        const m: Record<string, any> = {}
        for (const c of r.items) m[c.cve_id] = c
        setCveMap(m)
      }),
    ]).finally(() => setLoading(false))
  }, [])

  const totalPatched = summary.reduce((s, r) => s + (r.patched || 0), 0)
  const totalOpen = summary.reduce((s, r) => s + (r.open || 0), 0)
  const totalWontfix = summary.reduce((s, r) => s + (r.wontfix || 0), 0)
  const total = totalPatched + totalOpen + totalWontfix

  return (
    <div style={{ padding: '28px 32px' }}>
      <div style={{ marginBottom: 24 }}>
        <h1 style={{ fontSize: 22, fontWeight: 700, color: '#f1f5f9', margin: 0 }}>Patch Management</h1>
        <p style={{ fontSize: 13, color: '#64748b', marginTop: 4 }}>서버별 패치 현황 — Vulnerabilities 페이지에서 조치 상태 업데이트</p>
      </div>

      {/* Stats */}
      {!loading && total > 0 && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 16, marginBottom: 24 }}>
          {[
            { label: '전체 조치 항목', value: total, color: '#94a3b8' },
            { label: '패치 완료', value: totalPatched, color: '#10b981' },
            { label: '미조치', value: totalOpen, color: '#a5b4fc' },
            { label: '조치 안함', value: totalWontfix, color: '#a8a29e' },
          ].map(stat => (
            <div key={stat.label} style={{
              background: '#1a1f2e', border: '1px solid #2d3748', borderRadius: 10,
              padding: '16px 20px',
            }}>
              <div style={{ fontSize: 11, color: '#64748b', letterSpacing: 1, textTransform: 'uppercase' as const, marginBottom: 8 }}>{stat.label}</div>
              <div style={{ fontSize: 28, fontWeight: 700, color: stat.color }}>{stat.value}</div>
            </div>
          ))}
        </div>
      )}

      {/* Table */}
      <div style={{ background: '#1a1f2e', border: '1px solid #2d3748', borderRadius: 10, overflow: 'hidden' }}>
        <div style={{
          display: 'grid', gridTemplateColumns: '160px 60px 90px 90px 90px 120px',
          padding: '10px 16px', background: '#151921',
          fontSize: 11, color: '#475569', letterSpacing: 1, textTransform: 'uppercase' as const,
          borderBottom: '1px solid #2d3748',
        }}>
          <span>CVE ID</span><span>CVSS</span><span>패치완료</span><span>미조치</span><span>조치안함</span><span>비율</span>
        </div>

        {loading ? (
          <div style={{ padding: 24, textAlign: 'center', color: '#475569', fontSize: 13 }}>불러오는 중…</div>
        ) : summary.length === 0 ? (
          <div style={{ padding: '32px 24px', textAlign: 'center' }}>
            <div style={{ color: '#475569', fontSize: 13 }}>패치 현황 데이터 없음</div>
            <div style={{ color: '#334155', fontSize: 12, marginTop: 8 }}>
              Vulnerabilities 페이지에서 서버별 패치 상태를 설정하면 여기에 표시됩니다.
            </div>
            <button
              onClick={() => navigate('/vuln')}
              style={{ marginTop: 16, padding: '8px 20px', borderRadius: 7, background: '#1d4ed8', color: '#fff', border: 'none', fontSize: 13, cursor: 'pointer' }}
            >
              Vulnerabilities 페이지로 이동 →
            </button>
          </div>
        ) : (
          summary.map((row: any, idx: number) => {
            const cve = cveMap[row.cve_id]
            return (
              <div
                key={row.cve_id}
                onClick={() => navigate(`/vuln/${row.cve_id}`)}
                style={{
                  display: 'grid', gridTemplateColumns: '160px 60px 90px 90px 90px 120px',
                  padding: '11px 16px', cursor: 'pointer',
                  borderBottom: '1px solid #1e2535',
                  background: idx % 2 === 0 ? 'transparent' : 'rgba(255,255,255,0.01)',
                  alignItems: 'center',
                }}
                onMouseEnter={e => (e.currentTarget.style.background = 'rgba(59,130,246,0.07)')}
                onMouseLeave={e => (e.currentTarget.style.background = idx % 2 === 0 ? 'transparent' : 'rgba(255,255,255,0.01)')}
              >
                <span style={{ color: '#93c5fd', fontWeight: 600, fontSize: 13 }}>
                  {row.cve_id}
                  {cve?.kev ? <span style={{ marginLeft: 6, background: '#7f1d1d', color: '#fca5a5', fontSize: 10, padding: '1px 5px', borderRadius: 3 }}>KEV</span> : null}
                </span>
                <span style={{ fontSize: 13, fontWeight: 700, color: (cve?.cvss_score || 0) >= 9 ? '#ef4444' : '#f59e0b' }}>
                  {cve?.cvss_score?.toFixed(1) ?? '—'}
                </span>
                <span style={{ color: '#6ee7b7', fontSize: 13 }}>{row.patched || 0}</span>
                <span style={{ color: '#a5b4fc', fontSize: 13 }}>{row.open || 0}</span>
                <span style={{ color: '#a8a29e', fontSize: 13 }}>{row.wontfix || 0}</span>
                <ProgressBar patched={row.patched || 0} open={row.open || 0} wontfix={row.wontfix || 0} />
              </div>
            )
          })
        )}
      </div>
    </div>
  )
}
