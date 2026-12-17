import { useState } from 'react'
import { getPriorities, listCves, listServers } from '@/api/client'

type AnalysisType = 'risk-summary' | 'kev-impact' | 'server-exposure'

interface AnalysisResult {
  type: AnalysisType
  title: string
  data: any
}

export default function AiAnalystPage() {
  const [result, setResult] = useState<AnalysisResult | null>(null)
  const [loading, setLoading] = useState(false)

  const run = async (type: AnalysisType) => {
    setLoading(true)
    setResult(null)
    try {
      if (type === 'risk-summary') {
        const [priorities, cveRes] = await Promise.all([
          getPriorities(10),
          listCves({ per_page: 100 }),
        ])
        const kev = priorities.filter((p: any) => p.kev).length
        const critical = priorities.filter((p: any) => p.cvss_score >= 9).length
        const high = priorities.filter((p: any) => p.cvss_score >= 7 && p.cvss_score < 9).length
        setResult({
          type,
          title: '전체 위험 요약',
          data: {
            total_cve: cveRes.total,
            top10: priorities,
            stats: { kev, critical, high, medium: 10 - kev - critical - high },
            insight: `현재 ${kev}개의 KEV 등재 CVE가 조치 대기 중이며, 그 중 ${critical}개는 CVSS 9.0 이상의 긴급 등급입니다. 즉시 패치 적용이 권장됩니다.`,
          },
        })
      } else if (type === 'kev-impact') {
        const [kevCves, servers] = await Promise.all([
          listCves({ per_page: 50, kev_only: true }),
          listServers(),
        ])
        const uniqServers = new Set(servers.map((s: any) => s.hostname)).size
        setResult({
          type,
          title: 'KEV 취약점 영향 분석',
          data: {
            kev_count: kevCves.total,
            server_count: uniqServers,
            cves: kevCves.items.slice(0, 10),
            insight: `CISA KEV에 등재된 ${kevCves.total}개 취약점이 ${uniqServers}대 서버 환경에 노출되어 있습니다. 실제 악용이 확인된 취약점이므로 최우선 처리가 필요합니다.`,
          },
        })
      } else if (type === 'server-exposure') {
        const servers = await listServers()
        const hostnameMap: Record<string, any[]> = {}
        for (const s of servers) {
          if (!hostnameMap[s.hostname]) hostnameMap[s.hostname] = []
          hostnameMap[s.hostname].push(s)
        }
        const riskServers = Object.entries(hostnameMap)
          .map(([hostname, pkgs]) => ({
            hostname,
            role: pkgs[0]?.role,
            pkgCount: pkgs.length,
            packages: pkgs.map((p: any) => p.package),
          }))
          .sort((a, b) => b.pkgCount - a.pkgCount)
        setResult({
          type,
          title: '서버 노출 면적 분석',
          data: {
            total_servers: riskServers.length,
            servers: riskServers,
            insight: `총 ${riskServers.length}대 서버 중 패키지 설치 수 기준 상위 서버를 분석합니다. 패키지가 많을수록 공격 표면이 넓습니다.`,
          },
        })
      }
    } catch {
      setResult({ type, title: '오류', data: { insight: '데이터를 불러오는 중 오류가 발생했습니다.' } })
    } finally {
      setLoading(false)
    }
  }

  return (
    <div style={{ padding: '28px 32px' }}>
      <div style={{ marginBottom: 24 }}>
        <h1 style={{ fontSize: 22, fontWeight: 700, color: '#f1f5f9', margin: 0 }}>AI Analyst</h1>
        <p style={{ fontSize: 13, color: '#64748b', marginTop: 4 }}>
          실제 DB 데이터 기반 보안 분석 — LLM 없이 즉시 실행
        </p>
      </div>

      {/* Action buttons */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 16, marginBottom: 28 }}>
        {[
          { type: 'risk-summary' as AnalysisType, icon: '📊', title: '전체 위험 요약', desc: 'Top 10 CVE 우선순위 및 위험 등급 분포 분석' },
          { type: 'kev-impact' as AnalysisType,   icon: '🔥', title: 'KEV 영향 분석',   desc: 'CISA KEV 등재 CVE와 인벤토리 교차 분석' },
          { type: 'server-exposure' as AnalysisType, icon: '🖥', title: '서버 노출 분석', desc: '서버별 공격 표면(설치 패키지) 면적 계산' },
        ].map(item => (
          <button
            key={item.type}
            onClick={() => run(item.type)}
            disabled={loading}
            style={{
              background: '#1a1f2e', border: '1px solid #2d3748', borderRadius: 10,
              padding: '20px 20px', textAlign: 'left', cursor: loading ? 'default' : 'pointer',
              transition: 'border-color 0.15s',
              opacity: loading ? 0.6 : 1,
            }}
            onMouseEnter={e => !loading && (e.currentTarget.style.borderColor = '#3b82f6')}
            onMouseLeave={e => (e.currentTarget.style.borderColor = '#2d3748')}
          >
            <div style={{ fontSize: 24, marginBottom: 10 }}>{item.icon}</div>
            <div style={{ fontSize: 14, fontWeight: 700, color: '#f1f5f9', marginBottom: 6 }}>{item.title}</div>
            <div style={{ fontSize: 12, color: '#64748b' }}>{item.desc}</div>
          </button>
        ))}
      </div>

      {loading && (
        <div style={{ textAlign: 'center', color: '#475569', fontSize: 13, padding: '32px 0' }}>
          데이터 분석 중…
        </div>
      )}

      {result && !loading && (
        <div style={{ background: '#1a1f2e', border: '1px solid #2d3748', borderRadius: 10, padding: '22px 24px' }}>
          <div style={{ fontSize: 16, fontWeight: 700, color: '#f1f5f9', marginBottom: 16 }}>
            📋 {result.title}
          </div>

          {/* AI insight box */}
          <div style={{
            background: '#0f172a', borderLeft: '3px solid #3b82f6',
            borderRadius: '0 8px 8px 0', padding: '14px 18px', marginBottom: 20,
          }}>
            <div style={{ fontSize: 11, color: '#3b82f6', marginBottom: 6, letterSpacing: 1 }}>📌 분석 인사이트</div>
            <div style={{ fontSize: 13, color: '#cbd5e1', lineHeight: 1.7 }}>{result.data.insight}</div>
          </div>

          {result.type === 'risk-summary' && (
            <>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 12, marginBottom: 20 }}>
                {[
                  { label: 'KEV 등재', value: result.data.stats.kev, color: '#ef4444' },
                  { label: 'CVSS ≥9 긴급', value: result.data.stats.critical, color: '#f59e0b' },
                  { label: 'CVSS 7~9 고위험', value: result.data.stats.high, color: '#3b82f6' },
                  { label: '전체 CVE', value: result.data.total_cve, color: '#94a3b8' },
                ].map(stat => (
                  <div key={stat.label} style={{ background: '#12161f', borderRadius: 8, padding: '12px 14px', textAlign: 'center' }}>
                    <div style={{ fontSize: 10, color: '#475569', marginBottom: 6 }}>{stat.label}</div>
                    <div style={{ fontSize: 24, fontWeight: 700, color: stat.color }}>{stat.value}</div>
                  </div>
                ))}
              </div>
              <div style={{ fontSize: 12, color: '#64748b', marginBottom: 10 }}>Top 10 우선순위 CVE</div>
              {result.data.top10?.slice(0, 5).map((p: any) => (
                <div key={p.cve_id} style={{ display: 'flex', justifyContent: 'space-between', padding: '7px 0', borderBottom: '1px solid #1e2535', fontSize: 13 }}>
                  <span style={{ color: '#93c5fd', fontWeight: 600 }}>{p.cve_id}</span>
                  <span style={{ color: '#94a3b8' }}>{p.sort_basis || (p.kev ? 'KEV 등재' : `CVSS ${p.cvss_score?.toFixed(1)}`)}</span>
                </div>
              ))}
            </>
          )}

          {result.type === 'kev-impact' && (
            <>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12, marginBottom: 20 }}>
                <div style={{ background: '#12161f', borderRadius: 8, padding: '12px 14px', textAlign: 'center' }}>
                  <div style={{ fontSize: 10, color: '#475569', marginBottom: 6 }}>KEV 취약점 수</div>
                  <div style={{ fontSize: 28, fontWeight: 700, color: '#ef4444' }}>{result.data.kev_count}</div>
                </div>
                <div style={{ background: '#12161f', borderRadius: 8, padding: '12px 14px', textAlign: 'center' }}>
                  <div style={{ fontSize: 10, color: '#475569', marginBottom: 6 }}>모니터링 서버</div>
                  <div style={{ fontSize: 28, fontWeight: 700, color: '#3b82f6' }}>{result.data.server_count}</div>
                </div>
              </div>
              <div style={{ fontSize: 12, color: '#64748b', marginBottom: 10 }}>KEV 취약점 목록</div>
              {result.data.cves?.map((c: any) => (
                <div key={c.cve_id} style={{ display: 'flex', justifyContent: 'space-between', padding: '7px 0', borderBottom: '1px solid #1e2535', fontSize: 13 }}>
                  <span style={{ color: '#fca5a5', fontWeight: 600 }}>{c.cve_id}</span>
                  <span style={{ color: '#64748b', fontSize: 11, maxWidth: '70%', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {c.description_en?.substring(0, 60) ?? '—'}
                  </span>
                </div>
              ))}
            </>
          )}

          {result.type === 'server-exposure' && (
            <>
              <div style={{ display: 'grid', gridTemplateColumns: '180px 80px 1fr', gap: 0, marginBottom: 8,
                fontSize: 11, color: '#475569', letterSpacing: 1, textTransform: 'uppercase' as const,
                padding: '8px 0', borderBottom: '1px solid #2d3748',
              }}>
                <span>호스트명</span><span>역할</span><span>패키지 목록</span>
              </div>
              {result.data.servers?.slice(0, 15).map((s: any) => (
                <div key={s.hostname} style={{ display: 'grid', gridTemplateColumns: '180px 80px 1fr', gap: 0, padding: '9px 0', borderBottom: '1px solid #1e2535', alignItems: 'center' }}>
                  <span style={{ color: '#93c5fd', fontSize: 12, fontWeight: 600 }}>{s.hostname}</span>
                  <span style={{ color: '#64748b', fontSize: 12 }}>{s.role}</span>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                    {s.packages.slice(0, 5).map((p: string) => (
                      <span key={p} style={{ background: '#12161f', border: '1px solid #2d3748', borderRadius: 4, padding: '1px 7px', fontSize: 11, color: '#94a3b8' }}>
                        {p}
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </>
          )}
        </div>
      )}
    </div>
  )
}
