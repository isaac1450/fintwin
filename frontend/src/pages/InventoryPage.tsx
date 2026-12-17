import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { listServers, getServerCves } from '@/api/client'

const ROLE_COLOR: Record<string, string> = {
  web: '#3b82f6', api: '#8b5cf6', auth: '#ef4444', db: '#f59e0b',
  payment: '#10b981', mobile: '#06b6d4', 'internet-banking': '#f97316',
  card: '#ec4899', dr: '#6b7280', backup: '#78716c', siem: '#7c3aed', waf: '#0891b2',
}

function RoleBadge({ role }: { role: string }) {
  const color = ROLE_COLOR[role] || '#475569'
  return (
    <span style={{
      background: color + '22', color, fontSize: 11, fontWeight: 600,
      padding: '2px 8px', borderRadius: 4, letterSpacing: 0.5,
    }}>
      {role}
    </span>
  )
}

type ServerRow = { hostname: string; role: string; os: string; package: string; version: string }

function groupByHostname(rows: ServerRow[]) {
  const map = new Map<string, ServerRow[]>()
  for (const r of rows) {
    if (!map.has(r.hostname)) map.set(r.hostname, [])
    map.get(r.hostname)!.push(r)
  }
  return map
}

export default function InventoryPage() {
  const navigate = useNavigate()
  const [rows, setRows] = useState<ServerRow[]>([])
  const [loading, setLoading] = useState(true)
  const [search, setSearch] = useState('')
  const [selectedHost, setSelectedHost] = useState<string | null>(null)
  const [hostCves, setHostCves] = useState<any[]>([])
  const [cveLoading, setCveLoading] = useState(false)
  const [filterRole, setFilterRole] = useState('')

  useEffect(() => {
    setLoading(true)
    listServers()
      .then(setRows)
      .catch(() => setRows([]))
      .finally(() => setLoading(false))
  }, [])

  const servers = groupByHostname(rows)
  const roles = Array.from(new Set(rows.map(r => r.role).filter(Boolean))).sort()

  const filtered = Array.from(servers.entries()).filter(([hostname, pkgs]) => {
    const role = pkgs[0]?.role || ''
    const matchSearch = !search ||
      hostname.toLowerCase().includes(search.toLowerCase()) ||
      role.toLowerCase().includes(search.toLowerCase()) ||
      pkgs.some(p => p.package.toLowerCase().includes(search.toLowerCase()))
    const matchRole = !filterRole || role === filterRole
    return matchSearch && matchRole
  })

  const selectHost = async (hostname: string) => {
    setSelectedHost(hostname)
    setCveLoading(true)
    setHostCves([])
    try {
      const cves = await getServerCves(hostname)
      setHostCves(cves)
    } catch {
      setHostCves([])
    } finally {
      setCveLoading(false)
    }
  }

  return (
    <div style={{ display: 'flex', height: '100vh', overflow: 'hidden' }}>
      {/* Server list */}
      <div style={{ flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>
        <div style={{ padding: '28px 32px 0' }}>
          <h1 style={{ fontSize: 22, fontWeight: 700, color: '#f1f5f9', margin: 0 }}>Asset Inventory</h1>
          <p style={{ fontSize: 13, color: '#64748b', marginTop: 4, marginBottom: 20 }}>
            서버 인벤토리 — 총 {servers.size}대
          </p>

          <div style={{ display: 'flex', gap: 12, marginBottom: 16 }}>
            <input
              value={search}
              onChange={e => setSearch(e.target.value)}
              placeholder="호스트명 / 역할 / 패키지 검색…"
              style={{
                flex: 1, padding: '8px 12px', borderRadius: 6,
                background: '#1a1f2e', border: '1px solid #2d3748', color: '#e2e8f0', fontSize: 13, outline: 'none',
              }}
            />
            <select
              value={filterRole}
              onChange={e => setFilterRole(e.target.value)}
              style={{
                padding: '8px 12px', borderRadius: 6,
                background: '#1a1f2e', border: '1px solid #2d3748', color: '#e2e8f0', fontSize: 13,
              }}
            >
              <option value="">모든 역할</option>
              {roles.map(r => <option key={r} value={r}>{r}</option>)}
            </select>
          </div>
        </div>

        <div style={{ flex: 1, overflowY: 'auto', padding: '0 32px 28px' }}>
          <div style={{ background: '#1a1f2e', border: '1px solid #2d3748', borderRadius: 10, overflow: 'hidden' }}>
            {/* Table header */}
            <div style={{
              display: 'grid', gridTemplateColumns: '180px 100px 160px 1fr',
              padding: '10px 16px', background: '#151921',
              fontSize: 11, color: '#475569', letterSpacing: 1, textTransform: 'uppercase' as const,
              borderBottom: '1px solid #2d3748',
            }}>
              <span>호스트명</span><span>역할</span><span>OS</span><span>패키지 (설치 버전)</span>
            </div>

            {loading ? (
              <div style={{ padding: 24, textAlign: 'center', color: '#475569', fontSize: 13 }}>불러오는 중…</div>
            ) : filtered.length === 0 ? (
              <div style={{ padding: 24, textAlign: 'center', color: '#475569', fontSize: 13 }}>검색 결과 없음</div>
            ) : (
              filtered.map(([hostname, pkgs], idx) => (
                <div
                  key={hostname}
                  onClick={() => selectHost(hostname)}
                  style={{
                    display: 'grid', gridTemplateColumns: '180px 100px 160px 1fr',
                    padding: '12px 16px', cursor: 'pointer',
                    borderBottom: '1px solid #1e2535',
                    background: selectedHost === hostname
                      ? 'rgba(59,130,246,0.12)'
                      : idx % 2 === 0 ? 'transparent' : 'rgba(255,255,255,0.01)',
                    borderLeft: selectedHost === hostname ? '2px solid #3b82f6' : '2px solid transparent',
                    transition: 'background 0.1s',
                  }}
                >
                  <span style={{ color: '#93c5fd', fontWeight: 600, fontSize: 13 }}>{hostname}</span>
                  <RoleBadge role={pkgs[0]?.role || '—'} />
                  <span style={{ color: '#64748b', fontSize: 12 }}>{pkgs[0]?.os || '—'}</span>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                    {pkgs.map(p => (
                      <span key={p.package} style={{
                        background: '#12161f', border: '1px solid #2d3748',
                        borderRadius: 4, padding: '1px 7px', fontSize: 11, color: '#94a3b8',
                      }}>
                        {p.package} <span style={{ color: '#475569' }}>{p.version}</span>
                      </span>
                    ))}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Detail panel */}
      {selectedHost && (
        <div style={{
          width: 360, flexShrink: 0,
          background: '#12161f', borderLeft: '1px solid #2d3748',
          display: 'flex', flexDirection: 'column', overflow: 'hidden',
        }}>
          <div style={{ padding: '20px 16px', borderBottom: '1px solid #2d3748' }}>
            <div style={{ fontSize: 14, fontWeight: 700, color: '#f1f5f9' }}>{selectedHost}</div>
            <div style={{ fontSize: 12, color: '#64748b', marginTop: 2 }}>서버 CVE 목록</div>
          </div>

          <div style={{ flex: 1, overflowY: 'auto', padding: '8px 0' }}>
            {cveLoading ? (
              <div style={{ padding: 24, textAlign: 'center', color: '#475569', fontSize: 13 }}>불러오는 중…</div>
            ) : hostCves.length === 0 ? (
              <div style={{ padding: 24, textAlign: 'center', color: '#475569', fontSize: 13 }}>
                매칭된 CVE 없음<br />
                <span style={{ fontSize: 11, color: '#334155' }}>서버 매칭 데이터 없음</span>
              </div>
            ) : (
              hostCves.map((c: any) => (
                <div
                  key={c.cve_id}
                  onClick={() => navigate(`/vuln/${c.cve_id}`)}
                  style={{
                    padding: '10px 16px', borderBottom: '1px solid #1e2535', cursor: 'pointer',
                    transition: 'background 0.1s',
                  }}
                  onMouseEnter={e => (e.currentTarget.style.background = 'rgba(59,130,246,0.07)')}
                  onMouseLeave={e => (e.currentTarget.style.background = 'transparent')}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ color: '#93c5fd', fontSize: 12, fontWeight: 600 }}>{c.cve_id}</span>
                    <span style={{ fontSize: 13, fontWeight: 700, color: c.cvss_score >= 9 ? '#ef4444' : c.cvss_score >= 7 ? '#f59e0b' : '#94a3b8' }}>
                      {c.cvss_score?.toFixed(1) ?? '—'}
                    </span>
                  </div>
                  <div style={{ fontSize: 11, color: '#475569', marginTop: 3 }}>
                    {c.match_status === 'potentially_affected'
                      ? <span style={{ color: '#fca5a5' }}>잠재 영향</span>
                      : c.match_status === 'needs_review'
                      ? <span style={{ color: '#fcd34d' }}>검토 필요</span>
                      : <span style={{ color: '#6ee7b7' }}>미영향</span>
                    }
                    {c.kev ? <span style={{ marginLeft: 6, color: '#fca5a5' }}>• KEV</span> : null}
                  </div>
                  {c.description_en && (
                    <div style={{ fontSize: 11, color: '#334155', marginTop: 4, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {c.description_en.substring(0, 70)}…
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  )
}
