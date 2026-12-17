import { useEffect, useState, useCallback } from 'react'
import { useNavigate } from 'react-router-dom'
import { listCves } from '@/api/client'

const CVSS_COLOR = (s: number) => s >= 9 ? '#ef4444' : s >= 7 ? '#f59e0b' : s >= 4 ? '#3b82f6' : '#10b981'

export default function CveIntelligencePage() {
  const navigate = useNavigate()
  const [items, setItems] = useState<any[]>([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [loading, setLoading] = useState(false)
  const [search, setSearch] = useState('')
  const [debouncedSearch, setDebouncedSearch] = useState('')
  const [kevOnly, setKevOnly] = useState(false)
  const [minCvss, setMinCvss] = useState<number | undefined>(undefined)
  const perPage = 20

  // debounce search
  useEffect(() => {
    const t = setTimeout(() => setDebouncedSearch(search), 400)
    return () => clearTimeout(t)
  }, [search])

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await listCves({ page, per_page: perPage, kev_only: kevOnly, min_cvss: minCvss })
      setItems(res.items)
      setTotal(res.total)
    } catch {
      setItems([])
    } finally {
      setLoading(false)
    }
  }, [page, kevOnly, minCvss])

  useEffect(() => { load() }, [load])

  // client-side search filter on loaded items
  const filtered = debouncedSearch
    ? items.filter(i =>
        i.cve_id.toLowerCase().includes(debouncedSearch.toLowerCase()) ||
        (i.description_en || '').toLowerCase().includes(debouncedSearch.toLowerCase()) ||
        (i.affected_products || []).some((ap: any) =>
          (ap.product || '').toLowerCase().includes(debouncedSearch.toLowerCase())
        )
      )
    : items

  const totalPages = Math.ceil(total / perPage)

  return (
    <div style={{ padding: '28px 32px' }}>
      <div style={{ marginBottom: 24 }}>
        <h1 style={{ fontSize: 22, fontWeight: 700, color: '#f1f5f9', margin: 0 }}>CVE Intelligence</h1>
        <p style={{ fontSize: 13, color: '#64748b', marginTop: 4 }}>수집된 CVE 목록 — NVD + EPSS + KEV 연동</p>
      </div>

      {/* Filters */}
      <div style={{
        display: 'flex', gap: 12, marginBottom: 20, flexWrap: 'wrap',
        background: '#1a1f2e', border: '1px solid #2d3748', borderRadius: 10, padding: '14px 16px',
      }}>
        <input
          value={search}
          onChange={e => { setSearch(e.target.value); setPage(1) }}
          placeholder="CVE ID / 제품명 검색…"
          style={{
            flex: 1, minWidth: 200, padding: '8px 12px', borderRadius: 6,
            background: '#0f1117', border: '1px solid #2d3748', color: '#e2e8f0', fontSize: 13,
            outline: 'none',
          }}
        />
        <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer', color: '#94a3b8', fontSize: 13 }}>
          <input
            type="checkbox"
            checked={kevOnly}
            onChange={e => { setKevOnly(e.target.checked); setPage(1) }}
            style={{ accentColor: '#ef4444' }}
          />
          KEV만
        </label>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <span style={{ color: '#94a3b8', fontSize: 13 }}>최소 CVSS</span>
          <select
            value={minCvss ?? ''}
            onChange={e => { setMinCvss(e.target.value ? Number(e.target.value) : undefined); setPage(1) }}
            style={{
              padding: '6px 10px', borderRadius: 6, background: '#0f1117',
              border: '1px solid #2d3748', color: '#e2e8f0', fontSize: 13,
            }}
          >
            <option value="">전체</option>
            <option value="4">4.0+</option>
            <option value="7">7.0+</option>
            <option value="9">9.0+</option>
          </select>
        </div>
        <div style={{ color: '#475569', fontSize: 12, alignSelf: 'center' }}>총 {total}개</div>
      </div>

      {/* Table */}
      <div style={{ background: '#1a1f2e', border: '1px solid #2d3748', borderRadius: 10, overflow: 'hidden' }}>
        {/* Header */}
        <div style={{
          display: 'grid', gridTemplateColumns: '160px 1fr 80px 80px 60px 90px',
          padding: '10px 16px', borderBottom: '1px solid #2d3748',
          fontSize: 11, color: '#475569', letterSpacing: 1, textTransform: 'uppercase' as const,
          background: '#151921',
        }}>
          <span>CVE ID</span>
          <span>설명</span>
          <span>CVSS</span>
          <span>EPSS</span>
          <span>KEV</span>
          <span>발행일</span>
        </div>

        {loading ? (
          <div style={{ padding: '32px 16px', textAlign: 'center', color: '#475569', fontSize: 13 }}>불러오는 중…</div>
        ) : filtered.length === 0 ? (
          <div style={{ padding: '32px 16px', textAlign: 'center', color: '#475569', fontSize: 13 }}>검색 결과 없음</div>
        ) : (
          filtered.map((item: any, idx: number) => (
            <div
              key={item.cve_id}
              onClick={() => navigate(`/vuln/${item.cve_id}`)}
              style={{
                display: 'grid', gridTemplateColumns: '160px 1fr 80px 80px 60px 90px',
                padding: '11px 16px', cursor: 'pointer',
                borderBottom: '1px solid #1e2535',
                background: idx % 2 === 0 ? 'transparent' : 'rgba(255,255,255,0.01)',
                transition: 'background 0.1s',
              }}
              onMouseEnter={e => (e.currentTarget.style.background = 'rgba(59,130,246,0.07)')}
              onMouseLeave={e => (e.currentTarget.style.background = idx % 2 === 0 ? 'transparent' : 'rgba(255,255,255,0.01)')}
            >
              <span style={{ color: '#93c5fd', fontWeight: 600, fontSize: 13 }}>{item.cve_id}</span>
              <span style={{ color: '#94a3b8', fontSize: 12, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', paddingRight: 12 }}>
                {item.description_en ? item.description_en.substring(0, 100) : '—'}
              </span>
              <span style={{ fontWeight: 700, fontSize: 14, color: CVSS_COLOR(item.cvss_score || 0) }}>
                {item.cvss_score?.toFixed(1) ?? 'N/A'}
              </span>
              <span style={{ color: '#94a3b8', fontSize: 13 }}>
                {item.epss_score != null ? `${(item.epss_score * 100).toFixed(1)}%` : '—'}
              </span>
              <span>
                {item.kev
                  ? <span style={{ background: '#7f1d1d', color: '#fca5a5', fontSize: 10, padding: '2px 6px', borderRadius: 4, fontWeight: 600 }}>KEV</span>
                  : <span style={{ color: '#334155', fontSize: 12 }}>—</span>
                }
              </span>
              <span style={{ color: '#475569', fontSize: 11 }}>
                {item.published_at ? item.published_at.substring(0, 10) : '—'}
              </span>
            </div>
          ))
        )}
      </div>

      {/* Pagination */}
      {totalPages > 1 && (
        <div style={{ display: 'flex', gap: 8, marginTop: 16, justifyContent: 'center' }}>
          <button
            disabled={page <= 1}
            onClick={() => setPage(p => p - 1)}
            style={{ padding: '6px 14px', borderRadius: 6, background: '#1a1f2e', border: '1px solid #2d3748', color: page <= 1 ? '#334155' : '#94a3b8', cursor: page <= 1 ? 'default' : 'pointer', fontSize: 12 }}
          >← 이전</button>
          <span style={{ padding: '6px 14px', color: '#64748b', fontSize: 12, alignSelf: 'center' }}>
            {page} / {totalPages}
          </span>
          <button
            disabled={page >= totalPages}
            onClick={() => setPage(p => p + 1)}
            style={{ padding: '6px 14px', borderRadius: 6, background: '#1a1f2e', border: '1px solid #2d3748', color: page >= totalPages ? '#334155' : '#94a3b8', cursor: page >= totalPages ? 'default' : 'pointer', fontSize: 12 }}
          >다음 →</button>
        </div>
      )}
    </div>
  )
}
