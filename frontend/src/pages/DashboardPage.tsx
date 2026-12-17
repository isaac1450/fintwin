import { useEffect, useState, useCallback } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import axios from 'axios'
import { getTop10, getNvdLatest } from '@/api/client'
import type { TopCveItem, NvdCveItem } from '@/types'
import styles from './DashboardPage.module.css'

interface Stats {
  kev: number
  highEpss: number
  servers: number
  affected: number
}

function fmtDate(iso: string | null): string {
  if (!iso) return '-'
  return new Date(iso).toLocaleDateString('ko-KR', { month: 'short', day: 'numeric' })
}

function truncate(text: string | null, len: number): string {
  if (!text) return ''
  return text.length > len ? text.slice(0, len) + '…' : text
}

export default function DashboardPage() {
  const navigate = useNavigate()
  const [top5, setTop5] = useState<TopCveItem[]>([])
  const [latest, setLatest] = useState<NvdCveItem[]>([])
  const [stats, setStats] = useState<Stats | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [lastUpdated, setLastUpdated] = useState<string>('')

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [top10Res, latestRes, serversRes, prioritiesRes] = await Promise.all([
        getTop10(5),
        getNvdLatest(7),
        axios.get('/api/servers'),
        axios.get('/api/priorities?limit=50'),
      ])
      setTop5(top10Res.top10)
      setLatest(latestRes.cves.slice(0, 8))
      setLastUpdated(new Date().toLocaleTimeString('ko-KR'))
      const priorities: any[] = prioritiesRes.data
      const serverSet = Array.isArray(serversRes.data)
        ? new Set(serversRes.data.map((s: any) => s.hostname))
        : new Set()
      setStats({
        kev: priorities.filter((p: any) => p.kev).length,
        highEpss: priorities.filter((p: any) => p.epss_score != null && p.epss_score > 0.5).length,
        servers: serverSet.size,
        affected: priorities.reduce((sum: number, p: any) => sum + (p.affected_server_count ?? 0), 0),
      })
    } catch (e: any) {
      setError(e?.response?.data?.detail ?? '데이터를 불러올 수 없습니다.')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { load() }, [load])

  if (loading) return (
    <div className={styles.skeleton}>
      <div className={styles.skHero} />
      <div className={styles.skMetrics} />
      <div className={styles.skBody} />
    </div>
  )
  if (error) return (
    <div className={styles.errorState}>
      {error}
      <button onClick={load} className={styles.retryBtn}>다시 시도</button>
    </div>
  )

  const heroItem = top5[0] ?? null

  return (
    <main>
      {/* 히어로 */}
      <section className={styles.hero}>
        <div className={styles.heroInner}>
          <div className={styles.heroLeft}>
            <p className={styles.heroEyebrow}>오늘 가장 급한 CVE</p>
            {heroItem ? (
              <>
                <p className={styles.heroId}>{heroItem.cve_id}</p>
                {heroItem.kev && <span className={styles.kevBadge}>실제 공격 중</span>}
                <h1 className={styles.heroTitle}>
                  {heroItem.summary_ko
                    ? truncate(heroItem.summary_ko, 60)
                    : truncate(heroItem.summary_en, 60)}
                </h1>
                <p className={styles.heroMeta}>
                  CVSS {heroItem.cvss?.toFixed(1) ?? '-'} &nbsp;·&nbsp;
                  EPSS {heroItem.epss != null ? (heroItem.epss * 100).toFixed(0) + '%' : '-'} &nbsp;·&nbsp;
                  {lastUpdated} 갱신
                </p>
              </>
            ) : (
              <h1 className={styles.heroTitle}>수집된 CVE가 없습니다</h1>
            )}
          </div>
          <div className={styles.heroRight}>
            {heroItem && (
              <>
                <p className={styles.heroDesc}>
                  {heroItem.summary_ko
                    ? heroItem.summary_ko
                    : truncate(heroItem.summary_en, 120)}
                </p>
                <div className={styles.heroBtns}>
                  <button className={styles.primaryBtn} onClick={() => navigate(`/cve/${heroItem.cve_id}?playbook=1`)}>
                    패치 플레이북 만들기
                  </button>
                  <Link to={`/cve/${heroItem.cve_id}`} className={styles.secondaryBtn}>
                    상세 보기
                  </Link>
                </div>
                <a href={`https://nvd.nist.gov/vuln/detail/${heroItem.cve_id}`} target="_blank" rel="noopener noreferrer" className={styles.nvdLink}>
                  NVD 원문 보기
                </a>
              </>
            )}
          </div>
        </div>
      </section>

      {/* 핵심 수치 */}
      <div className={styles.metricsWrap}>
        <div className={styles.metricsInner}>
          <MetricCell label="KEV 등재" value={stats?.kev ?? '-'} danger={!!stats && stats.kev > 0} note="실제 악용 확인" />
          <MetricCell label="잠재 영향 서버" value={stats?.affected ?? '-'} note="인벤토리 기준" />
          <MetricCell label="EPSS 50% 이상" value={stats?.highEpss ?? '-'} note="30일 내 악용 가능성" />
          <MetricCell label="모니터링 서버" value={stats?.servers ?? '-'} note="등록된 인벤토리" />
        </div>
      </div>

      {/* 본문 2열 */}
      <div className={styles.bodyWrap}>
        <div className={styles.bodyInner}>
          {/* Top 5 */}
          <section className={styles.panel}>
            <div className={styles.panelHeader}>
              <span className={styles.panelTitle}>조치 우선순위 Top 5</span>
              <Link to="/top10" className={styles.panelLink}>전체 보기</Link>
            </div>
            {top5.length === 0
              ? <p className={styles.empty}>데이터 없음</p>
              : top5.map((item, idx) => (
                <Link key={item.cve_id} to={`/cve/${item.cve_id}`} className={styles.cveRow}>
                  <span className={styles.cveRank}>{String(idx + 1).padStart(2, '0')}</span>
                  <div className={styles.cveInfo}>
                    <span className={styles.cveId}>{item.cve_id}</span>
                    {item.kev && <span className={styles.kevChip}>KEV</span>}
                    <span className={styles.cveSummary}>
                      {item.summary_ko ? truncate(item.summary_ko, 50) : truncate(item.summary_en, 50)}
                    </span>
                  </div>
                  <div className={styles.cveScores}>
                    <span className={styles.score}>{item.cvss?.toFixed(1) ?? '-'}</span>
                    <span className={styles.scoreLabel}>CVSS</span>
                  </div>
                </Link>
              ))
            }
          </section>

          {/* 최신 CVE */}
          <section className={styles.panel}>
            <div className={styles.panelHeader}>
              <span className={styles.panelTitle}>최신 수집 CVE</span>
              <Link to="/search" className={styles.panelLink}>검색</Link>
            </div>
            {latest.length === 0
              ? <p className={styles.empty}>데이터 없음</p>
              : latest.map(item => (
                <Link key={item.cve_id} to={`/cve/${item.cve_id}`} className={styles.newRow}>
                  <span className={styles.newDate}>{fmtDate(item.published_date)}</span>
                  <div>
                    <span className={styles.newId}>{item.cve_id}</span>
                    <span className={styles.newSummary}>{truncate(item.summary_en, 60)}</span>
                  </div>
                </Link>
              ))
            }
          </section>
        </div>
      </div>
    </main>
  )
}

function MetricCell({ label, value, danger, note }: { label: string; value: number | string; danger?: boolean; note?: string }) {
  return (
    <div className={styles.metricCell}>
      <span className={styles.metricLabel}>{label}</span>
      <span className={`${styles.metricValue} ${danger ? styles.metricDanger : ''}`}>
        {typeof value === 'number' ? value.toLocaleString() : value}
      </span>
      {note && <span className={styles.metricNote}>{note}</span>}
    </div>
  )
}
