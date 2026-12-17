import { useEffect, useState, useCallback } from 'react'
import { Link } from 'react-router-dom'
import axios from 'axios'
import { getTop10, getNvdLatest } from '@/api/client'
import type { TopCveItem, NvdCveItem } from '@/types'
import styles from './DashboardPage.module.css'

interface Stats {
  total: number
  kev: number
  highEpss: number   // EPSS > 0.5
  highCvss: number   // CVSS >= 9.0
  servers: number
  affected: number
}

function fmtDate(iso: string | null): string {
  if (!iso) return '-'
  return new Date(iso).toLocaleDateString('ko-KR', { month: 'short', day: 'numeric' })
}

export default function DashboardPage() {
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

      // 통계 계산
      const priorities: any[] = prioritiesRes.data
      setStats({
        total: latestRes.total,
        kev: priorities.filter((p: any) => p.kev).length,
        highEpss: priorities.filter((p: any) => p.epss_score != null && p.epss_score > 0.5).length,
        highCvss: priorities.filter((p: any) => p.cvss_score != null && p.cvss_score >= 9.0).length,
        servers: Array.isArray(serversRes.data)
          ? new Set(serversRes.data.map((s: any) => s.hostname)).size
          : 0,
        affected: priorities.reduce((sum: number, p: any) => sum + (p.affected_server_count ?? 0), 0),
      })
    } catch (e: any) {
      setError(e?.response?.data?.detail ?? '데이터를 불러올 수 없습니다.')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { load() }, [load])

  if (loading) return <div className={styles.loading}>대시보드 로딩 중…</div>
  if (error)   return <div className={styles.error} role="alert">{error}</div>

  const kevPct = stats && stats.total > 0 ? Math.round(stats.kev / stats.total * 100) : 0

  return (
    <main className={styles.page}>
      <div className={styles.inner}>

        {/* ── 히어로 ── */}
        <div className={styles.hero}>
          <div className={styles.heroTop}>
            <div>
              <h1 className={styles.heroTitle}>보안 위협 현황 대시보드</h1>
              <p className={styles.heroSub}>
                최근 7일 NVD 수집 기준 · 마지막 갱신 {lastUpdated}
              </p>
            </div>
            <button className={styles.refreshBtn} onClick={load}>↻ 새로고침</button>
          </div>
        </div>

        {/* ── 통계 카드 ── */}
        <div className={styles.statGrid}>
          <div className={`${styles.statCard} ${styles.accent}`}>
            <div className={styles.statLabel}>수집 CVE</div>
            <div className={styles.statValue}>{stats?.total.toLocaleString() ?? '-'}</div>
            <div className={styles.statSub}>최근 7일 신규 공개</div>
          </div>
          <div className={`${styles.statCard} ${styles.danger}`}>
            <div className={styles.statLabel}>KEV 등재</div>
            <div className={styles.statValue}>{stats?.kev ?? '-'}</div>
            <div className={styles.statSub}>실제 악용 확인됨</div>
          </div>
          <div className={`${styles.statCard} ${styles.warning}`}>
            <div className={styles.statLabel}>EPSS 50% 이상</div>
            <div className={styles.statValue}>{stats?.highEpss ?? '-'}</div>
            <div className={styles.statSub}>악용 가능성 높음</div>
          </div>
          <div className={`${styles.statCard} ${styles.warning}`}>
            <div className={styles.statLabel}>CVSS 9.0 이상</div>
            <div className={styles.statValue}>{stats?.highCvss ?? '-'}</div>
            <div className={styles.statSub}>치명적 심각도</div>
          </div>
          <div className={`${styles.statCard} ${styles.success}`}>
            <div className={styles.statLabel}>모니터링 서버</div>
            <div className={styles.statValue}>{stats?.servers ?? '-'}</div>
            <div className={styles.statSub}>가상 인벤토리</div>
          </div>
          <div className={`${styles.statCard} ${styles.danger}`}>
            <div className={styles.statLabel}>잠재 영향 서버</div>
            <div className={styles.statValue}>{stats?.affected ?? '-'}</div>
            <div className={styles.statSub}>영향 가능 서버 수</div>
          </div>
        </div>

        {/* ── 위협 인텔리전스 바 ── */}
        <div className={styles.intelPanel}>
          <div className={styles.intelTitle}>위협 인텔리전스 요약</div>
          <div className={styles.intelGrid}>
            <div className={styles.intelItem}>
              <div className={styles.intelLabel}>KEV 비율</div>
              <div className={styles.intelBar}>
                <div
                  className={`${styles.intelFill} ${styles.kev}`}
                  style={{ width: `${Math.min(kevPct * 5, 100)}%` }}
                />
              </div>
              <div className={styles.intelValue}>{stats?.kev ?? 0}건</div>
              <div className={styles.intelDesc}>CISA 실제 악용 확인 CVE</div>
            </div>
            <div className={styles.intelItem}>
              <div className={styles.intelLabel}>고위험 EPSS</div>
              <div className={styles.intelBar}>
                <div
                  className={`${styles.intelFill} ${styles.epss}`}
                  style={{
                    width: stats && stats.total > 0
                      ? `${Math.min((stats.highEpss / stats.total) * 100 * 3, 100)}%`
                      : '0%'
                  }}
                />
              </div>
              <div className={styles.intelValue}>{stats?.highEpss ?? 0}건</div>
              <div className={styles.intelDesc}>EPSS 50% 초과 (30일 악용 확률)</div>
            </div>
            <div className={styles.intelItem}>
              <div className={styles.intelLabel}>치명적 CVSS</div>
              <div className={styles.intelBar}>
                <div
                  className={`${styles.intelFill} ${styles.cvss}`}
                  style={{
                    width: stats && stats.total > 0
                      ? `${Math.min((stats.highCvss / stats.total) * 100 * 3, 100)}%`
                      : '0%'
                  }}
                />
              </div>
              <div className={styles.intelValue}>{stats?.highCvss ?? 0}건</div>
              <div className={styles.intelDesc}>CVSS 9.0 이상 (치명적)</div>
            </div>
          </div>
        </div>

        {/* ── 2열: Top5 + 최신 CVE ── */}
        <div className={styles.twoCol}>
          {/* Top 5 조치 우선순위 */}
          <div className={styles.panel}>
            <div className={styles.panelHeader}>
              <span className={styles.panelTitle}>🔴 조치 우선순위 Top 5</span>
              <Link to="/top10" className={styles.panelAction}>전체 보기 →</Link>
            </div>
            <div className={styles.cveList}>
              {top5.length === 0 ? (
                <div className={styles.empty}>데이터 없음</div>
              ) : top5.map((item, idx) => (
                <Link
                  key={item.cve_id}
                  to={`/cve/${item.cve_id}`}
                  className={styles.cveRow}
                >
                  <span className={styles.cveRank}>{String(idx + 1).padStart(2, '0')}</span>
                  <div className={styles.cveInfo}>
                    <span className={styles.cveId}>{item.cve_id}</span>
                    <span className={styles.cveSummary}>
                      {item.summary_ko
                        ? item.summary_ko.slice(0, 50)
                        : (item.summary_en.slice(0, 60) + (item.summary_en.length > 60 ? '…' : ''))}
                    </span>
                  </div>
                  <div className={styles.cveScores}>
                    {item.kev && <span className={`${styles.chip} ${styles.chipKev}`}>KEV</span>}
                    <span className={`${styles.chip} ${styles.chipCvss}`}>
                      {item.cvss?.toFixed(1) ?? '-'}
                    </span>
                    {item.epss != null && (
                      <span className={`${styles.chip} ${styles.chipEpss}`}>
                        {(item.epss * 100).toFixed(0)}%
                      </span>
                    )}
                  </div>
                </Link>
              ))}
            </div>
          </div>

          {/* 최신 수집 CVE */}
          <div className={styles.panel}>
            <div className={styles.panelHeader}>
              <span className={styles.panelTitle}>🆕 최신 수집 CVE</span>
              <Link to="/search" className={styles.panelAction}>검색 →</Link>
            </div>
            <div className={styles.newList}>
              {latest.length === 0 ? (
                <div className={styles.empty}>데이터 없음</div>
              ) : latest.map(item => (
                <Link
                  key={item.cve_id}
                  to={`/cve/${item.cve_id}`}
                  className={styles.newRow}
                  style={{ textDecoration: 'none' }}
                >
                  <span className={styles.newDate}>{fmtDate(item.published_date)}</span>
                  <div>
                    <span className={styles.newId}>{item.cve_id}</span>
                    <span className={styles.newSummary}>{item.summary_en}</span>
                  </div>
                </Link>
              ))}
            </div>
          </div>
        </div>

        {/* ── 퀵링크 ── */}
        <div className={styles.quickLinks}>
          <Link to="/top10" className={styles.quickLink}>
            <span className={styles.quickLinkIcon}>📋</span> Top 10 우선순위
          </Link>
          <Link to="/search" className={styles.quickLink}>
            <span className={styles.quickLinkIcon}>🔍</span> CVE 검색
          </Link>
          <Link to="/match" className={styles.quickLink}>
            <span className={styles.quickLinkIcon}>🖥</span> 서버 매칭
          </Link>
          <Link to="/twin" className={styles.quickLink}>
            <span className={styles.quickLinkIcon}>🕸</span> 디지털 트윈
          </Link>
        </div>

      </div>
    </main>
  )
}
