import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import axios from 'axios'
import { getTop10 } from '@/api/client'
import type { TopCveItem } from '@/types'
import styles from './Top10Page.module.css'

function truncate(text: string | null | undefined, len: number): string {
  if (!text) return ''
  return text.length > len ? text.slice(0, len) + '…' : text
}

export default function Top10Page() {
  const [items, setItems] = useState<TopCveItem[]>([])
  const [affectedMap, setAffectedMap] = useState<Record<string, number>>({})
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [cached, setCached] = useState(false)

  useEffect(() => {
    Promise.all([
      getTop10(),
      axios.get('/api/priorities?limit=50').catch(() => ({ data: [] })),
    ])
      .then(([r, priRes]) => {
        setItems(r.top10)
        setCached(r.cached)
        const map: Record<string, number> = {}
        for (const p of priRes.data as any[]) {
          if (p.cve_id && p.affected_server_count != null) {
            map[p.cve_id] = p.affected_server_count
          }
        }
        setAffectedMap(map)
      })
      .catch((e) => setError(e?.response?.data?.detail ?? '데이터를 불러올 수 없습니다.'))
      .finally(() => setLoading(false))
  }, [])

  if (loading) return <div className={styles.loadingState}>불러오는 중…</div>
  if (error) return <div className={styles.errorState} role="alert">{error}</div>

  return (
    <main className={styles.main}>
      <div className={styles.inner}>
        <header className={styles.pageHeader}>
          <h1 className={styles.title}>조치 우선순위 Top 10</h1>
          <p className={styles.subtitle}>
            KEV 등재 → EPSS 내림차순 → CVSS 내림차순 순으로 정렬
            {cached && <span className={styles.cacheTag}> · 캐시</span>}
          </p>
        </header>

        <ol className={styles.list}>
          {items.map((item, idx) => (
            <li key={item.cve_id}>
              <Link to={`/cve/${item.cve_id}`} className={styles.row}>
                <span className={styles.rank}>{String(idx + 1).padStart(2, '0')}</span>

                <div className={styles.info}>
                  <div className={styles.topLine}>
                    <span className={styles.cveId}>{item.cve_id}</span>
                    {item.kev && <span className={styles.badgeKev}>KEV</span>}
                    {!item.kev && item.badge === 'HIGH_EPSS' && (
                      <span className={styles.badgeEpss}>EPSS 고위험</span>
                    )}
                    {!item.kev && item.badge === 'HIGH_CVSS' && (
                      <span className={styles.badgeCvss}>심각도 높음</span>
                    )}
                  </div>
                  <p className={styles.summary}>
                    {item.summary_ko
                      ? truncate(item.summary_ko, 80)
                      : truncate(item.summary_en, 80)}
                  </p>
                  <p className={styles.reason}>{item.sort_reason}</p>
                </div>

                <div className={styles.scores}>
                  <div className={styles.score}>
                    <span className={styles.scoreValue}>{item.cvss.toFixed(1)}</span>
                    <span className={styles.scoreLabel}>CVSS</span>
                  </div>
                  <div className={styles.score}>
                    <span className={styles.scoreValue}>{(item.epss * 100).toFixed(1)}%</span>
                    <span className={styles.scoreLabel}>EPSS</span>
                  </div>
                  {affectedMap[item.cve_id] != null && (
                    <div className={styles.score}>
                      <span className={styles.scoreValue}>{affectedMap[item.cve_id]}</span>
                      <span className={styles.scoreLabel}>영향 서버</span>
                    </div>
                  )}
                </div>
              </Link>
            </li>
          ))}
        </ol>
      </div>
    </main>
  )
}
