import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { getTop10 } from '@/api/client'
import type { TopCveItem } from '@/types'
import styles from './Top10Page.module.css'

const BADGE_LABEL: Record<string, string> = {
  KEV: '실제 악용 확인',
  HIGH_EPSS: '악용 확률 높음',
  HIGH_CVSS: '심각도 높음',
  NORMAL: '',
}

export default function Top10Page() {
  const [items, setItems] = useState<TopCveItem[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [cached, setCached] = useState(false)

  useEffect(() => {
    getTop10()
      .then((r) => {
        setItems(r.top10)
        setCached(r.cached)
      })
      .catch((e) => setError(e?.response?.data?.detail ?? '데이터를 불러올 수 없습니다.'))
      .finally(() => setLoading(false))
  }, [])

  if (loading) return <div className={styles.loading}>Top 10 불러오는 중…</div>
  if (error) return <div className={styles.error} role="alert">{error}</div>

  return (
    <main className={styles.main}>
      <div className={styles.inner}>
        <header className={styles.pageHeader}>
          <h1 className={styles.title}>이번 주 조치 우선순위 Top 10</h1>
          <p className={styles.subtitle}>
            KEV 등재 → EPSS 내림차순 → CVSS 내림차순 순으로 정렬됩니다.
            {cached && <span className={styles.cacheTag}> (캐시)</span>}
          </p>
        </header>

        <div className={styles.divider} />

        <ol className={styles.list}>
          {items.map((item, idx) => (
            <li key={item.cve_id} className={styles.row}>
              <span className={styles.rank} aria-label={`순위 ${idx + 1}`}>
                {String(idx + 1).padStart(2, '0')}
              </span>

              <div className={styles.info}>
                <div className={styles.topLine}>
                  <Link to={`/cve/${item.cve_id}`} className={styles.cveId}>
                    {item.cve_id}
                  </Link>
                  {item.badge !== 'NORMAL' && (
                    <span
                      className={`${styles.badge} ${styles[`badge_${item.badge}`]}`}
                    >
                      {BADGE_LABEL[item.badge]}
                    </span>
                  )}
                  {!item.summary_ko && (
                    <span className={styles.badge} style={{ background: '#e5e7eb', color: '#57606a' }}>
                      한국어 요약 준비 중
                    </span>
                  )}
                </div>
                {(() => {
                  const hasSummaryKo = !!item.summary_ko
                  const displaySummary = hasSummaryKo
                    ? item.summary_ko
                    : item.summary_en.slice(0, 80) + (item.summary_en.length > 80 ? '…' : '')
                  return <p className={styles.summary}>{displaySummary}</p>
                })()}
                <p className={styles.reason}>{item.sort_reason}</p>
              </div>

              <div className={styles.scores}>
                <div className={styles.score}>
                  <span className={styles.scoreLabel}>CVSS</span>
                  <span className={styles.scoreValue}>{item.cvss.toFixed(1)}</span>
                </div>
                <div className={styles.score}>
                  <span className={styles.scoreLabel}>EPSS</span>
                  <span className={styles.scoreValue}>
                    {(item.epss * 100).toFixed(1)}%
                  </span>
                </div>
              </div>
            </li>
          ))}
        </ol>
      </div>
    </main>
  )
}
