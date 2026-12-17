import { useEffect, useState } from 'react'
import { useParams, Link } from 'react-router-dom'
import { getCveCard } from '@/api/client'
import VulnFlowSvg from '@/components/VulnFlowSvg'
import type { CveCardResponse } from '@/types'
import styles from './CveDetailPage.module.css'

export default function CveDetailPage() {
  const { cveId } = useParams<{ cveId: string }>()
  const [card, setCard] = useState<CveCardResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!cveId) return
    setLoading(true)
    getCveCard(cveId)
      .then(setCard)
      .catch((e) => setError(e?.response?.data?.detail ?? '데이터를 불러올 수 없습니다.'))
      .finally(() => setLoading(false))
  }, [cveId])

  if (loading) return <div className={styles.loading}>불러오는 중…</div>
  if (error) return <div className={styles.error} role="alert">{error}</div>
  if (!card) return null

  return (
    <main className={styles.main}>
      <div className={styles.inner}>
        {/* 히어로 */}
        <section className={styles.hero}>
          <div className={styles.heroLeft}>
            <p className={styles.cveId}>{card.cve_id}</p>
            {card.kev && (
              <span className={styles.kevBadge} aria-label="CISA KEV 등재">
                실제 악용 확인
              </span>
            )}
            <h1 className={styles.headline}>{card.summary_ko}</h1>
          </div>
          <div className={styles.heroRight}>
            <p className={styles.analogy}>{card.analogy_ko}</p>
            {card.ai_generated && (
              <p className={styles.aiNotice}>
                ⚠ AI 생성 콘텐츠 —&nbsp;
                <a href={card.nvd_url} target="_blank" rel="noopener noreferrer">
                  NVD 원문 확인
                </a>
              </p>
            )}
          </div>
        </section>

        {/* 핵심 수치 줄 */}
        <div className={styles.divider} role="separator" />
        <section className={styles.metrics} aria-label="핵심 수치">
          <div className={styles.metricItem}>
            <span className={styles.metricLabel}>CVSS 점수</span>
            <span className={styles.metricValue}>{card.cvss?.toFixed(1) ?? 'N/A'}</span>
          </div>
          <div className={styles.metricItem}>
            <span className={styles.metricLabel}>EPSS (악용 확률)</span>
            <span className={styles.metricValue}>
              {card.epss != null ? `${(card.epss * 100).toFixed(1)}%` : 'N/A'}
            </span>
          </div>
          <div className={styles.metricItem}>
            <span className={styles.metricLabel}>KEV 등재</span>
            <span
              className={`${styles.metricValue} ${card.kev ? styles.danger : ''}`}
            >
              {card.kev ? '확인됨' : '미등재'}
            </span>
          </div>
          <div className={styles.metricItem}>
            <span className={styles.metricLabel}>발행일</span>
            <span className={styles.metricValue}>{card.published_date ?? 'N/A'}</span>
          </div>
        </section>

        {/* 공격 단계 흐름도 */}
        <section className={styles.section}>
          <h2 className={styles.sectionTitle}>공격 단계 흐름도</h2>
          <VulnFlowSvg cveId={card.cve_id} stages={card.stages} />
        </section>

        {/* 단계 텍스트 목록 (접근성 대안) */}
        <section className={styles.section}>
          <h2 className={styles.sectionTitle}>단계별 설명</h2>
          <ol className={styles.stageList}>
            {card.stages.map((s) => (
              <li
                key={s.step}
                className={`${styles.stageItem} ${s.is_vulnerable ? styles.vuln : ''}`}
              >
                <span className={styles.stepNum}>STEP {s.step}</span>
                <strong className={styles.stepTitle}>{s.title}</strong>
                <span className={styles.stepDesc}>{s.description}</span>
                {s.is_vulnerable && (
                  <span className={styles.vulnTag} aria-label="취약 지점">취약 지점</span>
                )}
              </li>
            ))}
          </ol>
        </section>

        <div className={styles.backRow}>
          <Link to="/top10" className={styles.backLink}>← Top 10 목록으로 돌아가기</Link>
        </div>
      </div>
    </main>
  )
}
