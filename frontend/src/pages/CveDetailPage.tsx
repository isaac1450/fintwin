import { useEffect, useState, useRef } from 'react'
import { useParams, useLocation, Link, useNavigate } from 'react-router-dom'
import axios from 'axios'
import { getCveCard } from '@/api/client'
import VulnFlowSvg from '@/components/VulnFlowSvg'
import type { CveCardResponse } from '@/types'
import styles from './CveDetailPage.module.css'

interface AffectedServer {
  hostname: string
  role?: string
  package?: string
  installed_ver?: string
  match_status: string
  match_reason?: string
}

export default function CveDetailPage() {
  const { cveId } = useParams<{ cveId: string }>()
  const location = useLocation()
  const navigate = useNavigate()
  const showPlaybook = new URLSearchParams(location.search).get('playbook') === '1'

  const [card, setCard] = useState<CveCardResponse | null>(null)
  const [servers, setServers] = useState<AffectedServer[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)
  const fetchedRef = useRef(false)

  useEffect(() => {
    if (!cveId || fetchedRef.current) return
    fetchedRef.current = true
    setLoading(true)
    Promise.all([
      getCveCard(cveId),
      axios.get(`/api/cves/${cveId}/affected-servers`).catch(() => ({ data: [] })),
    ])
      .then(([cardData, serversRes]) => {
        setCard(cardData)
        setServers(serversRes.data ?? [])
      })
      .catch((e) => setError(e?.response?.data?.detail ?? '데이터를 불러올 수 없습니다.'))
      .finally(() => setLoading(false))
  }, [cveId])

  useEffect(() => {
    if (showPlaybook) {
      setTimeout(() => document.getElementById('playbook')?.scrollIntoView({ behavior: 'smooth' }), 300)
    }
  }, [showPlaybook, loading])

  if (loading) return (
    <div className={styles.skeletonWrap}>
      <div className={styles.skHero} />
      <div className={styles.skMetrics} />
      <div className={styles.skBody} />
    </div>
  )
  if (error) return <div className={styles.errorState} role="alert">{error}</div>
  if (!card) return null

  const playbookText = generatePlaybook(cveId!, servers)

  const copyPlaybook = async () => {
    await navigator.clipboard.writeText(playbookText)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }

  const hasStages = card.stages && card.stages.length > 0

  return (
    <main>
      {/* 히어로 */}
      <section className={styles.hero}>
        <div className={styles.heroInner}>
          <div className={styles.heroLeft}>
            <p className={styles.cveIdLabel}>{card.cve_id}</p>
            {card.kev && <span className={styles.kevBadge}>실제 공격 중</span>}
            <h1 className={styles.headline}>
              {card.summary_ko ?? card.cve_id}
            </h1>
            {card.ai_generated && (
              <p className={styles.aiNotice}>
                AI 생성 콘텐츠.&nbsp;
                <a href={card.nvd_url} target="_blank" rel="noopener noreferrer">NVD 원문 확인</a>
              </p>
            )}
          </div>
          <div className={styles.heroRight}>
            <p className={styles.heroSummaryEn}>
              {card.summary_ko ? card.summary_ko : ''}
            </p>
            <div className={styles.heroBtns}>
              <button
                className={styles.primaryBtn}
                onClick={() => { navigate(`?playbook=1`); setTimeout(() => document.getElementById('playbook')?.scrollIntoView({ behavior: 'smooth' }), 100) }}
              >
                패치 플레이북 만들기
              </button>
              <a href={card.nvd_url} target="_blank" rel="noopener noreferrer" className={styles.nvdBtn}>
                NVD 원문
              </a>
            </div>
          </div>
        </div>
      </section>

      {/* 핵심 수치 */}
      <div className={styles.metricsWrap}>
        <div className={styles.metricsInner}>
          <MetricCell label="영향 서버" value={servers.length > 0 ? servers.length : '-'} />
          <MetricCell label="인증 필요" value={card.cvss != null && card.cvss >= 9 ? '불필요' : '필요'} danger={card.cvss != null && card.cvss >= 9} />
          <MetricCell label="악용 확인" value={card.kev ? '확인됨' : '미확인'} danger={card.kev} />
          <MetricCell label="CVSS 점수" value={card.cvss?.toFixed(1) ?? 'N/A'} danger={card.cvss != null && card.cvss >= 9} />
        </div>
      </div>

      <div className={styles.content}>
        {/* 쉽게 말하면 */}
        {card.analogy_ko && (
          <section className={styles.section}>
            <h2 className={styles.sectionTitle}>쉽게 말하면</h2>
            <p className={styles.analogy}>{card.analogy_ko}</p>
          </section>
        )}

        {/* 공격 단계 */}
        <section className={styles.section}>
          <h2 className={styles.sectionTitle}>공격 단계</h2>
          {hasStages ? (
            <>
              <VulnFlowSvg cveId={card.cve_id} stages={card.stages} />
              <ol className={styles.stageList}>
                {card.stages.map((s) => (
                  <li key={s.step} className={`${styles.stageItem} ${s.is_vulnerable ? styles.vuln : ''}`}>
                    <span className={styles.stepNum}>STEP {s.step}</span>
                    <strong className={styles.stepTitle}>{s.title}</strong>
                    <span className={styles.stepDesc}>{s.description}</span>
                    {s.is_vulnerable && <span className={styles.vulnTag}>취약 지점</span>}
                  </li>
                ))}
              </ol>
            </>
          ) : (
            <div className={styles.noAnalysis}>
              <p>AI 분석 전입니다.</p>
              <a href={card.nvd_url} target="_blank" rel="noopener noreferrer">
                NVD 원문 보기
              </a>
            </div>
          )}
        </section>

        {/* 영향받는 서버 */}
        {servers.length > 0 && (
          <section className={styles.section}>
            <h2 className={styles.sectionTitle}>영향받는 서버 ({servers.length}대)</h2>
            <table className={styles.table}>
              <thead>
                <tr><th>호스트명</th><th>역할</th><th>패키지</th><th>설치 버전</th><th>상태</th></tr>
              </thead>
              <tbody>
                {servers.map((s, i) => (
                  <tr key={i}>
                    <td>{s.hostname}</td>
                    <td>{s.role ?? '-'}</td>
                    <td>{s.package ?? '-'}</td>
                    <td>{s.installed_ver ?? '-'}</td>
                    <td className={s.match_status === 'potentially_affected' ? styles.tdDanger : ''}>{s.match_status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        )}

        {/* 패치 플레이북 */}
        <section className={styles.section} id="playbook">
          <h2 className={styles.sectionTitle}>패치 플레이북</h2>
          <p className={styles.playbookNotice}>검토 후 사용. 실행 전 환경을 반드시 확인하세요.</p>
          <div className={styles.codeBlock}>
            <button className={styles.copyBtn} onClick={copyPlaybook}>
              {copied ? '복사됨' : '복사'}
            </button>
            <pre>{playbookText}</pre>
          </div>
        </section>

        {/* 출처 */}
        <section className={styles.section}>
          <h2 className={styles.sectionTitle}>출처</h2>
          <p className={styles.sourceText}>
            <a href={card.nvd_url} target="_blank" rel="noopener noreferrer">{card.nvd_url}</a>
          </p>
          {card.published_date && (
            <p className={styles.sourceText}>발행일: {card.published_date}</p>
          )}
        </section>

        <div className={styles.backRow}>
          <Link to="/top10" className={styles.backLink}>Top 10 목록으로 돌아가기</Link>
        </div>
      </div>
    </main>
  )
}

function MetricCell({ label, value, danger }: { label: string; value: string | number; danger?: boolean }) {
  return (
    <div className={styles.metricCell}>
      <span className={styles.metricLabel}>{label}</span>
      <span className={`${styles.metricValue} ${danger ? styles.metricDanger : ''}`}>{value}</span>
    </div>
  )
}

function generatePlaybook(cveId: string, servers: AffectedServer[]): string {
  const hosts = servers.length > 0
    ? servers.map(s => `      - ${s.hostname}  # ${s.role ?? ''}`).join('\n')
    : '      - your_host  # 대상 서버를 지정하세요'
  return `---
# 패치 플레이북 — ${cveId}
# 주의: 검토 후 사용. 실행 전 환경을 반드시 확인하세요.

- name: "${cveId} 패치 적용"
  hosts:
${hosts}
  become: true
  tasks:
    - name: 패키지 목록 갱신
      ansible.builtin.package:
        update_cache: true

    - name: 취약 패키지 업데이트
      ansible.builtin.package:
        name: "*"
        state: latest

    - name: 패치 완료 로그
      ansible.builtin.debug:
        msg: "${cveId} 패치 적용 완료 — 재시작이 필요한 경우 별도 확인"
`
}
