/**
 * FR-05: CSV 인벤토리 업로드 & 영향 서버 매칭 페이지
 * 팀원 1이 UI를 담당하며 여기에 통합됩니다.
 */
import { useState, useRef } from 'react'
import { matchInventory } from '@/api/client'
import type { MatchResponse } from '@/types'
import styles from './MatchPage.module.css'

// 샘플 매칭 결과 행 타입 (cve_router ServerMatch)
interface SampleMatchRow {
  cve_id: string
  hostname: string
  role: string | null
  package: string | null
  installed_ver: string | null
  vuln_range: string | null
  match_status: string
  match_reason: string | null
}

const SAMPLE_CSV = `hostname,role,os,package,version
web-prod-01,웹서버,ubuntu22,apache2,2.4.51
db-prod-01,DB서버,rhel8,log4j,2.14.1
app-dev-01,앱서버,ubuntu20,openssh-server,8.2`

async function fetchSampleMatches(): Promise<SampleMatchRow[]> {
  // 상위 5개 CVE 조회 → 각 CVE의 영향 서버 조회
  const priRes = await fetch('/api/priorities?limit=5')
  if (!priRes.ok) throw new Error('우선순위 CVE 조회 실패')
  const priorities: Array<{ cve_id: string }> = await priRes.json()

  const rows: SampleMatchRow[] = []
  await Promise.all(
    priorities.map(async (p) => {
      const res = await fetch(`/api/cves/${encodeURIComponent(p.cve_id)}/affected-servers`)
      if (!res.ok) return
      const matches: SampleMatchRow[] = await res.json()
      matches.forEach((m) => rows.push({ ...m, cve_id: p.cve_id }))
    })
  )
  return rows
}

export default function MatchPage() {
  const fileRef = useRef<HTMLInputElement>(null)
  const [result, setResult] = useState<MatchResponse | null>(null)
  const [sampleRows, setSampleRows] = useState<SampleMatchRow[] | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    const file = fileRef.current?.files?.[0]
    if (!file) return
    setLoading(true)
    setError(null)
    setResult(null)
    setSampleRows(null)
    try {
      const data = await matchInventory(file)
      setResult(data)
    } catch (err: unknown) {
      const msg = (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail
      setError(msg ?? '매칭 처리 중 오류가 발생했습니다.')
    } finally {
      setLoading(false)
    }
  }

  const handleSampleRun = async () => {
    setLoading(true)
    setError(null)
    setResult(null)
    setSampleRows(null)
    try {
      const rows = await fetchSampleMatches()
      setSampleRows(rows)
    } catch (err: unknown) {
      setError((err as Error)?.message ?? '샘플 매칭 중 오류가 발생했습니다.')
    } finally {
      setLoading(false)
    }
  }

  return (
    <main className={styles.main}>
      <div className={styles.inner}>
        <h1 className={styles.title}>영향 서버 매칭 (FR-05)</h1>
        <p className={styles.desc}>
          서버 인벤토리 CSV를 업로드하면 각 CVE에 영향받는 서버 목록과 매칭 근거를 반환합니다.
        </p>

        {/* CSV 형식 예시 */}
        <div className={styles.csvExample}>
          <p className={styles.csvExampleLabel}>CSV 형식 예시</p>
          <pre className={styles.csvPre}>{SAMPLE_CSV}</pre>
        </div>

        <form onSubmit={handleSubmit} className={styles.form}>
          <label className={styles.fileLabel}>
            <span>인벤토리 CSV 선택</span>
            <input
              ref={fileRef}
              type="file"
              accept=".csv,text/csv"
              required
              className={styles.fileInput}
            />
          </label>
          <button type="submit" className={styles.btn} disabled={loading}>
            {loading ? '분석 중…' : '매칭 실행'}
          </button>
          <button
            type="button"
            className={styles.btnSecondary}
            onClick={handleSampleRun}
            disabled={loading}
          >
            {loading ? '로딩 중…' : '샘플 인벤토리로 실행'}
          </button>
        </form>

        {error && <p className={styles.error} role="alert">{error}</p>}

        {/* 샘플 매칭 결과 */}
        {sampleRows !== null && (
          <section className={styles.results}>
            <p className={styles.summary}>
              등록 서버 기반 샘플 매칭 — <strong>{sampleRows.length}</strong>건
            </p>
            {sampleRows.length > 0 ? (
              <table className={styles.table}>
                <thead>
                  <tr>
                    <th>CVE ID</th><th>서버</th><th>역할</th>
                    <th>패키지</th><th>설치 버전</th><th>취약 범위</th><th>상태</th><th>매칭 근거</th>
                  </tr>
                </thead>
                <tbody>
                  {sampleRows.map((m, i) => (
                    <tr key={i}>
                      <td>{m.cve_id}</td>
                      <td>{m.hostname}</td>
                      <td>{m.role ?? '-'}</td>
                      <td>{m.package ?? '-'}</td>
                      <td>{m.installed_ver ?? '-'}</td>
                      <td>{m.vuln_range ?? '-'}</td>
                      <td>{m.match_status}</td>
                      <td>{m.match_reason ?? '-'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <p className={styles.error}>현재 등록된 서버와 매칭되는 CVE가 없습니다.</p>
            )}
          </section>
        )}

        {/* CSV 업로드 매칭 결과 */}
        {result && (
          <section className={styles.results}>
            <p className={styles.summary}>
              매칭 성공 <strong>{result.total_matched}</strong>건 ·
              미매칭 <strong>{result.total_unmatched}</strong>건
            </p>

            {result.matched.length > 0 && (
              <table className={styles.table}>
                <thead>
                  <tr>
                    <th>CVE ID</th><th>서버</th><th>역할</th><th>OS</th>
                    <th>패키지</th><th>설치 버전</th><th>취약 범위</th><th>매칭 근거</th>
                  </tr>
                </thead>
                <tbody>
                  {result.matched.map((m, i) => (
                    <tr key={i}>
                      <td>{m.cve_id}</td>
                      <td>{m.hostname}</td>
                      <td>{m.role}</td>
                      <td>{m.os}</td>
                      <td>{m.package}</td>
                      <td>{m.installed_version}</td>
                      <td>{m.vulnerable_version}</td>
                      <td>{m.match_reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}

            {result.unmatched.length > 0 && (
              <details className={styles.unmatched}>
                <summary>미매칭 CVE ({result.unmatched.length}건)</summary>
                <ul>
                  {result.unmatched.map((u) => (
                    <li key={u.cve_id}><code>{u.cve_id}</code>: {u.reason}</li>
                  ))}
                </ul>
              </details>
            )}
          </section>
        )}
      </div>
    </main>
  )
}
