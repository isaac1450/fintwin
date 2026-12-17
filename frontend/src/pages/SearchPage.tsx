/**
 * FR-07: CVE 검색 페이지
 * CVE ID 또는 제품명 키워드로 검색
 */
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { searchCves } from '@/api/client'
import type { SearchResultItem } from '@/types'
import styles from './SearchPage.module.css'

const EXAMPLE_CHIPS = ['log4j', 'openssl', 'CVE-2024-6387', 'IIS', 'ssh']

export default function SearchPage() {
  const [query, setQuery] = useState('')
  const [results, setResults] = useState<SearchResultItem[]>([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [searched, setSearched] = useState(false)

  const runSearch = async (q: string) => {
    if (!q.trim()) return
    setLoading(true)
    setError(null)
    try {
      const data = await searchCves(q.trim())
      setResults(data.results)
      setTotal(data.total)
      setSearched(true)
    } catch {
      setError('검색 중 오류가 발생했습니다.')
    } finally {
      setLoading(false)
    }
  }

  const handleSearch = async (e: React.FormEvent) => {
    e.preventDefault()
    await runSearch(query)
  }

  const handleChipClick = (chip: string) => {
    setQuery(chip)
    runSearch(chip)
  }

  return (
    <main className={styles.main}>
      <div className={styles.inner}>
        <h1 className={styles.title}>CVE 검색 (FR-07)</h1>

        <form onSubmit={handleSearch} className={styles.form}>
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="CVE-2024-6387 또는 openssl, log4j…"
            className={styles.input}
          />
          <button type="submit" className={styles.btn} disabled={loading}>
            {loading ? '검색 중…' : '검색'}
          </button>
        </form>

        {/* 초기 상태: 예시 칩 */}
        {!searched && (
          <div className={styles.chipsSection}>
            <p className={styles.chipsLabel}>최근 많이 찾은 CVE</p>
            <div className={styles.chips}>
              {EXAMPLE_CHIPS.map((chip) => (
                <button
                  key={chip}
                  type="button"
                  className={styles.chip}
                  onClick={() => handleChipClick(chip)}
                >
                  {chip}
                </button>
              ))}
            </div>
          </div>
        )}

        {error && <p className={styles.error}>{error}</p>}

        {searched && (
          <p className={styles.resultCount}>
            <strong>{total}</strong>건 검색됨
          </p>
        )}

        <ul className={styles.list}>
          {results.map((item) => (
            <li key={item.cve_id} className={styles.item}>
              <div className={styles.itemTop}>
                <Link to={`/cve/${item.cve_id}`} className={styles.cveId}>
                  {item.cve_id}
                </Link>
                {item.cvss != null && (
                  <span className={styles.cvss}>CVSS {item.cvss.toFixed(1)}</span>
                )}
                {item.published_date && (
                  <span className={styles.date}>{item.published_date}</span>
                )}
              </div>
              <p className={styles.summary}>{item.summary_en}</p>
              <a href={item.nvd_url} target="_blank" rel="noopener noreferrer" className={styles.nvdLink}>
                NVD 원문 →
              </a>
            </li>
          ))}
        </ul>

        {searched && results.length === 0 && (
          <div className={styles.emptyBlock}>
            <p className={styles.emptyMsg}>'{query}'에 해당하는 CVE를 찾지 못했습니다.</p>
            <p className={styles.emptyHint}>다른 검색어 추천: CVE ID 형식(예: CVE-2021-44228), 패키지명, 취약점 키워드</p>
          </div>
        )}
      </div>
    </main>
  )
}
