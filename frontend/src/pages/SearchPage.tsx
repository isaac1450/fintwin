/**
 * FR-07: CVE 검색 페이지
 * CVE ID 또는 제품명 키워드로 검색
 */
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { searchCves } from '@/api/client'
import type { SearchResultItem } from '@/types'
import styles from './SearchPage.module.css'

export default function SearchPage() {
  const [query, setQuery] = useState('')
  const [results, setResults] = useState<SearchResultItem[]>([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [searched, setSearched] = useState(false)

  const handleSearch = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!query.trim()) return
    setLoading(true)
    setError(null)
    try {
      const data = await searchCves(query.trim())
      setResults(data.results)
      setTotal(data.total)
      setSearched(true)
    } catch {
      setError('검색 중 오류가 발생했습니다.')
    } finally {
      setLoading(false)
    }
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
          <p className={styles.empty}>검색 결과가 없습니다.</p>
        )}
      </div>
    </main>
  )
}
