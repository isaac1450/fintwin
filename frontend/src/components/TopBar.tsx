import { useLocation, Link } from 'react-router-dom'
import styles from './TopBar.module.css'

const NAV = [
  { path: '/',       label: 'Top 10' },
  { path: '/match',  label: '서버 매칭' },
  { path: '/search', label: 'CVE 검색' },
]

export default function TopBar() {
  const { pathname } = useLocation()

  return (
    <header className={styles.bar}>
      <div className={styles.inner}>
        <Link to="/" className={styles.brand}>FinTwin AI</Link>
        <nav className={styles.nav} aria-label="주요 메뉴">
          {NAV.map(({ path, label }) => (
            <Link
              key={path}
              to={path}
              className={`${styles.link} ${pathname === path ? styles.active : ''}`}
            >
              {label}
            </Link>
          ))}
        </nav>
      </div>
    </header>
  )
}
