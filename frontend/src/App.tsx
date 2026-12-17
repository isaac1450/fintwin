import { lazy, Suspense } from 'react'
import { BrowserRouter, Routes, Route } from 'react-router-dom'
import TopBar from '@/components/TopBar'
import DashboardPage from '@/pages/DashboardPage'
import Top10Page from '@/pages/Top10Page'
import CveDetailPage from '@/pages/CveDetailPage'
import MatchPage from '@/pages/MatchPage'
import SearchPage from '@/pages/SearchPage'

// 디지털 트윈은 reactflow 의존으로 lazy 로드 (초기 번들 오염 방지)
const DigitalTwinPage = lazy(
  () => import('@/features/digital-twin/components/DigitalTwinPage')
)

export default function App() {
  return (
    <BrowserRouter>
      <TopBar />
      <Routes>
        <Route path="/" element={<DashboardPage />} />
        <Route path="/top10" element={<Top10Page />} />
        <Route path="/cve/:cveId" element={<CveDetailPage />} />
        <Route path="/match" element={<MatchPage />} />
        <Route path="/search" element={<SearchPage />} />
        <Route
          path="/twin"
          element={
            <Suspense fallback={<div style={{ background: '#0f172a', color: '#94a3b8', minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>디지털 트윈 로딩 중…</div>}>
              <DigitalTwinPage />
            </Suspense>
          }
        />
      </Routes>
    </BrowserRouter>
  )
}
