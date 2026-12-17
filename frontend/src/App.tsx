import { BrowserRouter, Routes, Route } from 'react-router-dom'
import TopBar from '@/components/TopBar'
import DashboardPage from '@/pages/DashboardPage'
import Top10Page from '@/pages/Top10Page'
import CveDetailPage from '@/pages/CveDetailPage'
import MatchPage from '@/pages/MatchPage'
import SearchPage from '@/pages/SearchPage'
import DigitalTwinPage from '@/features/digital-twin/components/DigitalTwinPage'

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
        <Route path="/twin" element={<DigitalTwinPage />} />
      </Routes>
    </BrowserRouter>
  )
}
