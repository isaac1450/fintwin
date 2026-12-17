import { BrowserRouter, Routes, Route } from 'react-router-dom'
import Sidebar from '@/components/Sidebar'
import OverviewPage from '@/pages/OverviewPage'
import CveIntelligencePage from '@/pages/CveIntelligencePage'
import VulnerabilityPage from '@/pages/VulnerabilityPage'
import InventoryPage from '@/pages/InventoryPage'
import SimulationPage from '@/pages/SimulationPage'
import AiAnalystPage from '@/pages/AiAnalystPage'
import PatchPage from '@/pages/PatchPage'

export default function App() {
  return (
    <BrowserRouter>
      <div style={{
        display: 'flex',
        minHeight: '100vh',
        background: '#0f1117',
        color: '#e2e8f0',
        fontFamily: '-apple-system, "Segoe UI", system-ui, sans-serif',
      }}>
        <Sidebar />
        <main style={{
          flex: 1,
          marginLeft: 220,
          minHeight: '100vh',
          overflow: 'auto',
        }}>
          <Routes>
            <Route path="/"           element={<OverviewPage />} />
            <Route path="/cve"        element={<CveIntelligencePage />} />
            <Route path="/vuln"       element={<VulnerabilityPage />} />
            <Route path="/vuln/:cveId" element={<VulnerabilityPage />} />
            <Route path="/inventory"  element={<InventoryPage />} />
            <Route path="/simulation" element={<SimulationPage />} />
            <Route path="/ai-analyst" element={<AiAnalystPage />} />
            <Route path="/patch"      element={<PatchPage />} />
          </Routes>
        </main>
      </div>
    </BrowserRouter>
  )
}
