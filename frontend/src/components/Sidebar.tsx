import { NavLink } from 'react-router-dom'

const NAV_ITEMS = [
  { path: '/',           icon: '◉', label: 'Overview'           },
  { path: '/cve',        icon: '⚠', label: 'CVE Intelligence'   },
  { path: '/vuln',       icon: '🔍', label: 'Vulnerabilities'   },
  { path: '/inventory',  icon: '🖥', label: 'Asset Inventory'   },
  { path: '/simulation', icon: '⚡', label: 'Response Simulation'},
  { path: '/ai-analyst', icon: '🤖', label: 'AI Analyst'        },
  { path: '/patch',      icon: '🔧', label: 'Patch Management'  },
]

export default function Sidebar() {
  return (
    <aside style={{
      width: 220,
      minWidth: 220,
      background: '#12161f',
      borderRight: '1px solid #2d3748',
      display: 'flex',
      flexDirection: 'column',
      padding: '24px 0 16px',
      position: 'fixed',
      top: 0,
      left: 0,
      bottom: 0,
      zIndex: 100,
    }}>
      {/* Logo */}
      <div style={{ padding: '0 20px 28px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <div style={{
            width: 36, height: 36,
            background: 'linear-gradient(135deg, #3b82f6 0%, #7c5cd8 100%)',
            borderRadius: 8,
            display: 'flex', alignItems: 'center', justifyContent: 'center',
            fontSize: 18, fontWeight: 700, color: '#fff',
          }}>F</div>
          <div>
            <div style={{ color: '#f1f5f9', fontSize: 14, fontWeight: 700, letterSpacing: 0.5 }}>FinTwin AI</div>
            <div style={{ color: '#64748b', fontSize: 10, letterSpacing: 1 }}>SECURITY OPS</div>
          </div>
        </div>
      </div>

      {/* Nav */}
      <nav style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: 2, padding: '0 8px' }}>
        {NAV_ITEMS.map(item => (
          <NavLink
            key={item.path}
            to={item.path}
            end={item.path === '/'}
            style={({ isActive }) => ({
              display: 'flex',
              alignItems: 'center',
              gap: 10,
              padding: '9px 12px',
              borderRadius: 7,
              textDecoration: 'none',
              fontSize: 13,
              fontWeight: isActive ? 600 : 400,
              color: isActive ? '#f1f5f9' : '#94a3b8',
              background: isActive ? 'rgba(59,130,246,0.15)' : 'transparent',
              borderLeft: isActive ? '2px solid #3b82f6' : '2px solid transparent',
              transition: 'all 0.15s',
            })}
          >
            <span style={{ fontSize: 14, width: 20, textAlign: 'center' }}>{item.icon}</span>
            {item.label}
          </NavLink>
        ))}
      </nav>

      {/* Footer */}
      <div style={{ padding: '16px 20px 0', borderTop: '1px solid #2d3748' }}>
        <div style={{ color: '#475569', fontSize: 11 }}>
          <div>FinTwin AI v1.0</div>
          <div style={{ marginTop: 2, color: '#334155' }}>금융 보안 관제 플랫폼</div>
        </div>
      </div>
    </aside>
  )
}
