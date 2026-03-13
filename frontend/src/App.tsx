import { BrowserRouter, Routes, Route, NavLink } from 'react-router-dom'
import {
  LayoutDashboard, Network, Shield, AlertTriangle, Globe,
  KeyRound, Lock, Image, Terminal, ShieldCheck, FileText
} from 'lucide-react'
import './index.css'

// Pages
import Dashboard from './pages/Dashboard'
import Scanner from './pages/Scanner'
import Firewall from './pages/Firewall'
import Phishing from './pages/Phishing'
import Osint from './pages/Osint'
import PasswordAudit from './pages/PasswordAudit'
import SslAnalyzer from './pages/SslAnalyzer'
import Stego from './pages/Stego'
import TerminalPage from './pages/TerminalPage'
import Incident from './pages/Incident'
import Reports from './pages/Reports'

const navItems = [
  { path: '/', label: 'SOC Dashboard', icon: LayoutDashboard, badge: null },
  { path: '/scanner', label: 'Network Scanner', icon: Network, badge: null },
  { path: '/firewall', label: 'Firewall Manager', icon: Shield, badge: null },
  { path: '/phishing', label: 'Phishing Intel', icon: AlertTriangle, badge: '!' },
  { path: '/osint', label: 'OSINT Framework', icon: Globe, badge: null },
  { path: '/password', label: 'Password Auditor', icon: KeyRound, badge: null },
  { path: '/ssl', label: 'SSL/TLS Analyzer', icon: Lock, badge: null },
  { path: '/stego', label: 'Steganography', icon: Image, badge: null },
  { path: '/terminal', label: 'Pentest Terminal', icon: Terminal, badge: null },
  { path: '/incident', label: 'IR Playbook', icon: ShieldCheck, badge: null },
  { path: '/reports', label: 'Reports & PDF', icon: FileText, badge: null },
]

function Sidebar() {
  return (
    <aside className="sidebar">
      <div className="sidebar-logo">
        <h1>🛡️ CyberGuard Pro</h1>
        <p>Master RSSI Platform v2.0</p>
      </div>

      <nav className="sidebar-nav">
        {navItems.map(({ path, label, icon: Icon, badge }) => (
          <NavLink
            key={path}
            to={path}
            end={path === '/'}
            className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}
          >
            <Icon size={18} />
            <span>{label}</span>
            {badge && <span className="nav-badge">{badge}</span>}
          </NavLink>
        ))}
      </nav>

      <div className="sidebar-footer">
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 6, marginBottom: 4 }}>
          <div className="live-dot" />
          <span>Système opérationnel</span>
        </div>
        <span>Conforme RGPD | Audit Actif</span>
      </div>
    </aside>
  )
}

export default function App() {
  return (
    <BrowserRouter>
      <div className="app-layout">
        <Sidebar />
        <main className="main-content">
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/scanner" element={<Scanner />} />
            <Route path="/firewall" element={<Firewall />} />
            <Route path="/phishing" element={<Phishing />} />
            <Route path="/osint" element={<Osint />} />
            <Route path="/password" element={<PasswordAudit />} />
            <Route path="/ssl" element={<SslAnalyzer />} />
            <Route path="/stego" element={<Stego />} />
            <Route path="/terminal" element={<TerminalPage />} />
            <Route path="/incident" element={<Incident />} />
            <Route path="/reports" element={<Reports />} />
          </Routes>
        </main>
      </div>
    </BrowserRouter>
  )
}
