import { useState } from 'react';
import { NavLink } from 'react-router-dom';
import {
  FileCheck2,
  FolderLock,
  LayoutDashboard,
  Menu,
  ShieldAlert,
  ShieldCheck,
  Upload,
  X,
} from 'lucide-react';

const NAV_ITEMS = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
  { to: '/upload', label: 'Upload Evidence', icon: Upload },
  { to: '/evidence', label: 'Evidence', icon: FolderLock },
  { to: '/tampering', label: 'Tampering Detection', icon: ShieldAlert },
  { to: '/verifier', label: 'Independent Verifier', icon: FileCheck2 },
];

export default function Layout({ children }) {
  const [menuOpen, setMenuOpen] = useState(false);

  return (
    <div className="app-shell">
      <header className="mobile-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <ShieldCheck size={20} color="#cfe3f8" />
          <span style={{ fontWeight: 600, fontSize: 15 }}>Evidence Chain</span>
        </div>
        <button
          type="button"
          className="mobile-menu-btn"
          onClick={() => setMenuOpen((prev) => !prev)}
          aria-label="Toggle navigation"
        >
          {menuOpen ? <X size={18} /> : <Menu size={18} />}
        </button>
      </header>

      <aside className={`sidebar${menuOpen ? ' open' : ''}`}>
        <div className="sidebar-brand">
          <div className="sidebar-brand-icon">
            <ShieldCheck size={20} />
          </div>
          <div>
            <div className="sidebar-brand-title">Evidence Chain</div>
            <div className="sidebar-brand-sub">Digital Evidence Integrity</div>
          </div>
        </div>

        <nav className="sidebar-nav" aria-label="Primary navigation">
          {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              className={({ isActive }) => `nav-link${isActive ? ' active' : ''}`}
              onClick={() => setMenuOpen(false)}
            >
              <Icon size={17} />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>

        <div className="sidebar-footer">
          SHA-256 &middot; RFC 3161 &middot; Ed25519
        </div>
      </aside>

      <main className="main-content">
        <div className="content-container">{children}</div>
      </main>
    </div>
  );
}
