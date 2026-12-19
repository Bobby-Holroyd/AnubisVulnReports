import { useState } from 'react'
import { NavLink, Outlet, useLocation } from 'react-router-dom'
import { useAuth } from '../auth'
import { useTheme } from '../theme'
import { BrandMark } from './Brand'

const NAV = [
  { to: '/', label: 'Dashboard', end: true, admin: false },
  { to: '/findings', label: 'Findings', admin: false },
  { to: '/assets', label: 'Assets', admin: false },
  { to: '/watchlist', label: 'Threat watchlist', admin: false },
  { to: '/reports', label: 'Reports & ingestion', admin: true },
  { to: '/audit', label: 'Audit log', admin: true },
]

export function Layout() {
  const { user, logout, refresh } = useAuth()
  const { theme, toggle } = useTheme()
  const [menuOpen, setMenuOpen] = useState(false)
  const location = useLocation()
  if (!user) return null
  const isAdmin = user.role === 'admin'
  const links = NAV.filter((item) => !item.admin || isAdmin)

  return (
    <div className="app-shell">
      <a href="#main-content" className="skip-link">Skip to main content</a>
      <header className="topbar">
        <div className="topbar-left">
          <button
            type="button"
            className="icon-btn menu-toggle"
            aria-expanded={menuOpen}
            aria-controls="sidebar"
            aria-label="Toggle navigation"
            onClick={() => setMenuOpen((v) => !v)}
          >
            ☰
          </button>
          <div className="brand">
            <BrandMark size={38} />
            <div>
              <div className="brand-name">Anubis</div>
              <div className="brand-tag">Vulnerability reporting</div>
            </div>
          </div>
        </div>
        <div className="topbar-right">
          <button
            type="button"
            className="btn ghost"
            onClick={toggle}
            aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
            aria-pressed={theme === 'dark'}
            title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
          >
            {theme === 'dark' ? '☀ Light' : '☾ Dark'}
          </button>
          <div className="user-box" aria-label="Signed-in user">
            <div className="user-name">{user.display_name || user.username}</div>
            <div className="user-meta">
              <span className="role-pill">{isAdmin ? 'Administrator' : 'Scoped user'}</span>
              {isAdmin ? (
                <span className="small muted">All assets</span>
              ) : user.tags.length ? (
                user.tags.map((tag) => <span key={tag.slug} className="tag-chip">{tag.slug}</span>)
              ) : (
                <span className="small muted">No tags — no assets visible</span>
              )}
            </div>
          </div>
          <button
            type="button"
            className="btn secondary"
            onClick={() => { void logout(); }}
          >Sign out</button>
        </div>
      </header>

      <div className="shell-body">
        <aside id="sidebar" className={`sidebar ${menuOpen ? 'open' : ''}`} aria-label="Primary navigation">
          <nav>
            <ul className="nav-list">
              {links.map((item) => (
                <li key={item.to}>
                  <NavLink
                    to={item.to}
                    end={item.end}
                    className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}
                    onClick={() => setMenuOpen(false)}
                    aria-current={location.pathname === item.to ? 'page' : undefined}
                  >
                    {item.label}
                  </NavLink>
                </li>
              ))}
            </ul>
          </nav>
          <div className="sidebar-foot">
            <p className="small muted">
              Findings are limited to assets sharing at least one exact tag with your account.
              Administrator accounts see every asset.
            </p>
            <button type="button" className="btn ghost small-btn" onClick={() => { void refresh(); }}>Refresh session</button>
          </div>
        </aside>

        <main id="main-content" className="main-content" tabIndex={-1}>
          <Outlet />
        </main>
      </div>
    </div>
  )
}
