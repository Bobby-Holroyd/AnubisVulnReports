import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { AuthProvider, useAuth } from './auth'
import { ThemeProvider } from './theme'
import { MetaProvider } from './meta'
import { Layout } from './components/Layout'
import { LoginPage } from './pages/LoginPage'
import { DashboardPage } from './pages/DashboardPage'
import { FindingsPage } from './pages/FindingsPage'
import { AssetsPage } from './pages/AssetsPage'
import { WatchlistPage } from './pages/WatchlistPage'
import { ReportsPage } from './pages/ReportsPage'
import { AuditPage } from './pages/AuditPage'

function AdminOnly({ children }: { children: JSX.Element }) {
  const { user } = useAuth()
  if (user?.role !== 'admin') {
    return (
      <div className="page">
        <div className="alert error" role="alert">Administrator role required to view this page.</div>
      </div>
    )
  }
  return children
}

function AppRoutes() {
  const { user, loading } = useAuth()

  if (loading) {
    return (
      <div className="splash" role="status">
        <div className="splash-mark" aria-hidden="true">𓃥</div>
        <p>Loading Anubis…</p>
      </div>
    )
  }
  if (!user) return <LoginPage />

  return (
    <MetaProvider>
      <Routes>
        <Route element={<Layout />}>
          <Route path="/" element={<DashboardPage />} />
          <Route path="/findings" element={<FindingsPage />} />
          <Route path="/assets" element={<AssetsPage />} />
          <Route path="/watchlist" element={<WatchlistPage />} />
          <Route path="/reports" element={<AdminOnly><ReportsPage /></AdminOnly>} />
          <Route path="/audit" element={<AdminOnly><AuditPage /></AdminOnly>} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </MetaProvider>
  )
}

export default function App() {
  return (
    <ThemeProvider>
      <AuthProvider>
        <BrowserRouter>
          <AppRoutes />
        </BrowserRouter>
      </AuthProvider>
    </ThemeProvider>
  )
}
