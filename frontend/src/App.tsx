import { Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { Spin } from 'antd'
import { useAuth } from './auth/AuthContext'
import { WorkspaceProvider } from './workspace/WorkspaceContext'
import AppLayout from './components/layout/AppLayout'
import LoginPage from './pages/LoginPage'
import WorkspaceListPage from './pages/WorkspaceListPage'
import DashboardPage from './pages/DashboardPage'
import HostsPage from './pages/HostsPage'
import HostDetailPage from './pages/HostDetailPage'
import ServicesPage from './pages/ServicesPage'
import VulnsPage from './pages/VulnsPage'
import VulnDetailPage from './pages/VulnDetailPage'
import TicketsPage from './pages/TicketsPage'
import TicketDetailPage from './pages/TicketDetailPage'
import TodosPage from './pages/TodosPage'
import ExceptionsPage from './pages/ExceptionsPage'
import ReportsPage from './pages/ReportsPage'
import WorkspaceMembersPage from './pages/WorkspaceMembersPage'
import CredentialsPage from './pages/CredentialsPage'
import KnowledgeBasePage from './pages/KnowledgeBasePage'
import TemplatesPage from './pages/TemplatesPage'
import ImportsPage from './pages/ImportsPage'
import QueuePage from './pages/QueuePage'
import RunnersPage from './pages/RunnersPage'
import SettingsPage from './pages/SettingsPage'
import { t } from './i18n/zhCN'

function FullScreenLoader() {
  return (
    <div
      style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        minHeight: '60vh',
      }}
      role="status"
      aria-live="polite"
      aria-label={t('common.loading')}
    >
      <Spin size="large" tip={t('common.loading')} />
    </div>
  )
}

function RequireAuth({ children }: { children: JSX.Element }) {
  const { session, loading } = useAuth()
  const location = useLocation()

  if (loading) return <FullScreenLoader />
  if (!session) return <Navigate to="/login" replace state={{ from: location.pathname }} />
  return children
}

export default function App() {
  const { session, loading } = useAuth()

  return (
    <Routes>
      <Route
        path="/login"
        element={loading ? <FullScreenLoader /> : session ? <Navigate to="/" replace /> : <LoginPage />}
      />
      <Route
        path="/"
        element={
          <RequireAuth>
            <WorkspaceProvider>
              <AppLayout />
            </WorkspaceProvider>
          </RequireAuth>
        }
      >
        <Route index element={<Navigate to="/workspaces" replace />} />
        <Route path="workspaces" element={<WorkspaceListPage />} />
        <Route path="workspaces/:ws/dashboard" element={<DashboardPage />} />
        <Route path="workspaces/:ws/hosts" element={<HostsPage />} />
        <Route path="workspaces/:ws/hosts/:hostId" element={<HostDetailPage />} />
        <Route path="workspaces/:ws/services" element={<ServicesPage />} />
        <Route path="workspaces/:ws/vulns" element={<VulnsPage />} />
        <Route path="workspaces/:ws/vulns/:vulnId" element={<VulnDetailPage />} />
        <Route path="workspaces/:ws/tickets" element={<TicketsPage />} />
        <Route path="workspaces/:ws/tickets/:ticketId" element={<TicketDetailPage />} />
        <Route path="workspaces/:ws/todos" element={<TodosPage />} />
        <Route path="workspaces/:ws/exceptions" element={<ExceptionsPage />} />
        <Route path="workspaces/:ws/reports" element={<ReportsPage />} />
        <Route path="workspaces/:ws/members" element={<WorkspaceMembersPage />} />
        <Route path="workspaces/:ws/credentials" element={<CredentialsPage />} />
        <Route path="workspaces/:ws/knowledge-base" element={<KnowledgeBasePage />} />
        <Route path="workspaces/:ws/templates" element={<TemplatesPage />} />
        <Route path="workspaces/:ws/imports" element={<ImportsPage />} />
        <Route path="workspaces/:ws/queue" element={<QueuePage />} />
        <Route path="runners" element={<RunnersPage />} />
        <Route path="settings" element={<SettingsPage />} />
        <Route path="*" element={<Navigate to="/workspaces" replace />} />
      </Route>
    </Routes>
  )
}
