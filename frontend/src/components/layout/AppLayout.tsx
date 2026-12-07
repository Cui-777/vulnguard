import { useMemo, useState } from 'react'
import { Link, Outlet, useLocation, useNavigate, useParams } from 'react-router-dom'
import { Avatar, Dropdown, Layout, Menu, Select, Space, Tag, Tooltip, Typography, theme } from 'antd'
import {
  ApiOutlined,
  AppstoreOutlined,
  AuditOutlined,
  BankOutlined,
  BarChartOutlined,
  BellOutlined,
  CloudServerOutlined,
  DashboardOutlined,
  DatabaseOutlined,
  FileSearchOutlined,
  KeyOutlined,
  LogoutOutlined,
  MenuFoldOutlined,
  MenuUnfoldOutlined,
  ProfileOutlined,
  SafetyCertificateOutlined,
  ScheduleOutlined,
  SolutionOutlined,
  TeamOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons'
import { useAuth } from '../../auth/AuthContext'
import { useWorkspace } from '../../workspace/WorkspaceContext'
import { useThemeMode } from '../../theme/ThemeProvider'
import { t } from '../../i18n/zhCN'
import BrandMark from './BrandMark'

const { Header, Sider, Content } = Layout

export default function AppLayout() {
  const location = useLocation()
  const navigate = useNavigate()
  const params = useParams()
  const { session, logout } = useAuth()
  const { workspaces, current, select } = useWorkspace()
  const { mode, toggle } = useThemeMode()
  const [collapsed, setCollapsed] = useState(false)
  const { token } = theme.useToken()

  const workspaceName = params.ws || current?.name || ''

  const menuItems = useMemo(() => {
    const workspaceMenu = (key: string, icon: JSX.Element, label: string) => ({
      key,
      icon,
      disabled: !workspaceName,
      label: workspaceName ? <Link to={`/workspaces/${workspaceName}/${key}`}>{label}</Link> : label,
    })
    return [
      {
        key: 'workspaces',
        icon: <BankOutlined />,
        label: <Link to="/workspaces">{t('nav.workspaces')}</Link>,
      },
      {
        key: 'workspace-section',
        type: 'group' as const,
        label: t('nav.section.workspace'),
        children: [
          workspaceMenu('dashboard', <DashboardOutlined />, t('nav.dashboard')),
          workspaceMenu('hosts', <CloudServerOutlined />, t('nav.assets')),
          workspaceMenu('services', <ApiOutlined />, t('nav.services')),
          workspaceMenu('vulns', <AuditOutlined />, t('nav.vulnerabilities')),
          workspaceMenu('tickets', <SolutionOutlined />, t('nav.tickets')),
          workspaceMenu('todos', <BellOutlined />, t('nav.todos')),
          workspaceMenu('exceptions', <SafetyCertificateOutlined />, t('nav.exceptions')),
          workspaceMenu('reports', <BarChartOutlined />, t('nav.reports')),
          workspaceMenu('members', <TeamOutlined />, t('nav.members')),
          workspaceMenu('credentials', <KeyOutlined />, t('nav.credentials')),
        ],
      },
      {
        key: 'knowledge-section',
        type: 'group' as const,
        label: t('nav.section.manage'),
        children: [
          workspaceMenu('knowledge-base', <FileSearchOutlined />, t('nav.knowledgeBase')),
          workspaceMenu('templates', <AppstoreOutlined />, t('nav.templates')),
          workspaceMenu('imports', <DatabaseOutlined />, t('nav.imports')),
          workspaceMenu('queue', <ScheduleOutlined />, t('nav.processingQueue')),
        ],
      },
      {
        key: 'system-section',
        type: 'group' as const,
        label: t('nav.section.admin'),
        children: [
          {
            key: 'runners',
            icon: <ThunderboltOutlined />,
            label: <Link to="/runners">{t('nav.runners')}</Link>,
          },
          {
            key: 'settings',
            icon: <ProfileOutlined />,
            label: <Link to="/settings">{t('nav.settings')}</Link>,
          },
        ],
      },
    ]
  }, [workspaceName])

  const selectedKeys = useMemo(() => {
    const path = location.pathname
    if (path.startsWith('/settings')) return ['settings']
    if (path.startsWith('/runners')) return ['runners']
    if (path.startsWith('/workspaces') && path.split('/').length === 2) return ['workspaces']
    const map: Record<string, string> = {
      dashboard: 'dashboard',
      hosts: 'hosts',
      services: 'services',
      vulns: 'vulns',
      tickets: 'tickets',
      todos: 'todos',
      exceptions: 'exceptions',
      reports: 'reports',
      members: 'members',
      credentials: 'credentials',
      'knowledge-base': 'knowledge-base',
      templates: 'templates',
      imports: 'imports',
      queue: 'queue',
    }
    const segment = path.split('/')[3]
    return map[segment] ? [map[segment]] : []
  }, [location.pathname])

  const userMenu = {
    items: [
      { key: 'settings', icon: <ProfileOutlined />, label: t('nav.settings') },
      { type: 'divider' as const },
      { key: 'logout', icon: <LogoutOutlined />, label: t('settings.logout') },
    ],
    onClick: async ({ key }: { key: string }) => {
      if (key === 'settings') navigate('/settings')
      if (key === 'logout') {
        await logout()
        navigate('/login', { replace: true })
      }
    },
  }

  return (
    <Layout style={{ minHeight: '100vh' }}>
      <Sider
        collapsible
        collapsed={collapsed}
        trigger={null}
        width={232}
        theme="light"
        aria-label={t('a11y.mainNav')}
        style={{ borderRight: '1px solid rgba(0,0,0,0.06)' }}
      >
        <div style={{ padding: '16px 16px 10px', borderBottom: '1px solid rgba(0,0,0,0.06)' }}>
          <Link to="/workspaces" aria-label={t('app.name')}>
            <BrandMark collapsed={collapsed} />
          </Link>
        </div>
        <Menu
          mode="inline"
          items={menuItems}
          selectedKeys={selectedKeys}
          style={{ borderInlineEnd: 'none', paddingTop: 8 }}
        />
      </Sider>

      <Layout>
        <Header
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 16,
            background: token.colorBgContainer,
            borderBottom: '1px solid rgba(0,0,0,0.06)',
          }}
        >
          <Space size="middle" style={{ minWidth: 0 }}>
            <Tooltip title={collapsed ? t('common.expand') : t('common.collapse')}>
              <a
                role="button"
                tabIndex={0}
                aria-label={collapsed ? t('common.expand') : t('common.collapse')}
                onClick={() => setCollapsed((value) => !value)}
                onKeyDown={(event) => {
                  if (event.key === 'Enter' || event.key === ' ') setCollapsed((value) => !value)
                }}
              >
                {collapsed ? <MenuUnfoldOutlined /> : <MenuFoldOutlined />}
              </a>
            </Tooltip>

            <Space size={6} style={{ minWidth: 0 }}>
              <Typography.Text type="secondary" style={{ whiteSpace: 'nowrap' }}>
                {t('a11y.workspaceSwitcher')}
              </Typography.Text>
              <Select
                aria-label={t('a11y.workspaceSwitcher')}
                value={workspaceName || undefined}
                placeholder={t('workspace.none')}
                style={{ minWidth: 200, maxWidth: 280 }}
                onChange={(value) => {
                  select(value)
                  navigate(`/workspaces/${value}/dashboard`)
                }}
                options={workspaces.map((ws) => ({
                  value: ws.name,
                  label: (
                    <Space>
                      <span className="vg-truncate">{ws.name}</span>
                      {ws.readonly ? <Tag color="orange">{t('workspace.readOnly')}</Tag> : null}
                    </Space>
                  ),
                }))}
              />
            </Space>
          </Space>

          <Space size="middle">
            <Tooltip title={t('settings.theme')}>
              <a
                role="button"
                tabIndex={0}
                aria-label={t('settings.theme')}
                onClick={toggle}
                onKeyDown={(event) => {
                  if (event.key === 'Enter' || event.key === ' ') toggle()
                }}
              >
                {mode === 'dark' ? '🌙' : '☀️'}
              </a>
            </Tooltip>
            <Dropdown menu={userMenu} trigger={['click']} placement="bottomRight">
              <Space style={{ cursor: 'pointer' }} aria-label={t('a11y.userMenu')}>
                <Avatar size="small" style={{ background: token.colorPrimary }}>
                  {session?.name?.slice(0, 1)?.toUpperCase() ?? 'V'}
                </Avatar>
                <span className="vg-truncate">{session?.name}</span>
              </Space>
            </Dropdown>
          </Space>
        </Header>

        <Content style={{ padding: 20, overflow: 'auto' }} role="main" aria-label={t('a11y.mainContent')}>
          <Outlet />
        </Content>
      </Layout>
    </Layout>
  )
}
