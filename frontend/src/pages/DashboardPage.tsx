import { useMemo } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Card, Col, Row, Statistic, Table, Typography } from 'antd'
import { Link } from 'react-router-dom'
import { hostApi, credentialApi, serviceApi, vulnApi, workspaceApi } from '../api/endpoints'
import { useWorkspaceParam } from '../hooks/useWorkspaceParam'
import { useAuth } from '../auth/AuthContext'
import { t, severityLabel, severityColor } from '../i18n/zhCN'
import { EmptyState, ErrorState, LoadingBlock, PageHeader } from '../components/common/States'
import { SeverityBar, SeverityTag } from '../components/common/SeverityTag'

/** /vulns/count?group_by=severity 返回的是缩写值（medium→med）。 */
const SEVERITY_ORDER = ['critical', 'high', 'med', 'low', 'info', 'unclassified']

export default function DashboardPage() {
  const { workspaceName } = useWorkspaceParam()
  const { session } = useAuth()

  const vulnCountQuery = useQuery({
    queryKey: ['vulns', workspaceName, 'count', 'severity'],
    queryFn: () => vulnApi.count(workspaceName, 'severity'),
    enabled: Boolean(workspaceName),
  })

  const hostCountQuery = useQuery({
    queryKey: ['hosts', workspaceName, 'count', 'os'],
    queryFn: () => hostApi.count(workspaceName, 'os'),
    enabled: Boolean(workspaceName),
  })

  const serviceCountQuery = useQuery({
    queryKey: ['services', workspaceName, 'count'],
    queryFn: () => serviceApi.list(workspaceName, 1, 1),
    enabled: Boolean(workspaceName),
  })

  const credentialCountQuery = useQuery({
    queryKey: ['credentials', workspaceName, 'count'],
    queryFn: () => credentialApi.list(workspaceName, 1, 1),
    enabled: Boolean(workspaceName),
  })

  const recentQuery = useQuery({
    queryKey: ['vulns', workspaceName, 'recent'],
    queryFn: () =>
      vulnApi.filter(workspaceName, {
        filters: [],
        order_by: [{ field: 'update_date', direction: 'desc' }],
        limit: 10,
        offset: 0,
      }),
    enabled: Boolean(workspaceName),
  })

  const activitiesQuery = useQuery({
    queryKey: ['activities', workspaceName],
    queryFn: () => workspaceApi.activities(workspaceName),
    enabled: Boolean(workspaceName),
  })

  const severityData = useMemo(() => {
    const groups = vulnCountQuery.data?.groups ?? []
    const map = new Map(groups.map((group) => [group.name, group.count]))
    return SEVERITY_ORDER.map((name) => ({
      name,
      count: map.get(name) ?? 0,
      label: severityLabel(name),
      color: severityColor(name),
    }))
  }, [vulnCountQuery.data])

  const totalVulns = severityData.reduce((sum, item) => sum + item.count, 0)
  const totalHosts = hostCountQuery.data?.total_count ?? 0

  if (vulnCountQuery.isLoading) return <LoadingBlock />
  if (vulnCountQuery.isError) {
    return (
      <ErrorState message={(vulnCountQuery.error as Error).message} onRetry={() => vulnCountQuery.refetch()} />
    )
  }

  const recentRows = recentQuery.data?.rows ?? []
  const activityRows = activitiesQuery.data?.rows ?? []

  return (
    <div>
      <PageHeader
        title={t('dashboard.title')}
        subtitle={t('dashboard.welcome', { name: session?.name ?? '' })}
      />

      <Row gutter={[16, 16]}>
        <Col xs={24} sm={12} lg={6}>
          <Card className="vg-stat-card">
            <Statistic title={t('dashboard.totalHosts')} value={totalHosts} />
          </Card>
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <Card className="vg-stat-card">
            <Statistic title={t('dashboard.totalVulns')} value={totalVulns} />
          </Card>
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <Card className="vg-stat-card">
            <Statistic title={t('dashboard.totalServices')} value={serviceCountQuery.data?.count ?? 0} />
          </Card>
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <Card className="vg-stat-card">
            <Statistic
              title={t('dashboard.totalCredentials')}
              value={credentialCountQuery.data?.count ?? 0}
            />
          </Card>
        </Col>
      </Row>

      <Row gutter={[16, 16]} style={{ marginTop: 16 }}>
        <Col xs={24} lg={12}>
          <Card title={t('dashboard.severityDistribution')} extra={<Typography.Text type="secondary">{t('dashboard.severityDistributionDesc')}</Typography.Text>}>
            {totalVulns === 0 ? (
              <EmptyState title={t('dashboard.noData')} hint={t('dashboard.noDataHint')} />
            ) : (
              <SeverityBar data={severityData} />
            )}
          </Card>
        </Col>

        <Col xs={24} lg={12}>
          <Card title={t('dashboard.recentVulns')} extra={<Typography.Text type="secondary">{t('dashboard.recentVulnsDesc')}</Typography.Text>}>
            {recentRows.length === 0 ? (
              <EmptyState title={t('empty.vulns')} hint={t('dashboard.noDataHint')} />
            ) : (
              <Table
                rowKey="id"
                size="small"
                pagination={false}
                dataSource={recentRows}
                columns={[
                  {
                    title: t('vuln.col.severity'),
                    dataIndex: 'severity',
                    width: 90,
                    render: (severity: string) => <SeverityTag severity={severity} />,
                  },
                  {
                    title: t('vuln.col.name'),
                    dataIndex: 'name',
                    render: (name: string, record: any) => (
                      <Link to={`/workspaces/${workspaceName}/vulns/${record.id}`}>{name}</Link>
                    ),
                  },
                  {
                    title: t('vuln.col.updated'),
                    dataIndex: 'update_date',
                    width: 170,
                    render: (value: string) => new Date(value).toLocaleString('zh-CN'),
                  },
                ]}
              />
            )}
          </Card>
        </Col>
      </Row>

      <Row gutter={[16, 16]} style={{ marginTop: 16 }}>
        <Col xs={24}>
          <Card title={t('dashboard.recentActivity')}>
            {activityRows.length === 0 ? (
              <EmptyState title={t('queue.empty')} />
            ) : (
              <Table
                rowKey="_id"
                size="small"
                pagination={{ pageSize: 8, showSizeChanger: false }}
                dataSource={activityRows}
                columns={[
                  { title: t('queue.col.command'), dataIndex: 'command' },
                  { title: t('queue.col.tool'), dataIndex: 'tool' },
                  { title: t('queue.col.source'), dataIndex: 'import_source' },
                  {
                    title: t('queue.col.startedAt'),
                    dataIndex: 'date',
                    width: 200,
                    render: (value: number) =>
                      value ? new Date(value).toLocaleString('zh-CN') : '-',
                  },
                ]}
              />
            )}
          </Card>
        </Col>
      </Row>
    </div>
  )
}
