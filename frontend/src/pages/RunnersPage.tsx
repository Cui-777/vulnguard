import { useQuery } from '@tanstack/react-query'
import { Alert, Card, Table, Tag, Typography } from 'antd'
import { runnerApi } from '../api/endpoints'
import type { Agent, AgentExecution } from '../api/types'
import { t } from '../i18n/zhCN'
import { EmptyState, ErrorState, LoadingBlock, PageHeader } from '../components/common/States'

export default function RunnersPage() {
  const agentsQuery = useQuery({
    queryKey: ['agents'],
    queryFn: () => runnerApi.agents(1, 100),
    refetchInterval: 15000,
  })

  const executionsQuery = useQuery({
    queryKey: ['agent_executions'],
    queryFn: () => runnerApi.executions(1, 100),
    refetchInterval: 15000,
  })

  if (agentsQuery.isLoading) return <LoadingBlock />
  if (agentsQuery.isError) {
    return <ErrorState message={(agentsQuery.error as Error).message} onRetry={() => agentsQuery.refetch()} />
  }

  const agentColumns = [
    { title: t('runner.col.name'), dataIndex: 'name', key: 'name' },
    {
      title: t('runner.col.description'),
      dataIndex: 'description',
      key: 'description',
      render: (v: string) => v || '-',
    },
    {
      title: t('runner.col.status'),
      dataIndex: 'status',
      key: 'status',
      width: 120,
      render: (value: string, record: Agent) => (
        <Tag color={record.is_online ? 'green' : 'default'}>
          {record.is_online ? t('runner.status.online') : value || t('runner.status.offline')}
        </Tag>
      ),
    },
    {
      title: t('runner.col.creator'),
      dataIndex: 'creator',
      key: 'creator',
      width: 120,
      render: (v: string) => v || '-',
    },
    {
      title: t('runner.col.lastSeen'),
      dataIndex: 'last_run',
      key: 'last_run',
      width: 190,
      render: (value: string) => (value ? new Date(value).toLocaleString('zh-CN') : '-'),
    },
  ]

  const executionColumns = [
    { title: '#', dataIndex: 'id', key: 'id', width: 80 },
    {
      title: t('runner.exec.col.agent'),
      dataIndex: 'agent_name',
      key: 'agent_name',
      render: (value: string) => value || '-',
    },
    { title: t('runner.exec.col.tool'), dataIndex: 'tool', key: 'tool', render: (v: string) => v || '-' },
    { title: t('runner.exec.col.type'), dataIndex: 'type', key: 'type', render: (v: string) => v || '-' },
    {
      title: t('runner.exec.col.status'),
      key: 'status',
      width: 120,
      render: (_: unknown, record: AgentExecution) => (
        <Tag color={record.successful ? 'green' : record.running ? 'blue' : 'default'}>
          {record.successful
            ? t('runner.exec.status.success')
            : record.running
              ? t('runner.exec.status.running')
              : t('runner.exec.status.failed')}
        </Tag>
      ),
    },
    {
      title: t('runner.exec.col.startedAt'),
      dataIndex: 'create_date',
      key: 'create_date',
      width: 190,
      render: (value: string) => (value ? new Date(value).toLocaleString('zh-CN') : '-'),
    },
    {
      title: t('runner.exec.col.finishedAt'),
      dataIndex: 'end_date',
      key: 'end_date',
      width: 190,
      render: (value: string) => (value ? new Date(value).toLocaleString('zh-CN') : '-'),
    },
  ]

  const agents = agentsQuery.data?.rows ?? []
  const executions = executionsQuery.data?.rows ?? []

  return (
    <div>
      <PageHeader title={t('runner.title')} subtitle={t('runner.subtitle')} />

      <Alert
        type="info"
        showIcon
        message={t('runner.upgradeRequired')}
        description={<Typography.Text type="secondary">{t('runner.emptyHint')}</Typography.Text>}
        style={{ marginBottom: 16 }}
      />

      <Card title={t('runner.title')} style={{ marginBottom: 16 }}>
        {agents.length === 0 ? (
          <EmptyState title={t('runner.empty')} hint={t('runner.emptyHint')} />
        ) : (
          <Table
            rowKey="id"
            columns={agentColumns}
            dataSource={agents as Agent[]}
            scroll={{ x: 'max-content' }}
            pagination={false}
          />
        )}
      </Card>

      <Card title={t('runner.executions')}>
        {executions.length === 0 ? (
          <EmptyState title={t('queue.empty')} />
        ) : (
          <Table
            rowKey="id"
            columns={executionColumns}
            dataSource={executions as AgentExecution[]}
            scroll={{ x: 'max-content' }}
            pagination={{ pageSize: 10, showSizeChanger: false, showTotal: (value) => t('common.total', { count: value }) }}
          />
        )}
      </Card>
    </div>
  )
}
