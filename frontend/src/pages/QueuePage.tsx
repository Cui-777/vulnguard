import { useQuery } from '@tanstack/react-query'
import { Card, Table, Tag, Typography } from 'antd'
import { importApi } from '../api/endpoints'
import type { Command } from '../api/types'
import { useWorkspaceParam } from '../hooks/useWorkspaceParam'
import { t } from '../i18n/zhCN'
import { commandStatus, formatDateTime, formatDuration, importSourceLabel } from '../utils/format'
import { EmptyState, ErrorState, LoadingBlock, PageHeader } from '../components/common/States'

export default function QueuePage() {
  const { workspaceName } = useWorkspaceParam()

  const query = useQuery({
    queryKey: ['commands', workspaceName],
    queryFn: () => importApi.commands(workspaceName),
    enabled: Boolean(workspaceName),
    refetchInterval: 5000,
  })

  if (query.isLoading) return <LoadingBlock />
  if (query.isError) {
    return <ErrorState message={(query.error as Error).message} onRetry={() => query.refetch()} />
  }

  const rows = query.data?.rows ?? []

  const columns = [
    { title: '#', dataIndex: 'id', key: 'id', width: 70 },
    {
      title: t('queue.col.command'),
      dataIndex: 'command',
      key: 'command',
      render: (value: string) => (
        <span className="vg-truncate" style={{ display: 'inline-block', maxWidth: 320 }} title={value}>
          {value || '-'}
        </span>
      ),
    },
    { title: t('queue.col.tool'), dataIndex: 'tool', key: 'tool', render: (value: string) => value || '-' },
    {
      title: t('queue.col.source'),
      dataIndex: 'import_source',
      key: 'import_source',
      render: (value: string) => importSourceLabel(value),
    },
    {
      title: t('queue.col.status'),
      key: 'status',
      width: 120,
      render: (_: unknown, record: Command) => {
        const status = commandStatus(record)
        return <Tag color={status.color}>{status.label}</Tag>
      },
    },
    {
      title: t('queue.col.startedAt'),
      dataIndex: 'itime',
      key: 'itime',
      width: 190,
      render: (value: number) => formatDateTime(value),
    },
    {
      title: t('queue.col.duration'),
      dataIndex: 'duration',
      key: 'duration',
      width: 110,
      render: (value: number | string) => formatDuration(value),
    },
    {
      title: t('queue.col.user'),
      dataIndex: 'user',
      key: 'user',
      width: 120,
      render: (value: string) => value || '-',
    },
  ]

  return (
    <div>
      <PageHeader title={t('queue.title')} subtitle={t('queue.subtitle')} />

      <Card>
        <Typography.Paragraph type="secondary">{t('queue.subtitle')}</Typography.Paragraph>
        <Table
          rowKey="id"
          columns={columns}
          dataSource={rows}
          loading={query.isFetching}
          scroll={{ x: 'max-content' }}
          locale={{ emptyText: <EmptyState title={t('queue.empty')} /> }}
          pagination={{ pageSize: 20, showSizeChanger: false, showTotal: (value) => t('common.total', { count: value }) }}
        />
      </Card>
    </div>
  )
}
