import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Card, Select, Space, Table, Tag, Typography } from 'antd'
import { ReloadOutlined } from '@ant-design/icons'
import { Link } from 'react-router-dom'
import { ticketApi } from '../api/endpoints'
import type { RemediationTicket, RemediationTicketStatus } from '../api/types'
import { useWorkspaceParam } from '../hooks/useWorkspaceParam'
import { t } from '../i18n/zhCN'
import { EmptyState, ErrorState, LoadingBlock, PageHeader } from '../components/common/States'
import { SeverityTag } from '../components/common/SeverityTag'

export function ticketStatusTag(status: RemediationTicketStatus) {
  const colorMap: Record<RemediationTicketStatus, string> = {
    open: 'blue',
    in_review: 'orange',
    rejected: 'red',
    closed: 'green',
  }
  return <Tag color={colorMap[status] ?? 'default'}>{t(`ticket.status.${status}`)}</Tag>
}

export default function TicketsPage() {
  const { workspaceName } = useWorkspaceParam()
  const [statusFilter, setStatusFilter] = useState<string | undefined>(undefined)

  const ticketsQuery = useQuery({
    queryKey: ['tickets', workspaceName, statusFilter],
    queryFn: () => ticketApi.list(workspaceName, statusFilter ? { status: statusFilter } : undefined),
    enabled: Boolean(workspaceName),
  })

  if (ticketsQuery.isLoading) return <LoadingBlock />
  if (ticketsQuery.isError) {
    return (
      <ErrorState
        message={(ticketsQuery.error as Error).message}
        onRetry={() => ticketsQuery.refetch()}
      />
    )
  }

  const rows = ticketsQuery.data?.rows ?? []

  return (
    <div>
      <PageHeader
        title={t('ticket.list.title')}
        subtitle={t('ticket.list.subtitle', { count: ticketsQuery.data?.count ?? 0 })}
        extra={
          <Space>
            <Select
              allowClear
              placeholder={t('ticket.col.status')}
              style={{ width: 140 }}
              value={statusFilter}
              onChange={(val) => setStatusFilter(val)}
              options={[
                { value: 'open', label: t('ticket.status.open') },
                { value: 'in_review', label: t('ticket.status.in_review') },
                { value: 'rejected', label: t('ticket.status.rejected') },
                { value: 'closed', label: t('ticket.status.closed') },
              ]}
            />
            <a
              role="button"
              tabIndex={0}
              aria-label={t('common.refresh')}
              onClick={() => ticketsQuery.refetch()}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') ticketsQuery.refetch()
              }}
            >
              <ReloadOutlined />
            </a>
          </Space>
        }
      />

      <Card>
        <Table<RemediationTicket>
          rowKey="id"
          dataSource={rows}
          loading={ticketsQuery.isFetching}
          scroll={{ x: 'max-content' }}
          locale={{
            emptyText: <EmptyState title={t('ticket.empty')} hint={t('ticket.emptyHint')} />,
          }}
          pagination={{ pageSize: 20, showSizeChanger: false }}
          columns={[
            {
              title: t('ticket.col.id'),
              dataIndex: 'id',
              width: 80,
              render: (id: number) => `#${id}`,
            },
            {
              title: t('ticket.col.title'),
              dataIndex: 'title',
              render: (title: string, record) => (
                <Link to={`/workspaces/${workspaceName}/tickets/${record.id}`}>{title}</Link>
              ),
            },
            {
              title: t('ticket.col.vuln'),
              key: 'vuln',
              render: (_, record) => (
                <Space size={6}>
                  {record.vulnerability_severity ? (
                    <SeverityTag severity={record.vulnerability_severity} />
                  ) : null}
                  <Link to={`/workspaces/${workspaceName}/vulns/${record.vulnerability_id}`}>
                    {record.vulnerability_name || `#${record.vulnerability_id}`}
                  </Link>
                </Space>
              ),
            },
            {
              title: t('ticket.col.status'),
              dataIndex: 'status',
              width: 110,
              render: (status: RemediationTicketStatus) => ticketStatusTag(status),
            },
            {
              title: t('ticket.col.assignee'),
              dataIndex: 'assignee_username',
              width: 120,
            },
            {
              title: t('ticket.col.reviewer'),
              dataIndex: 'reviewer_username',
              width: 120,
            },
            {
              title: t('ticket.col.dueDate'),
              dataIndex: 'due_date',
              width: 170,
              render: (value: string) =>
                value ? new Date(value).toLocaleString('zh-CN') : <Typography.Text type="secondary">-</Typography.Text>,
            },
            {
              title: t('ticket.col.updatedAt'),
              dataIndex: 'update_date',
              width: 170,
              render: (value: string | null | undefined) =>
                value ? new Date(value).toLocaleString('zh-CN') : '-',
            },
          ]}
        />
      </Card>
    </div>
  )
}
