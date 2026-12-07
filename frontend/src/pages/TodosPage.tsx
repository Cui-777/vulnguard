import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Card, Col, Row, Select, Space, Statistic, Table, Tabs, Tag, Typography } from 'antd'
import { ReloadOutlined } from '@ant-design/icons'
import { Link } from 'react-router-dom'
import { todoApi } from '../api/endpoints'
import type { RemediationTicket, TicketExtensionRequest, WorkspaceTodos } from '../api/types'
import { useWorkspaceParam } from '../hooks/useWorkspaceParam'
import { t } from '../i18n/zhCN'
import { EmptyState, ErrorState, LoadingBlock, PageHeader } from '../components/common/States'
import { SeverityTag } from '../components/common/SeverityTag'
import { ticketStatusTag } from './TicketsPage'

export default function TodosPage() {
  const { workspaceName } = useWorkspaceParam()
  const [dueSoonHours, setDueSoonHours] = useState(72)

  const todosQuery = useQuery({
    queryKey: ['todos', workspaceName, dueSoonHours],
    queryFn: () => todoApi.get(workspaceName, dueSoonHours),
    enabled: Boolean(workspaceName),
  })

  if (todosQuery.isLoading) return <LoadingBlock />
  if (todosQuery.isError) {
    return (
      <ErrorState
        message={(todosQuery.error as Error).message}
        onRetry={() => todosQuery.refetch()}
      />
    )
  }

  const data = todosQuery.data
  if (!data) return <EmptyState title="暂无待办" />

  const ticketColumns = [
    {
      title: '编号',
      dataIndex: 'id',
      width: 80,
      render: (id: number) => `#${id}`,
    },
    {
      title: '工单标题',
      dataIndex: 'title',
      render: (title: string, record: RemediationTicket) => (
        <Link to={`/workspaces/${workspaceName}/tickets/${record.id}`}>{title}</Link>
      ),
    },
    {
      title: '关联漏洞',
      key: 'vuln',
      render: (_: unknown, record: RemediationTicket) => (
        <Space size={6}>
          {record.vulnerability_severity ? <SeverityTag severity={record.vulnerability_severity} /> : null}
          <Link to={`/workspaces/${workspaceName}/vulns/${record.vulnerability_id}`}>
            {record.vulnerability_name || `#${record.vulnerability_id}`}
          </Link>
        </Space>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 100,
      render: (status: RemediationTicket['status']) => ticketStatusTag(status),
    },
    { title: '整改人', dataIndex: 'assignee_username', width: 110 },
    { title: '复核人', dataIndex: 'reviewer_username', width: 110 },
    {
      title: '截止时间',
      dataIndex: 'due_date',
      width: 170,
      render: (val: string) => (val ? new Date(val).toLocaleString('zh-CN') : '-'),
    },
  ]

  return (
    <div>
      <PageHeader
        title={t('nav.todos')}
        subtitle={`当前工作区角色：${t(`member.role.${data.role}`)}（仅展示本角色权限范围内的待办事项）`}
        extra={
          <Space>
            <Select
              value={dueSoonHours}
              style={{ width: 150 }}
              onChange={(v) => setDueSoonHours(v)}
              options={[
                { value: 24, label: '即将到期：24 小时内' },
                { value: 72, label: '即将到期：72 小时内' },
                { value: 168, label: '即将到期：7 天内' },
              ]}
            />
            <a
              role="button"
              tabIndex={0}
              aria-label={t('common.refresh')}
              onClick={() => todosQuery.refetch()}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') todosQuery.refetch()
              }}
            >
              <ReloadOutlined />
            </a>
          </Space>
        }
      />

      <Row gutter={[12, 12]} style={{ marginBottom: 16 }}>
        <Col xs={12} sm={8} lg={4}>
          <Card size="small">
            <Statistic title="已超期" value={data.summary.overdue} valueStyle={{ color: '#cf1322' }} />
          </Card>
        </Col>
        <Col xs={12} sm={8} lg={5}>
          <Card size="small">
            <Statistic title="即将到期" value={data.summary.due_soon} valueStyle={{ color: '#d46b08' }} />
          </Card>
        </Col>
        <Col xs={12} sm={8} lg={5}>
          <Card size="small">
            <Statistic title="待复核" value={data.summary.pending_review} valueStyle={{ color: '#1677ff' }} />
          </Card>
        </Col>
        <Col xs={12} sm={12} lg={5}>
          <Card size="small">
            <Statistic title="待审批延期" value={data.summary.pending_extensions} />
          </Card>
        </Col>
        <Col xs={12} sm={12} lg={5}>
          <Card size="small">
            <Statistic title="待审批白名单" value={data.summary.pending_exceptions} />
          </Card>
        </Col>
      </Row>

      <Card>
        <Tabs
          items={[
            {
              key: 'overdue',
              label: `已超期 (${data.overdue.length})`,
              children: (
                <Table<RemediationTicket>
                  rowKey="id"
                  size="small"
                  pagination={{ pageSize: 15, showSizeChanger: false }}
                  dataSource={data.overdue}
                  columns={ticketColumns}
                  locale={{ emptyText: <EmptyState title="暂无超期工单" /> }}
                />
              ),
            },
            {
              key: 'due_soon',
              label: `即将到期 (${data.due_soon.length})`,
              children: (
                <Table<RemediationTicket>
                  rowKey="id"
                  size="small"
                  pagination={{ pageSize: 15, showSizeChanger: false }}
                  dataSource={data.due_soon}
                  columns={ticketColumns}
                  locale={{ emptyText: <EmptyState title="暂无即将到期工单" /> }}
                />
              ),
            },
            {
              key: 'pending_review',
              label: `待复核 (${data.pending_review.length})`,
              children: (
                <Table<RemediationTicket>
                  rowKey="id"
                  size="small"
                  pagination={{ pageSize: 15, showSizeChanger: false }}
                  dataSource={data.pending_review}
                  columns={ticketColumns}
                  locale={{ emptyText: <EmptyState title="暂无待复核工单" /> }}
                />
              ),
            },
            {
              key: 'pending_extensions',
              label: `待审批延期 (${data.pending_extensions.length})`,
              children: (
                <Table<TicketExtensionRequest>
                  rowKey="id"
                  size="small"
                  pagination={{ pageSize: 15, showSizeChanger: false }}
                  dataSource={data.pending_extensions}
                  locale={{ emptyText: <EmptyState title="暂无待审批延期申请" /> }}
                  columns={[
                    {
                      title: '工单',
                      key: 'ticket',
                      render: (_, ext) => (
                        <Link to={`/workspaces/${workspaceName}/tickets/${ext.ticket_id}`}>
                          #{ext.ticket_id} {ext.ticket_title || ''}
                        </Link>
                      ),
                    },
                    { title: '申请人', dataIndex: 'requested_by_username', width: 110 },
                    {
                      title: '原截止时间',
                      dataIndex: 'old_due_date',
                      width: 170,
                      render: (v: string) => new Date(v).toLocaleString('zh-CN'),
                    },
                    {
                      title: '申请新截止时间',
                      dataIndex: 'requested_due_date',
                      width: 170,
                      render: (v: string) => new Date(v).toLocaleString('zh-CN'),
                    },
                    { title: '延期原因', dataIndex: 'reason' },
                  ]}
                />
              ),
            },
            {
              key: 'pending_exceptions',
              label: `待审批白名单 (${data.pending_exceptions.length})`,
              children: (
                <Table
                  rowKey="id"
                  size="small"
                  pagination={{ pageSize: 15, showSizeChanger: false }}
                  dataSource={data.pending_exceptions}
                  locale={{ emptyText: <EmptyState title="暂无待审批白名单" /> }}
                  columns={[
                    {
                      title: '编号',
                      dataIndex: 'id',
                      width: 80,
                      render: (id: number) => (
                        <Link to={`/workspaces/${workspaceName}/exceptions`}>#{id}</Link>
                      ),
                    },
                    {
                      title: '类型',
                      dataIndex: 'exception_type',
                      width: 110,
                      render: (v: string) => <Tag>{v}</Tag>,
                    },
                    { title: '申请人', dataIndex: 'requested_by_username', width: 110 },
                    {
                      title: '适用范围',
                      key: 'scope',
                      render: (_: unknown, row: WorkspaceTodos['pending_exceptions'][number]) => (
                        <Typography.Text>
                          {row.scope_type === 'vulnerability'
                            ? `漏洞 #${row.vulnerability_id} ${row.vulnerability_name || ''}`
                            : row.scope_type === 'host_vuln'
                              ? `主机 ${row.host_ip} / ${row.match_vuln_name}`
                              : `业务系统 ${row.business_unit} / ${row.match_vuln_name}`}
                        </Typography.Text>
                      ),
                    },
                    { title: '原因', dataIndex: 'reason' },
                    {
                      title: '有效期至',
                      dataIndex: 'expires_at',
                      width: 170,
                      render: (v: string) => new Date(v).toLocaleString('zh-CN'),
                    },
                  ]}
                />
              ),
            },
          ]}
        />
      </Card>
    </div>
  )
}
