import { useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { Alert, App, Button, Card, Col, Row, Select, Space, Statistic, Table, Tag, Typography } from 'antd'
import { DownloadOutlined, ReloadOutlined } from '@ant-design/icons'
import { Link } from 'react-router-dom'
import { reportApi } from '../api/endpoints'
import type { RemediationReportGroup, RemediationReportLedgerRow } from '../api/types'
import { useWorkspaceParam } from '../hooks/useWorkspaceParam'
import { SEVERITY_OPTIONS, VULN_STATUS_OPTIONS, t } from '../i18n/zhCN'
import { EmptyState, ErrorState, LoadingBlock, PageHeader } from '../components/common/States'
import { SeverityTag, VulnStatusTag } from '../components/common/SeverityTag'

export default function ReportsPage() {
  const { workspaceName } = useWorkspaceParam()
  const { message } = App.useApp()
  const [businessUnit, setBusinessUnit] = useState<string | undefined>(undefined)
  const [severity, setSeverity] = useState<string | undefined>(undefined)
  const [status, setStatus] = useState<string | undefined>(undefined)

  const reportQuery = useQuery({
    queryKey: ['remediation-report', workspaceName, businessUnit, severity, status],
    queryFn: () =>
      reportApi.remediation(workspaceName, {
        business_unit: businessUnit,
        severity,
        status,
      }),
    enabled: Boolean(workspaceName),
  })

  const exportMutation = useMutation({
    mutationFn: () =>
      reportApi.exportRemediationCsv(workspaceName, {
        business_unit: businessUnit,
        severity,
        status,
      }),
    onSuccess: (filename) => message.success(`${t('export.success')}：${filename}`),
    onError: (err: Error) => message.error(`${t('export.failed')}：${err.message}`),
  })

  if (reportQuery.isLoading) return <LoadingBlock />
  if (reportQuery.isError) {
    return <ErrorState message={(reportQuery.error as Error).message} onRetry={() => reportQuery.refetch()} />
  }

  const report = reportQuery.data
  if (!report) return <EmptyState title="暂无报表数据" />

  const buOptions = report.by_business_unit.map((g) => ({
    value: g.business_unit,
    label: g.business_unit,
  }))

  return (
    <div>
      <PageHeader
        title={t('nav.reports')}
        subtitle="按资产业务系统归属汇总待整改、超期、已关闭、重复出现与白名单豁免情况"
        extra={
          <Space wrap>
            <Select
              allowClear
              placeholder="按业务归属筛选"
              style={{ width: 180 }}
              value={businessUnit}
              onChange={(v) => setBusinessUnit(v)}
              options={buOptions}
            />
            <Select
              allowClear
              placeholder="严重等级"
              style={{ width: 120 }}
              value={severity}
              onChange={(v) => setSeverity(v)}
              options={SEVERITY_OPTIONS.map((o) => ({ value: o.value, label: o.label }))}
            />
            <Select
              allowClear
              placeholder="漏洞状态"
              style={{ width: 130 }}
              value={status}
              onChange={(v) => setStatus(v)}
              options={VULN_STATUS_OPTIONS}
            />
            <Button
              type="primary"
              icon={<DownloadOutlined />}
              loading={exportMutation.isPending}
              onClick={() => exportMutation.mutate()}
            >
              导出整改台账 CSV
            </Button>
            <Button icon={<ReloadOutlined />} onClick={() => reportQuery.refetch()}>
              {t('common.refresh')}
            </Button>
          </Space>
        }
      />

      <Row gutter={[12, 12]} style={{ marginBottom: 16 }}>
        <Col xs={12} sm={8} lg={4}>
          <Card size="small">
            <Statistic title="漏洞总数" value={report.totals.total_vulns} />
          </Card>
        </Col>
        <Col xs={12} sm={8} lg={4}>
          <Card size="small">
            <Statistic title="待整改" value={report.totals.pending_remediation} valueStyle={{ color: '#1677ff' }} />
          </Card>
        </Col>
        <Col xs={12} sm={8} lg={4}>
          <Card size="small">
            <Statistic title="已超期" value={report.totals.overdue} valueStyle={{ color: '#cf1322' }} />
          </Card>
        </Col>
        <Col xs={12} sm={8} lg={4}>
          <Card size="small">
            <Statistic title="已关闭" value={report.totals.closed} valueStyle={{ color: '#389e0d' }} />
          </Card>
        </Col>
        <Col xs={12} sm={8} lg={4}>
          <Card size="small">
            <Statistic title="重复出现" value={report.totals.recurring} valueStyle={{ color: '#d46b08' }} />
          </Card>
        </Col>
        <Col xs={12} sm={8} lg={4}>
          <Card size="small">
            <Statistic title="有效白名单" value={report.totals.exempted} />
          </Card>
        </Col>
      </Row>

      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 16 }}
        message="统计口径说明"
        description={
          <Space direction="vertical" size={2}>
            {Object.entries(report.criteria).map(([key, text]) => (
              <Typography.Text key={key} style={{ fontSize: 12 }}>
                • {text}
              </Typography.Text>
            ))}
          </Space>
        }
      />

      <Card title="按业务系统汇总" style={{ marginBottom: 16 }}>
        <Table<RemediationReportGroup>
          rowKey="business_unit"
          size="small"
          pagination={false}
          dataSource={report.by_business_unit}
          locale={{ emptyText: <EmptyState title="暂无汇总数据" /> }}
          columns={[
            {
              title: '业务归属',
              dataIndex: 'business_unit',
              render: (bu: string) => (
                <a onClick={() => setBusinessUnit(businessUnit === bu ? undefined : bu)}>{bu}</a>
              ),
            },
            { title: '漏洞总数', dataIndex: 'total_vulns', width: 100 },
            { title: '待整改', dataIndex: 'pending_remediation', width: 100 },
            {
              title: '已超期',
              dataIndex: 'overdue',
              width: 100,
              render: (v: number) => (v > 0 ? <Tag color="red">{v}</Tag> : 0),
            },
            { title: '已关闭', dataIndex: 'closed', width: 100 },
            {
              title: '重复出现',
              dataIndex: 'recurring',
              width: 100,
              render: (v: number) => (v > 0 ? <Tag color="orange">{v}</Tag> : 0),
            },
            { title: '有效白名单', dataIndex: 'exempted', width: 110 },
          ]}
        />
      </Card>

      <Card title={`整改台账明细（共 ${report.count} 条）`}>
        <Table<RemediationReportLedgerRow>
          rowKey="vulnerability_id"
          size="small"
          scroll={{ x: 'max-content' }}
          pagination={{ pageSize: 20, showSizeChanger: false }}
          dataSource={report.ledger}
          locale={{ emptyText: <EmptyState title="当前筛选条件下无台账记录" /> }}
          columns={[
            {
              title: '严重等级',
              dataIndex: 'severity',
              width: 90,
              render: (v: string) => <SeverityTag severity={v} />,
            },
            {
              title: '漏洞名称',
              dataIndex: 'vulnerability_name',
              render: (name: string, row) => (
                <Link to={`/workspaces/${workspaceName}/vulns/${row.vulnerability_id}`}>{name}</Link>
              ),
            },
            {
              title: '漏洞状态',
              dataIndex: 'status',
              width: 100,
              render: (v: string) => <VulnStatusTag status={v} />,
            },
            {
              title: '资产 IP',
              dataIndex: 'host_ip',
              width: 130,
              render: (ip: string, row) =>
                row.host_id ? <Link to={`/workspaces/${workspaceName}/hosts/${row.host_id}`}>{ip}</Link> : ip || '-',
            },
            { title: '业务归属', dataIndex: 'business_unit', width: 140 },
            { title: '责任人', dataIndex: 'asset_owner', width: 100, render: (v: string) => v || '-' },
            {
              title: '工单',
              key: 'ticket',
              width: 130,
              render: (_, row) =>
                row.ticket_id ? (
                  <Link to={`/workspaces/${workspaceName}/tickets/${row.ticket_id}`}>
                    #{row.ticket_id} ({row.ticket_status})
                  </Link>
                ) : (
                  '-'
                ),
            },
            {
              title: '状态标记',
              key: 'flags',
              width: 210,
              render: (_, row) => (
                <Space size={4} wrap>
                  {row.is_overdue ? <Tag color="red">超期</Tag> : null}
                  {row.is_recurring ? <Tag color="orange">重复出现</Tag> : null}
                  {row.is_exempted ? <Tag color="purple">白名单</Tag> : null}
                  {row.latest_retest_result ? <Tag color="cyan">复测:{row.latest_retest_result}</Tag> : null}
                </Space>
              ),
            },
          ]}
        />
      </Card>
    </div>
  )
}
