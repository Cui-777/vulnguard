import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Alert,
  App,
  Button,
  Card,
  Drawer,
  Form,
  Input,
  Modal,
  Select,
  Space,
  Table,
  Tag,
  Timeline,
  Typography,
} from 'antd'
import { PlusOutlined, ReloadOutlined } from '@ant-design/icons'
import { Link } from 'react-router-dom'
import { exceptionApi, hostApi, vulnApi } from '../api/endpoints'
import type {
  VulnerabilityException,
  VulnerabilityExceptionScope,
  VulnerabilityExceptionStatus,
  VulnerabilityExceptionType,
} from '../api/types'
import { useAuth } from '../auth/AuthContext'
import { useWorkspaceParam } from '../hooks/useWorkspaceParam'
import { t } from '../i18n/zhCN'
import { EmptyState, ErrorState, LoadingBlock, PageHeader } from '../components/common/States'

const TYPE_LABELS: Record<VulnerabilityExceptionType, string> = {
  false_positive: '误报',
  unfixable: '不可整改',
  accepted_risk: '风险豁免',
}

const SCOPE_LABELS: Record<VulnerabilityExceptionScope, string> = {
  vulnerability: '单条漏洞',
  host_vuln: '指定主机 + 漏洞名称',
  business_unit_vuln: '指定业务系统 + 漏洞名称',
}

const STATUS_META: Record<VulnerabilityExceptionStatus, { label: string; color: string }> = {
  pending: { label: '待审批', color: 'orange' },
  approved: { label: '已生效', color: 'green' },
  rejected: { label: '已驳回', color: 'red' },
  revoked: { label: '已撤销', color: 'default' },
  expired: { label: '已过期（停用）', color: 'volcano' },
}

export default function ExceptionsPage() {
  const { workspaceName, isReadonly } = useWorkspaceParam()
  const { session } = useAuth()
  const { message } = App.useApp()
  const queryClient = useQueryClient()

  const [statusFilter, setStatusFilter] = useState<string | undefined>(undefined)
  const [createOpen, setCreateOpen] = useState(false)
  const [selectedId, setSelectedId] = useState<number | null>(null)
  const [actionNote, setActionNote] = useState('')
  const [createForm] = Form.useForm()
  const scopeType = Form.useWatch('scope_type', createForm) as VulnerabilityExceptionScope | undefined

  const myWsRole = session?.is_admin ? 'admin' : session?.workspace_roles?.[workspaceName]
  const canCreate = !isReadonly && (myWsRole === 'admin' || myWsRole === 'remediator')
  const canReview = !isReadonly && (myWsRole === 'admin' || myWsRole === 'reviewer')

  const listQuery = useQuery({
    queryKey: ['exceptions', workspaceName, statusFilter],
    queryFn: () => exceptionApi.list(workspaceName, statusFilter ? { status: statusFilter } : undefined),
    enabled: Boolean(workspaceName),
  })

  const detailQuery = useQuery({
    queryKey: ['exception', workspaceName, selectedId],
    queryFn: () => exceptionApi.get(workspaceName, selectedId as number),
    enabled: Boolean(workspaceName && selectedId),
  })

  const vulnsQuery = useQuery({
    queryKey: ['vulns-picker', workspaceName],
    queryFn: () => vulnApi.list(workspaceName, 1, 200),
    enabled: Boolean(workspaceName && createOpen),
  })

  const hostsQuery = useQuery({
    queryKey: ['hosts-picker', workspaceName],
    queryFn: () => hostApi.list(workspaceName, 1, 200),
    enabled: Boolean(workspaceName && createOpen),
  })

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['exceptions', workspaceName] })
    queryClient.invalidateQueries({ queryKey: ['exception', workspaceName, selectedId] })
    queryClient.invalidateQueries({ queryKey: ['todos', workspaceName] })
    queryClient.invalidateQueries({ queryKey: ['remediation-report', workspaceName] })
  }

  const createMutation = useMutation({
    mutationFn: (values: any) =>
      exceptionApi.create(workspaceName, {
        exception_type: values.exception_type,
        scope_type: values.scope_type,
        vulnerability_id: values.vulnerability_id,
        host_id: values.host_id,
        business_unit: values.business_unit,
        match_vuln_name: values.match_vuln_name,
        reason: values.reason,
        expires_at: new Date(values.expires_at).toISOString(),
      }),
    onSuccess: () => {
      message.success('白名单/例外申请已提交，等待审批')
      setCreateOpen(false)
      createForm.resetFields()
      invalidate()
    },
    onError: (err: Error) => message.error(err.message),
  })

  const reviewMutation = useMutation({
    mutationFn: ({ action, id, version, note }: { action: 'approve' | 'reject' | 'revoke'; id: number; version: number; note: string }) => {
      if (action === 'approve') return exceptionApi.approve(workspaceName, id, { note: note || undefined, version })
      if (action === 'reject') return exceptionApi.reject(workspaceName, id, { note, version })
      return exceptionApi.revoke(workspaceName, id, { note, version })
    },
    onSuccess: () => {
      message.success('操作成功')
      setActionNote('')
      invalidate()
    },
    onError: (err: Error) => message.error(err.message),
  })

  if (listQuery.isLoading) return <LoadingBlock />
  if (listQuery.isError) {
    return <ErrorState message={(listQuery.error as Error).message} onRetry={() => listQuery.refetch()} />
  }

  const detail = detailQuery.data

  return (
    <div>
      <PageHeader
        title={t('nav.exceptions')}
        subtitle="记录误报、不可整改或风险豁免项，严格限定当前工作区与适用范围，到期自动失效"
        extra={
          <Space>
            <Select
              allowClear
              placeholder="状态筛选"
              style={{ width: 150 }}
              value={statusFilter}
              onChange={(v) => setStatusFilter(v)}
              options={[
                { value: 'pending', label: '待审批' },
                { value: 'approved', label: '已生效' },
                { value: 'expired', label: '已过期' },
                { value: 'rejected', label: '已驳回' },
                { value: 'revoked', label: '已撤销' },
              ]}
            />
            {canCreate ? (
              <Button
                type="primary"
                icon={<PlusOutlined />}
                onClick={() => {
                  const defaultExp = new Date(Date.now() + 30 * 24 * 3600 * 1000)
                  const localIso = new Date(defaultExp.getTime() - defaultExp.getTimezoneOffset() * 60000)
                    .toISOString()
                    .slice(0, 16)
                  createForm.setFieldsValue({
                    exception_type: 'false_positive',
                    scope_type: 'vulnerability',
                    expires_at: localIso,
                  })
                  setCreateOpen(true)
                }}
              >
                新建白名单/例外申请
              </Button>
            ) : null}
            <a role="button" tabIndex={0} aria-label={t('common.refresh')} onClick={() => listQuery.refetch()}>
              <ReloadOutlined />
            </a>
          </Space>
        }
      />

      {isReadonly ? (
        <Alert type="warning" showIcon message={t('workspace.readOnlyHint')} style={{ marginBottom: 16 }} />
      ) : null}

      <Card>
        <Table<VulnerabilityException>
          rowKey="id"
          dataSource={listQuery.data?.rows ?? []}
          loading={listQuery.isFetching}
          scroll={{ x: 'max-content' }}
          locale={{ emptyText: <EmptyState title="暂无白名单/例外记录" /> }}
          columns={[
            { title: '编号', dataIndex: 'id', width: 70, render: (id: number) => `#${id}` },
            {
              title: '处置类型',
              dataIndex: 'exception_type',
              width: 100,
              render: (v: VulnerabilityExceptionType) => <Tag>{TYPE_LABELS[v] ?? v}</Tag>,
            },
            {
              title: '适用范围',
              key: 'scope',
              render: (_, record) => (
                <Space direction="vertical" size={0}>
                  <Typography.Text strong>{SCOPE_LABELS[record.scope_type]}</Typography.Text>
                  <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                    {record.scope_type === 'vulnerability' && record.vulnerability_id ? (
                      <Link to={`/workspaces/${workspaceName}/vulns/${record.vulnerability_id}`}>
                        #{record.vulnerability_id} {record.vulnerability_name || record.match_vuln_name}
                      </Link>
                    ) : record.scope_type === 'host_vuln' ? (
                      `主机 ${record.host_ip} / ${record.match_vuln_name}`
                    ) : (
                      `业务系统 ${record.business_unit} / ${record.match_vuln_name}`
                    )}
                  </Typography.Text>
                </Space>
              ),
            },
            { title: '处置原因', dataIndex: 'reason', ellipsis: true },
            {
              title: '当前状态',
              dataIndex: 'effective_status',
              width: 130,
              render: (v: VulnerabilityExceptionStatus) => (
                <Tag color={STATUS_META[v]?.color}>{STATUS_META[v]?.label ?? v}</Tag>
              ),
            },
            { title: '申请人', dataIndex: 'requested_by_username', width: 100 },
            {
              title: '有效期至',
              dataIndex: 'expires_at',
              width: 170,
              render: (v: string) => new Date(v).toLocaleString('zh-CN'),
            },
            {
              title: '操作',
              key: 'actions',
              width: 110,
              render: (_, record) => (
                <Button size="small" onClick={() => setSelectedId(record.id)}>
                  详情 / 审批
                </Button>
              ),
            },
          ]}
        />
      </Card>

      <Modal
        title="新建白名单 / 例外申请"
        open={createOpen}
        onCancel={() => setCreateOpen(false)}
        onOk={() => createForm.submit()}
        confirmLoading={createMutation.isPending}
        okText={t('common.ok')}
        cancelText={t('common.cancel')}
      >
        <Form form={createForm} layout="vertical" requiredMark={false} onFinish={(v) => createMutation.mutate(v)}>
          <Form.Item label="处置类型" name="exception_type" rules={[{ required: true, message: t('validation.required') }]}>
            <Select
              options={[
                { value: 'false_positive', label: '误报' },
                { value: 'unfixable', label: '不可整改' },
                { value: 'accepted_risk', label: '风险豁免' },
              ]}
            />
          </Form.Item>
          <Form.Item label="适用范围" name="scope_type" rules={[{ required: true, message: t('validation.required') }]}>
            <Select
              options={[
                { value: 'vulnerability', label: '单条漏洞（精确绑定漏洞 ID）' },
                { value: 'host_vuln', label: '指定主机 + 漏洞名称' },
                { value: 'business_unit_vuln', label: '指定业务系统 + 漏洞名称' },
              ]}
            />
          </Form.Item>

          {scopeType === 'vulnerability' ? (
            <Form.Item label="目标漏洞" name="vulnerability_id" rules={[{ required: true, message: t('validation.required') }]}>
              <Select
                showSearch
                optionFilterProp="label"
                loading={vulnsQuery.isLoading}
                options={(vulnsQuery.data?.rows ?? []).map((v) => ({
                  value: v.id,
                  label: `#${v.id} ${v.name} (${v.target})`,
                }))}
              />
            </Form.Item>
          ) : null}

          {scopeType === 'host_vuln' ? (
            <>
              <Form.Item label="目标主机" name="host_id" rules={[{ required: true, message: t('validation.required') }]}>
                <Select
                  showSearch
                  optionFilterProp="label"
                  loading={hostsQuery.isLoading}
                  options={(hostsQuery.data?.rows ?? []).map((h) => ({
                    value: h.id,
                    label: `${h.ip}${h.business_unit ? ` (${h.business_unit})` : ''}`,
                  }))}
                />
              </Form.Item>
              <Form.Item label="匹配漏洞名称（精确匹配）" name="match_vuln_name" rules={[{ required: true, message: t('validation.required') }]}>
                <Input placeholder="输入需匹配的漏洞名称" />
              </Form.Item>
            </>
          ) : null}

          {scopeType === 'business_unit_vuln' ? (
            <>
              <Form.Item label="业务系统归属（精确匹配）" name="business_unit" rules={[{ required: true, message: t('validation.required') }]}>
                <Input placeholder="例如：核心支付系统" />
              </Form.Item>
              <Form.Item label="匹配漏洞名称（精确匹配）" name="match_vuln_name" rules={[{ required: true, message: t('validation.required') }]}>
                <Input placeholder="输入需匹配的漏洞名称" />
              </Form.Item>
            </>
          ) : null}

          <Form.Item label="有效期至（到期自动停用）" name="expires_at" rules={[{ required: true, message: t('validation.required') }]}>
            <Input type="datetime-local" />
          </Form.Item>
          <Form.Item label="处置原因" name="reason" rules={[{ required: true, message: t('validation.required') }]}>
            <Input.TextArea rows={3} placeholder="说明误报依据、不可整改原因或补偿控制措施" />
          </Form.Item>
        </Form>
      </Modal>

      <Drawer
        title={detail ? `白名单 / 例外 #${detail.id}` : '详情'}
        width={480}
        open={selectedId !== null}
        onClose={() => {
          setSelectedId(null)
          setActionNote('')
        }}
      >
        {detailQuery.isLoading ? (
          <LoadingBlock />
        ) : detail ? (
          <Space direction="vertical" size={16} style={{ width: '100%' }}>
            <Card size="small">
              <Space direction="vertical" size={6}>
                <div>
                  <Tag>{TYPE_LABELS[detail.exception_type]}</Tag>
                  <Tag color={STATUS_META[detail.effective_status]?.color}>
                    {STATUS_META[detail.effective_status]?.label}
                  </Tag>
                </div>
                <Typography.Text>适用范围：{SCOPE_LABELS[detail.scope_type]}</Typography.Text>
                <Typography.Text>有效期至：{new Date(detail.expires_at).toLocaleString('zh-CN')}</Typography.Text>
                <Typography.Text>申请人：{detail.requested_by_username}</Typography.Text>
                <Typography.Text>处置原因：{detail.reason}</Typography.Text>
                {detail.reviewed_by_username ? (
                  <Typography.Text type="secondary">
                    审批人：{detail.reviewed_by_username}（{detail.review_note || '-'}）
                  </Typography.Text>
                ) : null}
              </Space>
            </Card>

            {canReview && detail.status === 'pending' ? (
              <Card size="small" title="审批操作">
                <Space direction="vertical" style={{ width: '100%' }}>
                  <Input.TextArea
                    rows={3}
                    value={actionNote}
                    onChange={(e) => setActionNote(e.target.value)}
                    placeholder="填写审批意见（驳回时必填）"
                  />
                  <Space>
                    <Button
                      type="primary"
                      loading={reviewMutation.isPending}
                      onClick={() =>
                        reviewMutation.mutate({
                          action: 'approve',
                          id: detail.id,
                          version: detail.version,
                          note: actionNote.trim(),
                        })
                      }
                    >
                      批准生效
                    </Button>
                    <Button
                      danger
                      disabled={!actionNote.trim()}
                      loading={reviewMutation.isPending}
                      onClick={() =>
                        reviewMutation.mutate({
                          action: 'reject',
                          id: detail.id,
                          version: detail.version,
                          note: actionNote.trim(),
                        })
                      }
                    >
                      驳回
                    </Button>
                  </Space>
                </Space>
              </Card>
            ) : null}

            {canReview && detail.status === 'approved' && detail.is_effective ? (
              <Card size="small" title="撤销已生效白名单">
                <Space direction="vertical" style={{ width: '100%' }}>
                  <Input.TextArea
                    rows={2}
                    value={actionNote}
                    onChange={(e) => setActionNote(e.target.value)}
                    placeholder="填写撤销原因（必填）"
                  />
                  <Button
                    danger
                    disabled={!actionNote.trim()}
                    loading={reviewMutation.isPending}
                    onClick={() =>
                      reviewMutation.mutate({
                        action: 'revoke',
                        id: detail.id,
                        version: detail.version,
                        note: actionNote.trim(),
                      })
                    }
                  >
                    立即撤销
                  </Button>
                </Space>
              </Card>
            ) : null}

            <Card size="small" title="审批与操作历史">
              <Timeline
                items={(detail.events ?? []).map((ev) => ({
                  children: (
                    <div>
                      <Space size={6}>
                        <Tag>{ev.action}</Tag>
                        <Typography.Text strong>{ev.actor_username}</Typography.Text>
                        <Typography.Text type="secondary">
                          {new Date(ev.created_at).toLocaleString('zh-CN')}
                        </Typography.Text>
                      </Space>
                      <div>{ev.note || '-'}</div>
                    </div>
                  ),
                }))}
              />
            </Card>
          </Space>
        ) : null}
      </Drawer>
    </div>
  )
}
