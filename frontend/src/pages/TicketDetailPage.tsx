import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Alert,
  App,
  Button,
  Card,
  Checkbox,
  Col,
  Descriptions,
  Form,
  Input,
  List,
  Modal,
  Row,
  Select,
  Space,
  Tag,
  Timeline,
  Typography,
  Upload,
} from 'antd'
import { ArrowLeftOutlined, ClockCircleOutlined, LinkOutlined, PaperClipOutlined, UploadOutlined } from '@ant-design/icons'
import { Link, useParams } from 'react-router-dom'
import { importApi, ticketApi, vulnApi } from '../api/endpoints'
import type { RemediationTicketEvent, TicketExtensionRequest, TicketRetestLink, TicketRetestResult } from '../api/types'
import { useAuth } from '../auth/AuthContext'
import { useWorkspaceParam } from '../hooks/useWorkspaceParam'
import { t } from '../i18n/zhCN'
import { EmptyState, ErrorState, LoadingBlock, PageHeader } from '../components/common/States'
import { SeverityTag } from '../components/common/SeverityTag'
import { ticketStatusTag } from './TicketsPage'

export default function TicketDetailPage() {
  const { ticketId } = useParams()
  const { workspaceName, isReadonly } = useWorkspaceParam()
  const { session } = useAuth()
  const { message } = App.useApp()
  const queryClient = useQueryClient()
  const [submitForm] = Form.useForm()
  const [extForm] = Form.useForm()
  const [retestForm] = Form.useForm()
  const [extModalOpen, setExtModalOpen] = useState(false)
  const [retestModalOpen, setRetestModalOpen] = useState(false)
  const [extReviewNote, setExtReviewNote] = useState('')
  const [rejectNote, setRejectNote] = useState('')
  const [closeNote, setCloseNote] = useState('')

  const ticketQuery = useQuery({
    queryKey: ['ticket', workspaceName, ticketId],
    queryFn: () => ticketApi.get(workspaceName, Number(ticketId)),
    enabled: Boolean(workspaceName && ticketId),
  })

  const commandsQuery = useQuery({
    queryKey: ['commands', workspaceName],
    queryFn: () => importApi.commands(workspaceName),
    enabled: Boolean(workspaceName && retestModalOpen),
  })

  const refreshTicket = () => {
    queryClient.invalidateQueries({ queryKey: ['ticket', workspaceName, ticketId] })
    queryClient.invalidateQueries({ queryKey: ['tickets', workspaceName] })
    queryClient.invalidateQueries({ queryKey: ['todos', workspaceName] })
  }

  const uploadEvidenceMutation = useMutation({
    mutationFn: ({ vulnId, file }: { vulnId: number; file: File }) =>
      vulnApi.uploadAttachment(workspaceName, vulnId, file, session?.csrf_token ?? ''),
    onSuccess: () => {
      message.success(t('common.upload'))
      refreshTicket()
    },
    onError: (error: Error) => message.error(error.message),
  })

  const submitMutation = useMutation({
    mutationFn: (payload: { note: string; evidence_attachment_ids: number[]; version: number }) =>
      ticketApi.submit(workspaceName, Number(ticketId), payload),
    onSuccess: () => {
      message.success(t('ticket.submit.success'))
      submitForm.resetFields()
      refreshTicket()
    },
    onError: (error: Error) => message.error(error.message),
  })

  const rejectMutation = useMutation({
    mutationFn: (payload: { note: string; version: number }) =>
      ticketApi.reject(workspaceName, Number(ticketId), payload),
    onSuccess: () => {
      message.success(t('ticket.reject.success'))
      setRejectNote('')
      refreshTicket()
    },
    onError: (error: Error) => message.error(error.message),
  })

  const closeMutation = useMutation({
    mutationFn: (payload: { note?: string; version: number }) =>
      ticketApi.close(workspaceName, Number(ticketId), payload),
    onSuccess: () => {
      message.success(t('ticket.close.success'))
      setCloseNote('')
      refreshTicket()
    },
    onError: (error: Error) => message.error(error.message),
  })

  const requestExtMutation = useMutation({
    mutationFn: (values: { requested_due_date: string; reason: string }) =>
      ticketApi.requestExtension(workspaceName, Number(ticketId), {
        requested_due_date: new Date(values.requested_due_date).toISOString(),
        reason: values.reason,
      }),
    onSuccess: () => {
      message.success('延期申请已提交，批准前原截止时间保持不变')
      setExtModalOpen(false)
      extForm.resetFields()
      refreshTicket()
    },
    onError: (error: Error) => message.error(error.message),
  })

  const approveExtMutation = useMutation({
    mutationFn: ({ extId, note, version }: { extId: number; note?: string; version: number }) =>
      ticketApi.approveExtension(workspaceName, Number(ticketId), extId, { note, version }),
    onSuccess: () => {
      message.success('延期申请已批准，截止时间已更新')
      setExtReviewNote('')
      refreshTicket()
    },
    onError: (error: Error) => message.error(error.message),
  })

  const rejectExtMutation = useMutation({
    mutationFn: ({ extId, note }: { extId: number; note: string }) =>
      ticketApi.rejectExtension(workspaceName, Number(ticketId), extId, { note }),
    onSuccess: () => {
      message.success('延期申请已驳回，原截止时间保持不变')
      setExtReviewNote('')
      refreshTicket()
    },
    onError: (error: Error) => message.error(error.message),
  })

  const linkRetestMutation = useMutation({
    mutationFn: (values: {
      source: string
      result: TicketRetestResult
      note?: string
      evidence_attachment_ids?: number[]
    }) => {
      const { source, ...data } = values
      const [kind, id] = source.split(':')
      return ticketApi.linkRetest(workspaceName, Number(ticketId), {
        ...data,
        ...(kind === 'report' ? { report_id: Number(id) } : { command_id: Number(id) }),
      })
    },
    onSuccess: () => {
      message.success('已关联复测结果')
      setRetestModalOpen(false)
      retestForm.resetFields()
      refreshTicket()
    },
    onError: (error: Error) => message.error(error.message),
  })

  const uploadRetestReport = useMutation({
    mutationFn: (file: File) => ticketApi.uploadRetestReport(
      workspaceName, Number(ticketId), file, session?.csrf_token ?? '',
    ),
    onSuccess: (data) => {
      queryClient.setQueryData(['ticket', workspaceName, ticketId], data)
      message.success('复测报告已提交，等待复核人确认关联')
    },
    onError: (error: Error) => message.error(error.message),
  })

  if (ticketQuery.isLoading) return <LoadingBlock />
  if (ticketQuery.isError) {
    return (
      <ErrorState
        message={(ticketQuery.error as Error).message}
        onRetry={() => ticketQuery.refetch()}
      />
    )
  }

  const ticket = ticketQuery.data
  if (!ticket) return <EmptyState title={t('common.notFound')} />

  const isAssignee = session?.user_id === ticket.assignee_id
  const isReviewer = session?.user_id === ticket.reviewer_id
  const myWsRole = session?.is_admin ? 'admin' : session?.workspace_roles?.[workspaceName]
  const isWsAdmin = myWsRole === 'admin'
  const canSubmit = !isReadonly && isAssignee && (ticket.status === 'open' || ticket.status === 'rejected')
  const canReview = !isReadonly && isReviewer && ticket.status === 'in_review'
  const canRequestExt = !isReadonly && (isAssignee || isWsAdmin) && ticket.status !== 'closed'
  const canLinkRetest = !isReadonly && (isReviewer || isWsAdmin)
  const canSubmitRetestReport = !isReadonly && isAssignee && myWsRole === 'remediator' && ticket.status !== 'closed'
  const retestReports = ticket.retest_reports ?? []
  const availableAttachments = ticket.available_attachments ?? []
  const linkedAttachments = ticket.evidence_attachments ?? []
  const events: RemediationTicketEvent[] = ticket.events ?? []
  const extensionRequests: TicketExtensionRequest[] = ticket.extension_requests ?? []
  const retestLinks: TicketRetestLink[] = ticket.retest_links ?? []

  return (
    <div>
      <PageHeader
        title={`#${ticket.id} ${ticket.title}`}
        subtitle={
          <Space size={8} wrap>
            {ticketStatusTag(ticket.status)}
            {ticket.vulnerability_severity ? <SeverityTag severity={ticket.vulnerability_severity} /> : null}
            <Link to={`/workspaces/${workspaceName}/vulns/${ticket.vulnerability_id}`}>
              {t('ticket.col.vuln')}：{ticket.vulnerability_name || `#${ticket.vulnerability_id}`}
            </Link>
          </Space>
        }
        extra={
          <Link to={`/workspaces/${workspaceName}/tickets`}>
            <Button icon={<ArrowLeftOutlined />}>{t('ticket.list.title')}</Button>
          </Link>
        }
      />

      {isReadonly ? (
        <Alert type="warning" showIcon message={t('workspace.readOnlyHint')} style={{ marginBottom: 16 }} />
      ) : null}

      <Row gutter={[16, 16]}>
        <Col xs={24} lg={15}>
          <Card title={t('ticket.detail.title')}>
            <Descriptions column={2} size="small" bordered>
              <Descriptions.Item label={t('ticket.col.status')}>{ticketStatusTag(ticket.status)}</Descriptions.Item>
              <Descriptions.Item label={t('ticket.col.dueDate')}>
                {ticket.due_date ? new Date(ticket.due_date).toLocaleString('zh-CN') : '-'}
              </Descriptions.Item>
              <Descriptions.Item label={t('ticket.col.assignee')}>{ticket.assignee_username}</Descriptions.Item>
              <Descriptions.Item label={t('ticket.col.reviewer')}>{ticket.reviewer_username}</Descriptions.Item>
              <Descriptions.Item label={t('common.createdAt')}>
                {ticket.create_date ? new Date(ticket.create_date).toLocaleString('zh-CN') : '-'}
              </Descriptions.Item>
              <Descriptions.Item label={t('common.updatedAt')}>
                {ticket.update_date ? new Date(ticket.update_date).toLocaleString('zh-CN') : '-'}
              </Descriptions.Item>
              <Descriptions.Item label={t('workspace.description')} span={2}>
                <span style={{ whiteSpace: 'pre-wrap' }}>{ticket.description || t('common.none_')}</span>
              </Descriptions.Item>
              <Descriptions.Item label={t('ticket.note')} span={2}>
                <span style={{ whiteSpace: 'pre-wrap' }}>{ticket.remediation_note || t('common.none_')}</span>
              </Descriptions.Item>
            </Descriptions>
          </Card>

          <Card title={t('ticket.evidence')} style={{ marginTop: 16 }}>
            {linkedAttachments.length > 0 ? (
              <List
                size="small"
                dataSource={linkedAttachments}
                renderItem={(att) => (
                  <List.Item>
                    <a
                      href={`/_api/v3/ws/${workspaceName}/vulns/${ticket.vulnerability_id}/attachment/${encodeURIComponent(
                        att.filename,
                      )}`}
                      target="_blank"
                      rel="noreferrer"
                    >
                      {att.filename}
                    </a>
                  </List.Item>
                )}
              />
            ) : (
              <Typography.Text type="secondary">{t('common.none_')}</Typography.Text>
            )}
          </Card>

          {canSubmit ? (
            <Card
              title={t('ticket.action.submit')}
              style={{ marginTop: 16 }}
              extra={
                <Upload
                  showUploadList={false}
                  beforeUpload={(file) => {
                    uploadEvidenceMutation.mutate({ vulnId: ticket.vulnerability_id, file: file as File })
                    return false
                  }}
                >
                  <Button icon={<PaperClipOutlined />} loading={uploadEvidenceMutation.isPending}>
                    {t('vuln.detail.uploadAttachment')}
                  </Button>
                </Upload>
              }
            >
              <Form
                form={submitForm}
                layout="vertical"
                requiredMark={false}
                initialValues={{
                  note: ticket.remediation_note || '',
                  evidence_attachment_ids: ticket.evidence_attachment_ids ?? [],
                }}
                onFinish={(values) =>
                  submitMutation.mutate({
                    note: values.note,
                    evidence_attachment_ids: values.evidence_attachment_ids ?? [],
                    version: ticket.version,
                  })
                }
              >
                <Form.Item
                  label={t('ticket.note')}
                  name="note"
                  rules={[{ required: true, message: t('validation.required') }]}
                >
                  <Input.TextArea rows={4} placeholder="填写整改措施、变更版本或验证结果" />
                </Form.Item>
                <Form.Item label={t('ticket.evidence')} name="evidence_attachment_ids">
                  {availableAttachments.length > 0 ? (
                    <Checkbox.Group
                      options={availableAttachments.map((att) => ({
                        label: att.filename,
                        value: att.id,
                      }))}
                    />
                  ) : (
                    <Typography.Text type="secondary">
                      当前漏洞暂无附件，可点击右上角「上传附件」后再勾选关联。
                    </Typography.Text>
                  )}
                </Form.Item>
                <Button type="primary" htmlType="submit" loading={submitMutation.isPending}>
                  {t('ticket.action.submit')}
                </Button>
              </Form>
            </Card>
          ) : null}

          {canReview ? (
            <Card title="复核操作" style={{ marginTop: 16 }}>
              <Space direction="vertical" size={12} style={{ width: '100%' }}>
                <Input.TextArea
                  rows={3}
                  value={closeNote}
                  onChange={(e) => setCloseNote(e.target.value)}
                  placeholder={t('ticket.closeNote')}
                />
                <Button
                  type="primary"
                  loading={closeMutation.isPending}
                  onClick={() => closeMutation.mutate({ note: closeNote.trim() || undefined, version: ticket.version })}
                >
                  {t('ticket.action.close')}
                </Button>

                <Input.TextArea
                  rows={3}
                  value={rejectNote}
                  onChange={(e) => setRejectNote(e.target.value)}
                  placeholder={t('ticket.rejectNote')}
                />
                <Button
                  danger
                  disabled={!rejectNote.trim()}
                  loading={rejectMutation.isPending}
                  onClick={() => rejectMutation.mutate({ note: rejectNote.trim(), version: ticket.version })}
                >
                  {t('ticket.action.reject')}
                </Button>
              </Space>
            </Card>
          ) : null}
        </Col>

        <Col xs={24} lg={9}>
          <Card
            title="延期申请与审批"
            extra={
              canRequestExt ? (
                <Button size="small" icon={<ClockCircleOutlined />} onClick={() => setExtModalOpen(true)}>
                  申请延期
                </Button>
              ) : null
            }
          >
            {extensionRequests.length ? (
              <List
                size="small"
                dataSource={extensionRequests}
                renderItem={(ext) => {
                  const canApproveThis =
                    !isReadonly &&
                    ext.status === 'pending' &&
                    (isReviewer || isWsAdmin) &&
                    ext.requested_by_id !== session?.user_id
                  return (
                    <List.Item>
                      <Space direction="vertical" size={4} style={{ width: '100%' }}>
                        <Space wrap>
                          <Tag color={ext.status === 'approved' ? 'green' : ext.status === 'rejected' ? 'red' : 'orange'}>
                            {ext.status === 'approved' ? '已批准' : ext.status === 'rejected' ? '已驳回' : '待审批'}
                          </Tag>
                          <Typography.Text strong>{ext.requested_by_username}</Typography.Text>
                        </Space>
                        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                          原截止：{new Date(ext.old_due_date).toLocaleString('zh-CN')} → 申请至：
                          {new Date(ext.requested_due_date).toLocaleString('zh-CN')}
                        </Typography.Text>
                        <div>原因：{ext.reason}</div>
                        {ext.reviewed_by_username ? (
                          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                            审批：{ext.reviewed_by_username}（{ext.review_note || '-'}）
                          </Typography.Text>
                        ) : null}
                        {canApproveThis ? (
                          <Space direction="vertical" size={6} style={{ width: '100%', marginTop: 4 }}>
                            <Input
                              size="small"
                              value={extReviewNote}
                              onChange={(e) => setExtReviewNote(e.target.value)}
                              placeholder="审批说明（驳回必填）"
                            />
                            <Space>
                              <Button
                                size="small"
                                type="primary"
                                loading={approveExtMutation.isPending}
                                onClick={() =>
                                  approveExtMutation.mutate({
                                    extId: ext.id,
                                    note: extReviewNote.trim() || undefined,
                                    version: ticket.version,
                                  })
                                }
                              >
                                批准延期
                              </Button>
                              <Button
                                size="small"
                                danger
                                disabled={!extReviewNote.trim()}
                                loading={rejectExtMutation.isPending}
                                onClick={() =>
                                  rejectExtMutation.mutate({ extId: ext.id, note: extReviewNote.trim() })
                                }
                              >
                                驳回
                              </Button>
                            </Space>
                          </Space>
                        ) : null}
                      </Space>
                    </List.Item>
                  )
                }}
              />
            ) : (
              <Typography.Text type="secondary">暂无延期记录</Typography.Text>
            )}
          </Card>

          <Card
            title="复测结果关联"
            style={{ marginTop: 16 }}
            extra={
              <Space wrap>
                {canSubmitRetestReport ? (
                  <Upload
                    showUploadList={false}
                    disabled={uploadRetestReport.isPending}
                    beforeUpload={(file) => {
                      uploadRetestReport.mutate(file)
                      return false
                    }}
                  >
                    <Button size="small" icon={<UploadOutlined />} loading={uploadRetestReport.isPending}>
                      提交复测报告
                    </Button>
                  </Upload>
                ) : null}
                {canLinkRetest ? (
                  <Button size="small" icon={<LinkOutlined />} onClick={() => setRetestModalOpen(true)}>
                    关联导入复测
                  </Button>
                ) : null}
              </Space>
            }
          >
            {retestReports.length ? (
              <List
                size="small"
                header="本工单提交的复测报告"
                dataSource={retestReports}
                renderItem={(report) => (
                  <List.Item>
                    <Space wrap>
                      {isAssignee || isReviewer || isWsAdmin ? (
                        <a href={`/_api/v3/ws/${workspaceName}/tickets/${ticket.id}/retest-reports/${report.id}`}>
                          {report.filename}
                        </a>
                      ) : <span>{report.filename}</span>}
                      <Tag color={report.linked ? 'green' : 'orange'}>{report.linked ? '已关联' : '待确认关联'}</Tag>
                      <Typography.Text type="secondary">
                        {report.submitted_by_username} · {new Date(report.submitted_at).toLocaleString('zh-CN')}
                      </Typography.Text>
                      {canLinkRetest && isReviewer && !report.linked ? (
                        <Button size="small" onClick={() => {
                          retestForm.resetFields()
                          retestForm.setFieldValue('source', `report:${report.id}`)
                          setRetestModalOpen(true)
                        }}>
                          确认关联
                        </Button>
                      ) : null}
                    </Space>
                  </List.Item>
                )}
              />
            ) : null}
            {retestLinks.length ? (
              <List
                size="small"
                dataSource={retestLinks}
                renderItem={(link) => (
                  <List.Item>
                    <Space direction="vertical" size={2} style={{ width: '100%' }}>
                      <Space wrap>
                        <Tag color={link.result === 'passed' ? 'green' : link.result === 'failed' ? 'red' : 'orange'}>
                          {link.result === 'passed' ? '复测通过' : link.result === 'failed' ? '复测未通过' : '待确认'}
                        </Tag>
                        <Typography.Text strong>
                          {link.report_filename ?? `导入 #${link.command_id} (${link.command_tool})`}
                        </Typography.Text>
                      </Space>
                      <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                        操作人：{link.actor_username} · {new Date(link.created_at).toLocaleString('zh-CN')}
                      </Typography.Text>
                      {link.note ? <div>{link.note}</div> : null}
                    </Space>
                  </List.Item>
                )}
              />
            ) : (
              <Typography.Text type="secondary">暂无关联复测结果</Typography.Text>
            )}
          </Card>

          <Card title={t('ticket.timeline')} style={{ marginTop: 16 }}>
            <Timeline
              items={events.map((ev) => ({
                children: (
                  <div>
                    <Space size={6} wrap>
                      <Tag>{t(`ticket.action.${ev.action}`)}</Tag>
                      <Typography.Text strong>{ev.actor_username}</Typography.Text>
                      <Typography.Text type="secondary">
                        {ev.created_at ? new Date(ev.created_at).toLocaleString('zh-CN') : ''}
                      </Typography.Text>
                    </Space>
                    <div style={{ marginTop: 4, whiteSpace: 'pre-wrap' }}>{ev.note || '-'}</div>
                    {ev.from_status ? (
                      <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                        {t(`ticket.status.${ev.from_status}`)} → {t(`ticket.status.${ev.to_status}`)}
                      </Typography.Text>
                    ) : null}
                  </div>
                ),
              }))}
            />
          </Card>
        </Col>
      </Row>

      <Modal
        title="申请整改延期"
        open={extModalOpen}
        onCancel={() => setExtModalOpen(false)}
        onOk={() => extForm.submit()}
        confirmLoading={requestExtMutation.isPending}
        okText={t('common.ok')}
        cancelText={t('common.cancel')}
      >
        <Form form={extForm} layout="vertical" requiredMark={false} onFinish={(v) => requestExtMutation.mutate(v)}>
          <Form.Item
            label="申请新截止时间（须晚于当前截止时间）"
            name="requested_due_date"
            rules={[{ required: true, message: t('validation.required') }]}
          >
            <Input type="datetime-local" />
          </Form.Item>
          <Form.Item label="延期原因" name="reason" rules={[{ required: true, message: t('validation.required') }]}>
            <Input.TextArea rows={3} placeholder="说明无法按期整改的原因及新计划" />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title="关联复测结果"
        open={retestModalOpen}
        forceRender
        onCancel={() => setRetestModalOpen(false)}
        onOk={() => retestForm.submit()}
        confirmLoading={linkRetestMutation.isPending}
        okText={t('common.ok')}
        cancelText={t('common.cancel')}
      >
        <Form
          form={retestForm}
          layout="vertical"
          requiredMark={false}
          initialValues={{ result: 'passed' }}
          onFinish={(v) => linkRetestMutation.mutate(v)}
        >
          <Form.Item
            label="复测来源"
            name="source"
            rules={[{ required: true, message: t('validation.required') }]}
          >
            <Select
              showSearch
              optionFilterProp="label"
              loading={commandsQuery.isLoading}
              placeholder="选择本工单报告或已完成的工作区导入"
              options={[
                ...(isReviewer ? retestReports.filter((report) => !report.linked).map((report) => ({
                  value: `report:${report.id}`,
                  label: `工单报告 #${report.id} ${report.filename}`,
                })) : []),
                ...(commandsQuery.data?.rows ?? [])
                .filter(
                  (cmd) =>
                    cmd.import_source === 'report' &&
                    cmd.report_import_status === 'succeeded' &&
                    typeof cmd.duration === 'number' &&
                    (cmd.command || '').trim().toLowerCase() !== 'error',
                )
                .map((cmd) => ({
                  value: `command:${cmd.id ?? cmd._id}`,
                  label: `导入 #${cmd.id ?? cmd._id} [${cmd.tool}] ${cmd.command}`,
                })),
              ]}
            />
          </Form.Item>
          <Form.Item label="复测结论" name="result" rules={[{ required: true, message: t('validation.required') }]}>
            <Select
              options={[
                { value: 'passed', label: '复测通过' },
                { value: 'failed', label: '复测未通过' },
                { value: 'inconclusive', label: '待确认' },
              ]}
            />
          </Form.Item>
          <Form.Item label="关联漏洞证据附件（可选）" name="evidence_attachment_ids">
            <Select
              mode="multiple"
              allowClear
              placeholder="选择已上传的漏洞附件"
              options={availableAttachments.map((att) => ({ value: att.id, label: att.filename }))}
            />
          </Form.Item>
          <Form.Item label="复测说明" name="note">
            <Input.TextArea rows={3} placeholder="补充复测核查说明（关联后仍须通过标准复核关闭流程）" />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}
