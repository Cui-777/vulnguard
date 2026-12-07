import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  App,
  Button,
  Card,
  Col,
  Descriptions,
  Divider,
  Form,
  Input,
  List,
  Modal,
  Popconfirm,
  Row,
  Select,
  Space,
  Table,
  Tag,
  Typography,
  Upload,
} from 'antd'
import { DeleteOutlined, EditOutlined, InboxOutlined, PaperClipOutlined, SolutionOutlined } from '@ant-design/icons'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { commentApi, memberApi, templateApi, ticketApi, vulnApi } from '../api/endpoints'
import type { VulnerabilityPatch, Comment, RemediationTicket } from '../api/types'
import { ticketStatusTag } from './TicketsPage'
import { useWorkspaceParam } from '../hooks/useWorkspaceParam'
import { useAuth } from '../auth/AuthContext'
import { t, SEVERITY_OPTIONS, VULN_STATUS_OPTIONS, severityToDbValue } from '../i18n/zhCN'
import { EmptyState, ErrorState, LoadingBlock, PageHeader } from '../components/common/States'
import { SeverityTag, VulnStatusTag } from '../components/common/SeverityTag'

export default function VulnDetailPage() {
  const { vulnId } = useParams()
  const { workspaceName, isReadonly } = useWorkspaceParam()
  const { session } = useAuth()
  const { message } = App.useApp()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [editing, setEditing] = useState(false)
  const [ticketModalOpen, setTicketModalOpen] = useState(false)
  const [commentText, setCommentText] = useState('')
  const [form] = Form.useForm()
  const [ticketForm] = Form.useForm()

  const myWsRole = session?.is_admin ? 'admin' : session?.workspace_roles?.[workspaceName]
  const canEditVuln = !isReadonly && myWsRole === 'admin'
  const canUploadAttachment = !isReadonly && (myWsRole === 'admin' || myWsRole === 'remediator')

  const vulnQuery = useQuery({
    queryKey: ['vuln', workspaceName, vulnId],
    queryFn: () => vulnApi.get(workspaceName, Number(vulnId)),
    enabled: Boolean(workspaceName && vulnId),
  })

  const attachmentsQuery = useQuery({
    queryKey: ['vuln-attachments', workspaceName, vulnId],
    queryFn: () => vulnApi.listAttachments(workspaceName, Number(vulnId)),
    enabled: Boolean(workspaceName && vulnId),
  })

  const vulnTicketsQuery = useQuery({
    queryKey: ['tickets', workspaceName, 'vuln', vulnId],
    queryFn: () => ticketApi.list(workspaceName, { vulnerability_id: Number(vulnId) }),
    enabled: Boolean(workspaceName && vulnId),
  })

  const membersQuery = useQuery({
    queryKey: ['members', workspaceName],
    queryFn: () => memberApi.list(workspaceName),
    enabled: Boolean(workspaceName && ticketModalOpen),
  })

  const commentsQuery = useQuery({
    queryKey: ['comments', workspaceName, vulnId],
    queryFn: () => commentApi.list(workspaceName),
    enabled: Boolean(workspaceName),
  })

  const templatesQuery = useQuery({
    queryKey: ['templates', 'list'],
    queryFn: () => templateApi.list(1, 200),
    enabled: editing,
  })

  const updateMutation = useMutation({
    mutationFn: (values: VulnerabilityPatch) => vulnApi.patch(workspaceName, Number(vulnId), values),
    onSuccess: () => {
      message.success(t('vuln.detail.editSuccess'))
      setEditing(false)
      queryClient.invalidateQueries({ queryKey: ['vuln', workspaceName, vulnId] })
      queryClient.invalidateQueries({ queryKey: ['vulns', workspaceName] })
    },
    onError: (error: Error) => message.error(error.message),
  })

  const deleteMutation = useMutation({
    mutationFn: () => vulnApi.remove(workspaceName, Number(vulnId)),
    onSuccess: () => {
      message.success(t('common.delete'))
      queryClient.invalidateQueries({ queryKey: ['vulns', workspaceName] })
      navigate(`/workspaces/${workspaceName}/vulns`)
    },
    onError: (error: Error) => message.error(error.message),
  })

  const commentMutation = useMutation({
    mutationFn: (text: string) =>
      commentApi.create(workspaceName, { object_id: Number(vulnId), object_type: 'vulnerability', text }),
    onSuccess: () => {
      message.success(t('vuln.detail.commentAdded'))
      setCommentText('')
      queryClient.invalidateQueries({ queryKey: ['comments', workspaceName] })
    },
    onError: (error: Error) => message.error(error.message),
  })

  const uploadMutation = useMutation({
    mutationFn: (file: File) => vulnApi.uploadAttachment(workspaceName, Number(vulnId), file, session?.csrf_token ?? ''),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ['vuln-attachments', workspaceName, vulnId] })
      message.success(t('common.upload'))
    },
    onError: (error: Error) => message.error(error.message),
  })

  const createTicketMutation = useMutation({
    mutationFn: (values: {
      title: string
      assignee_id: number
      reviewer_id: number
      due_date: string
      description?: string
    }) =>
      ticketApi.create(workspaceName, {
        vulnerability_id: Number(vulnId),
        title: values.title,
        assignee_id: values.assignee_id,
        reviewer_id: values.reviewer_id,
        due_date: new Date(values.due_date).toISOString(),
        description: values.description,
      }),
    onSuccess: (created) => {
      message.success(t('ticket.created'))
      setTicketModalOpen(false)
      ticketForm.resetFields()
      queryClient.invalidateQueries({ queryKey: ['tickets', workspaceName] })
      navigate(`/workspaces/${workspaceName}/tickets/${created.id}`)
    },
    onError: (error: Error) => message.error(error.message),
  })

  if (vulnQuery.isLoading) return <LoadingBlock />
  if (vulnQuery.isError) {
    return <ErrorState message={(vulnQuery.error as Error).message} onRetry={() => vulnQuery.refetch()} />
  }

  const vuln = vulnQuery.data
  if (!vuln) return <EmptyState title={t('common.notFound')} />

  const affectedPackages = vuln.custom_fields?.grype_affected_packages
    ?? vuln.custom_fields?.trivy_affected_packages?.map(({ fixed_version, ...pkg }) => ({
      ...pkg,
      fixed_versions: fixed_version ? [fixed_version] : [],
    }))

  const comments = (commentsQuery.data?.rows ?? []).filter(
    (comment: Comment) =>
      comment.object_type === 'vulnerability' && String(comment.object_id) === String(vuln.id),
  )

  const attachments = attachmentsQuery.data?.rows ?? []

  const startEdit = () => {
    form.setFieldsValue({
      name: vuln.name,
      severity: severityToDbValue(vuln.severity),
      status: vuln.status,
      description: vuln.description,
      remediation: vuln.resolution,
    })
    setEditing(true)
  }

  const applyTemplate = (templateId: number) => {
    const template = templatesQuery.data?.rows.find((item) => item.id === templateId)
    if (!template) return
    form.setFieldsValue({
      name: template.name,
      description: template.description,
      remediation: template.resolution,
      severity: severityToDbValue(template.exploitation),
    })
    message.success(t('vuln.detail.templateApplied'))
  }

  /** 普通编辑改用 PATCH 局部更新，仅提交已编辑字段，不传 _attachments 以保留已有证据附件。 */
  const submitEdit = (values: {
    name: string
    severity: string
    status: string
    description?: string
    remediation?: string
  }) => {
    updateMutation.mutate({
      name: values.name,
      severity: values.severity,
      status: values.status,
      desc: values.description ?? '',
      resolution: values.remediation ?? '',
    })
  }

  return (
    <div>
      <PageHeader
        title={vuln.name}
        subtitle={
          <Space size={8} wrap>
            <SeverityTag severity={vuln.severity} />
            <VulnStatusTag status={vuln.status} />
            <Typography.Text type="secondary">{vuln.target}</Typography.Text>
          </Space>
        }
        extra={
          <Space wrap>
            {canEditVuln ? (
              <Button
                type="primary"
                icon={<SolutionOutlined />}
                onClick={() => {
                  const defaultDue = new Date(Date.now() + 7 * 24 * 3600 * 1000)
                  const localIso = new Date(defaultDue.getTime() - defaultDue.getTimezoneOffset() * 60000)
                    .toISOString()
                    .slice(0, 16)
                  ticketForm.setFieldsValue({
                    title: vuln.name,
                    due_date: localIso,
                    description: '',
                  })
                  setTicketModalOpen(true)
                }}
              >
                {t('ticket.create')}
              </Button>
            ) : null}
            <Button icon={<EditOutlined />} disabled={!canEditVuln} onClick={startEdit}>
              {t('vuln.detail.update')}
            </Button>
            <Popconfirm
              title={t('vuln.detail.deleteConfirm', { name: vuln.name })}
              okText={t('common.ok')}
              cancelText={t('common.cancel')}
              disabled={!canEditVuln}
              onConfirm={() => deleteMutation.mutate()}
            >
              <Button danger icon={<DeleteOutlined />} disabled={!canEditVuln}>
                {t('common.delete')}
              </Button>
            </Popconfirm>
          </Space>
        }
      />

      {isReadonly ? (
        <Card size="small" style={{ marginBottom: 16 }}>
          <Typography.Text type="warning">{t('workspace.readOnlyHint')}</Typography.Text>
        </Card>
      ) : null}

      <Row gutter={[16, 16]}>
        <Col xs={24} lg={16}>
          <Card title={t('vuln.detail.description')}>
            {editing ? (
              <Form
                form={form}
                layout="vertical"
                requiredMark={false}
                onFinish={submitEdit}
              >
                <Form.Item label={t('vuln.col.name')} name="name" rules={[{ required: true, message: t('validation.required') }]}>
                  <Input />
                </Form.Item>
                <Row gutter={12}>
                  <Col span={12}>
                    <Form.Item label={t('vuln.col.severity')} name="severity">
                      <Select options={SEVERITY_OPTIONS.map((item) => ({ value: item.value, label: item.label }))} />
                    </Form.Item>
                  </Col>
                  <Col span={12}>
                    <Form.Item label={t('vuln.col.status')} name="status">
                      <Select options={VULN_STATUS_OPTIONS} />
                    </Form.Item>
                  </Col>
                </Row>
                <Form.Item label={t('vuln.detail.applyTemplate')}>
                  <Select
                    allowClear
                    placeholder={t('common.select')}
                    onChange={applyTemplate}
                    loading={templatesQuery.isLoading}
                    options={(templatesQuery.data?.rows ?? []).map((template) => ({
                      value: template.id,
                      label: template.name,
                    }))}
                  />
                </Form.Item>
                <Form.Item label={t('vuln.detail.description')} name="description">
                  <Input.TextArea rows={5} />
                </Form.Item>
                <Form.Item label={t('vuln.detail.remediation')} name="remediation">
                  <Input.TextArea rows={4} />
                </Form.Item>
                <Space>
                  <Button type="primary" htmlType="submit" loading={updateMutation.isPending}>
                    {t('common.save')}
                  </Button>
                  <Button onClick={() => setEditing(false)}>{t('common.cancel')}</Button>
                </Space>
              </Form>
            ) : (
              <>
                <p style={{ whiteSpace: 'pre-wrap', marginTop: 0 }}>
                  {vuln.description || t('common.none_')}
                </p>
                <Divider orientation="left">{t('vuln.detail.remediation')}</Divider>
                <p style={{ whiteSpace: 'pre-wrap' }}>{vuln.resolution || t('common.none_')}</p>
                {vuln.request ? (
                  <>
                    <Divider orientation="left">{t('vuln.detail.request')}</Divider>
                    <div className="vg-code-block">{vuln.request}</div>
                  </>
                ) : null}
                {vuln.response ? (
                  <>
                    <Divider orientation="left">{t('vuln.detail.response')}</Divider>
                    <div className="vg-code-block">{vuln.response}</div>
                  </>
                ) : null}
              </>
            )}
          </Card>

          {!!affectedPackages?.length && (
            <Card title={t('vuln.detail.affectedPackages')} style={{ marginTop: 16 }}>
              <Table
                size="small"
                pagination={false}
                rowKey={(pkg) => JSON.stringify([pkg.name, pkg.installed_version, pkg.fixed_versions])}
                dataSource={affectedPackages}
                columns={[
                  { title: t('vuln.detail.packageName'), dataIndex: 'name' },
                  { title: t('vuln.detail.installedVersion'), dataIndex: 'installed_version', render: (value) => value || '—' },
                  {
                    title: t('vuln.detail.fixedVersion'),
                    dataIndex: 'fixed_versions',
                    render: (versions: string[]) => versions.join('、') || '—',
                  },
                ]}
              />
            </Card>
          )}

          <Card title={t('vuln.detail.evidenceSection')} style={{ marginTop: 16 }}>
            <p style={{ whiteSpace: 'pre-wrap', marginTop: 0 }}>{vuln.data || t('common.none_')}</p>
            {vuln.cve?.length ? (
              <>
                <Divider orientation="left">{t('vuln.col.cve')}</Divider>
                <Space wrap>
                  {vuln.cve.map((item) => (
                    <Tag key={item}>{item}</Tag>
                  ))}
                </Space>
              </>
            ) : null}
            {vuln.cwe?.length ? (
              <>
                <Divider orientation="left">{t('vuln.col.cwe')}</Divider>
                <Space wrap>
                  {vuln.cwe.map((item) => (
                    <Tag key={item} color="purple">
                      {item}
                    </Tag>
                  ))}
                </Space>
              </>
            ) : null}
          </Card>

          <Card title={t('vuln.detail.commentSection')} style={{ marginTop: 16 }}>
            <Space.Compact style={{ width: '100%' }}>
              <Input
                value={commentText}
                placeholder={t('vuln.detail.commentPlaceholder')}
                onChange={(event) => setCommentText(event.target.value)}
                onPressEnter={() => commentText.trim() && commentMutation.mutate(commentText.trim())}
                disabled={isReadonly}
              />
              <Button
                type="primary"
                loading={commentMutation.isPending}
                disabled={isReadonly || !commentText.trim()}
                onClick={() => commentMutation.mutate(commentText.trim())}
              >
                {t('vuln.detail.addComment')}
              </Button>
            </Space.Compact>
            <List
              style={{ marginTop: 16 }}
              dataSource={comments}
              locale={{ emptyText: t('vuln.detail.commentEmpty') }}
              renderItem={(comment: Comment) => (
                <List.Item>
                  <List.Item.Meta description={<div>{comment.text}</div>} />
                </List.Item>
              )}
            />
          </Card>
        </Col>

        <Col xs={24} lg={8}>
          <Card title={t('common.details')}>
            <Descriptions column={1} size="small" bordered>
              <Descriptions.Item label={t('vuln.col.severity')}>
                <SeverityTag severity={vuln.severity} />
              </Descriptions.Item>
              {([2, 3, 4] as const).map((version) => {
                const cvss = vuln[`cvss${version}`]
                if (cvss?.base_score == null && !cvss?.vector_string) return null
                const vectorVersion = cvss.vector_string?.match(/^CVSS:(\d\.\d)\//)?.[1]
                return (
                  <Descriptions.Item key={version} label={`CVSS v${vectorVersion ?? version}`}>
                    {cvss.base_score != null && <strong>{cvss.base_score.toFixed(1)}</strong>}
                    {cvss.vector_string && <div style={{ overflowWrap: 'anywhere' }}>{cvss.vector_string}</div>}
                  </Descriptions.Item>
                )
              })}
              <Descriptions.Item label={t('vuln.col.status')}>
                <VulnStatusTag status={vuln.status} />
              </Descriptions.Item>
              <Descriptions.Item label={t('vuln.col.target')}>{vuln.target || '-'}</Descriptions.Item>
              <Descriptions.Item label={t('vuln.col.host')}>
                {vuln.hostnames?.length ? vuln.hostnames.join('、') : '-'}
              </Descriptions.Item>
              <Descriptions.Item label={t('vuln.col.service')}>
                {vuln.service?.name ?? '-'}
                {vuln.service?.ports ? `:${vuln.service.ports}` : ''}
              </Descriptions.Item>
              <Descriptions.Item label={t('vuln.col.tool')}>{vuln.tool || '-'}</Descriptions.Item>
              <Descriptions.Item label={t('vuln.col.tags')}>
                {vuln.tags?.length ? vuln.tags.map((tag) => <Tag key={tag}>{tag}</Tag>) : '-'}
              </Descriptions.Item>
              <Descriptions.Item label={t('common.createdAt')}>
                {vuln.date ? new Date(vuln.date).toLocaleString('zh-CN') : '-'}
              </Descriptions.Item>
              <Descriptions.Item label={t('common.updatedAt')}>
                {new Date(vuln.update_date).toLocaleString('zh-CN')}
              </Descriptions.Item>
              <Descriptions.Item label={t('common.updated_by')}>{vuln.owner ?? '-'}</Descriptions.Item>
            </Descriptions>
          </Card>

          <Card
            title={t('vuln.detail.attachments')}
            style={{ marginTop: 16 }}
            extra={
              <Upload
                showUploadList={false}
                beforeUpload={(file) => {
                  uploadMutation.mutate(file as File)
                  return false
                }}
                disabled={!canUploadAttachment}
              >
                <Button icon={<PaperClipOutlined />} disabled={!canUploadAttachment}>
                  {t('vuln.detail.uploadAttachment')}
                </Button>
              </Upload>
            }
          >
            {attachmentsQuery.isLoading ? (
              <LoadingBlock />
            ) : attachmentsQuery.isError ? (
              <ErrorState message={attachmentsQuery.error.message} onRetry={() => attachmentsQuery.refetch()} />
            ) : attachments.length ? (
              <List
                aria-label={t('a11y.attachmentList')}
                dataSource={attachments}
                rowKey="id"
                renderItem={(attachment) => (
                  <List.Item>
                    <a
                      href={`/_api/v3/ws/${workspaceName}/vulns/${vuln.id}/attachment/${encodeURIComponent(
                        attachment.filename,
                      )}`}
                      target="_blank"
                      rel="noreferrer"
                    >
                      {attachment.filename}
                    </a>
                  </List.Item>
                )}
              />
            ) : (
              <EmptyState
                title={t('vuln.detail.attachments')}
                hint={t('common.none_')}
                action={
                  <Upload
                    showUploadList={false}
                    beforeUpload={(file) => {
                      uploadMutation.mutate(file as File)
                      return false
                    }}
                    disabled={!canUploadAttachment}
                  >
                    <Button icon={<InboxOutlined />} disabled={!canUploadAttachment}>
                      {t('vuln.detail.uploadAttachment')}
                    </Button>
                  </Upload>
                }
              />
            )}
          </Card>

          <Card title={t('ticket.list.title')} style={{ marginTop: 16 }}>
            {(vulnTicketsQuery.data?.rows ?? []).length ? (
              <List
                size="small"
                dataSource={vulnTicketsQuery.data?.rows ?? []}
                renderItem={(ticket: RemediationTicket) => (
                  <List.Item>
                    <Space style={{ width: '100%', justifyContent: 'space-between' }}>
                      <Link to={`/workspaces/${workspaceName}/tickets/${ticket.id}`}>
                        #{ticket.id} {ticket.title}
                      </Link>
                      {ticketStatusTag(ticket.status)}
                    </Space>
                  </List.Item>
                )}
              />
            ) : (
              <Typography.Text type="secondary">{t('ticket.empty')}</Typography.Text>
            )}
          </Card>
        </Col>
      </Row>

      <Modal
        title={t('ticket.create')}
        open={ticketModalOpen}
        onCancel={() => setTicketModalOpen(false)}
        onOk={() => ticketForm.submit()}
        confirmLoading={createTicketMutation.isPending}
        okText={t('common.ok')}
        cancelText={t('common.cancel')}
      >
        <Form
          form={ticketForm}
          layout="vertical"
          requiredMark={false}
          onFinish={(values) => createTicketMutation.mutate(values)}
        >
          <Form.Item
            label={t('ticket.col.title')}
            name="title"
            rules={[{ required: true, message: t('validation.required') }]}
          >
            <Input />
          </Form.Item>
          <Form.Item
            label={t('ticket.col.assignee')}
            name="assignee_id"
            rules={[{ required: true, message: t('validation.required') }]}
          >
            <Select
              placeholder={t('common.select')}
              loading={membersQuery.isLoading}
              options={(membersQuery.data?.rows ?? [])
                .filter((m) => m.role === 'remediator' || m.role === 'admin')
                .map((m) => ({
                  value: m.user_id,
                  label: `${m.username} (${t(`member.role.${m.role}`)})`,
                }))}
            />
          </Form.Item>
          <Form.Item
            label={t('ticket.col.reviewer')}
            name="reviewer_id"
            dependencies={['assignee_id']}
            rules={[
              { required: true, message: t('validation.required') },
              ({ getFieldValue }) => ({
                validator(_rule, value) {
                  if (!value || getFieldValue('assignee_id') !== value) return Promise.resolve()
                  return Promise.reject(new Error(t('ticket.sameUserError')))
                },
              }),
            ]}
          >
            <Select
              placeholder={t('common.select')}
              loading={membersQuery.isLoading}
              options={(membersQuery.data?.rows ?? [])
                .filter((m) => m.role === 'reviewer' || m.role === 'admin')
                .map((m) => ({
                  value: m.user_id,
                  label: `${m.username} (${t(`member.role.${m.role}`)})`,
                }))}
            />
          </Form.Item>
          <Form.Item
            label={t('ticket.col.dueDate')}
            name="due_date"
            rules={[{ required: true, message: t('validation.required') }]}
          >
            <Input type="datetime-local" />
          </Form.Item>
          <Form.Item label={t('workspace.description')} name="description">
            <Input.TextArea rows={3} />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}
