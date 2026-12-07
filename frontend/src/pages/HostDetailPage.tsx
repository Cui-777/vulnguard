import { useState } from 'react'
import { useParams, Link } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { App, Button, Card, Col, Descriptions, Form, Input, Modal, Row, Select, Space, Table, Tag } from 'antd'
import { EditOutlined, PlusOutlined } from '@ant-design/icons'
import { hostApi, memberApi, serviceApi, vulnApi } from '../api/endpoints'
import type { Vulnerability } from '../api/types'
import { useAuth } from '../auth/AuthContext'
import { useWorkspaceParam } from '../hooks/useWorkspaceParam'
import { t } from '../i18n/zhCN'
import { EmptyState, ErrorState, LoadingBlock, PageHeader } from '../components/common/States'
import { SeverityTag, VulnStatusTag } from '../components/common/SeverityTag'

export default function HostDetailPage() {
  const { hostId } = useParams()
  const { workspaceName, isReadonly } = useWorkspaceParam()
  const { session } = useAuth()
  const { message } = App.useApp()
  const queryClient = useQueryClient()
  const [ownershipOpen, setOwnershipOpen] = useState(false)
  const [serviceOpen, setServiceOpen] = useState(false)
  const [ownershipForm] = Form.useForm()
  const [serviceForm] = Form.useForm()

  const myWsRole = session?.is_admin ? 'admin' : session?.workspace_roles?.[workspaceName]
  const canEditOwnership = !isReadonly && myWsRole === 'admin'

  const hostQuery = useQuery({
    queryKey: ['host', workspaceName, hostId],
    queryFn: () => hostApi.get(workspaceName, Number(hostId)),
    enabled: Boolean(workspaceName && hostId),
  })

  const membersQuery = useQuery({
    queryKey: ['members', workspaceName],
    queryFn: () => memberApi.list(workspaceName),
    enabled: Boolean(workspaceName && ownershipOpen),
  })

  const ownershipMutation = useMutation({
    mutationFn: (values: { business_unit?: string; asset_owner_id?: number | null }) =>
      hostApi.patch(workspaceName, Number(hostId), {
        business_unit: values.business_unit ?? '',
        asset_owner_id: values.asset_owner_id ?? null,
      }),
    onSuccess: () => {
      message.success(t('host.ownership.saved'))
      setOwnershipOpen(false)
      queryClient.invalidateQueries({ queryKey: ['host', workspaceName, hostId] })
      queryClient.invalidateQueries({ queryKey: ['hosts', workspaceName] })
    },
    onError: (error: Error) => message.error(error.message),
  })

  const createServiceMutation = useMutation({
    mutationFn: (values: {
      name: string
      port: number
      protocol: string
      version?: string
      status?: string
      description?: string
    }) =>
      serviceApi.create(workspaceName, {
        ...values,
        parent: Number(hostId),
      }),
    onSuccess: () => {
      message.success('服务已新增')
      setServiceOpen(false)
      serviceForm.resetFields()
      queryClient.invalidateQueries({ queryKey: ['host', workspaceName, hostId] })
      queryClient.invalidateQueries({ queryKey: ['services', workspaceName] })
    },
    onError: (error: Error) => message.error(error.message),
  })

  const vulnsQuery = useQuery({
    queryKey: ['host', workspaceName, hostId, 'vulns'],
    queryFn: () =>
      vulnApi.filter(workspaceName, {
        // 漏洞挂在服务上，主机维度的筛选用目标地址匹配
        filters: [{ name: 'target', op: '==', val: hostQuery.data?.ip }],
        limit: 100,
        offset: 0,
      }),
    enabled: Boolean(workspaceName && hostId && hostQuery.data?.ip),
  })

  if (hostQuery.isLoading) return <LoadingBlock />
  if (hostQuery.isError) {
    return <ErrorState message={(hostQuery.error as Error).message} onRetry={() => hostQuery.refetch()} />
  }

  const host = hostQuery.data
  if (!host) return <EmptyState title={t('common.notFound')} />

  const vulnRows = vulnsQuery.data?.rows ?? []

  return (
    <div>
      <PageHeader title={`${t('host.detail.title')}：${host.ip}`} subtitle={host.description || undefined} />

      <Row gutter={[16, 16]}>
        <Col xs={24} lg={10}>
          <Card
            title={t('host.detail.title')}
            extra={
              canEditOwnership ? (
                <Button
                  size="small"
                  icon={<EditOutlined />}
                  onClick={() => {
                    ownershipForm.setFieldsValue({
                      business_unit: host.business_unit ?? '',
                      asset_owner_id: host.asset_owner_id ?? undefined,
                    })
                    setOwnershipOpen(true)
                  }}
                >
                  {t('host.ownership.edit')}
                </Button>
              ) : null
            }
          >
            <Descriptions column={1} size="small" bordered>
              <Descriptions.Item label={t('host.col.ip')}>{host.ip}</Descriptions.Item>
              <Descriptions.Item label={t('host.col.businessUnit')}>{host.business_unit || '-'}</Descriptions.Item>
              <Descriptions.Item label={t('host.col.assetOwner')}>{host.asset_owner_username || '-'}</Descriptions.Item>
              <Descriptions.Item label={t('host.col.hostname')}>
                {host.hostnames?.length ? (
                  <Space size={4} wrap>
                    {host.hostnames.map((name) => (
                      <Tag key={name}>{name}</Tag>
                    ))}
                  </Space>
                ) : (
                  t('host.detail.empty')
                )}
              </Descriptions.Item>
              <Descriptions.Item label={t('host.col.os')}>{host.os || '-'}</Descriptions.Item>
              <Descriptions.Item label={t('host.detail.mac')}>{host.mac || '-'}</Descriptions.Item>
              <Descriptions.Item label={t('common.createdAt')}>
                {new Date(host.create_date).toLocaleString('zh-CN')}
              </Descriptions.Item>
              <Descriptions.Item label={t('common.updatedAt')}>
                {new Date(host.update_date).toLocaleString('zh-CN')}
              </Descriptions.Item>
            </Descriptions>
          </Card>
        </Col>

        <Col xs={24} lg={14}>
          <Card
            title={t('host.detail.services')}
            extra={
              canEditOwnership ? (
                <Button size="small" icon={<PlusOutlined />} onClick={() => setServiceOpen(true)}>
                  新增服务
                </Button>
              ) : null
            }
          >
            {host.services_status?.length ? (
              <Table
                rowKey="port"
                size="small"
                pagination={false}
                dataSource={host.services_status}
                columns={[
                  { title: t('service.col.name'), dataIndex: 'name', render: (v: string) => v || '-' },
                  { title: t('service.col.port'), dataIndex: 'port' },
                  { title: t('service.col.protocol'), dataIndex: 'protocol', render: (v: string) => v || '-' },
                  { title: t('service.col.status'), dataIndex: 'status', render: (v: string) => v || '-' },
                ]}
              />
            ) : (
              <EmptyState title={t('empty.services')} />
            )}
          </Card>

          <Card title={t('host.detail.vulns')} style={{ marginTop: 16 }}>
            {vulnRows.length === 0 ? (
              <EmptyState title={t('empty.vulns')} />
            ) : (
              <Table
                rowKey="id"
                size="small"
                pagination={{ pageSize: 8, showSizeChanger: false }}
                dataSource={vulnRows as Vulnerability[]}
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
                    title: t('vuln.col.status'),
                    dataIndex: 'status',
                    width: 110,
                    render: (status: string) => <VulnStatusTag status={status} />,
                  },
                ]}
              />
            )}
          </Card>
        </Col>
      </Row>

      <Modal
        title={t('host.ownership.edit')}
        open={ownershipOpen}
        onCancel={() => setOwnershipOpen(false)}
        onOk={() => ownershipForm.submit()}
        confirmLoading={ownershipMutation.isPending}
        okText={t('common.save')}
        cancelText={t('common.cancel')}
      >
        <Form
          form={ownershipForm}
          layout="vertical"
          requiredMark={false}
          onFinish={(values) => ownershipMutation.mutate(values)}
        >
          <Form.Item label={t('host.col.businessUnit')} name="business_unit">
            <Input placeholder={t('host.ownership.businessUnitPlaceholder')} />
          </Form.Item>
          <Form.Item label={t('host.col.assetOwner')} name="asset_owner_id">
            <Select
              allowClear
              showSearch
              optionFilterProp="label"
              loading={membersQuery.isLoading}
              placeholder={t('host.ownership.assetOwnerPlaceholder')}
              options={(membersQuery.data?.rows ?? []).map((m) => ({
                value: m.user_id,
                label: `${m.username} (${t(`member.role.${m.role}`)})`,
              }))}
            />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title="新增主机服务"
        open={serviceOpen}
        onCancel={() => setServiceOpen(false)}
        onOk={() => serviceForm.submit()}
        confirmLoading={createServiceMutation.isPending}
        okText={t('common.save')}
        cancelText={t('common.cancel')}
      >
        <Form
          form={serviceForm}
          layout="vertical"
          requiredMark={false}
          initialValues={{ protocol: 'tcp', status: 'open' }}
          onFinish={(v) => createServiceMutation.mutate({ ...v, port: Number(v.port) })}
        >
          <Form.Item label="服务名称" name="name" rules={[{ required: true, message: t('validation.required') }]}>
            <Input placeholder="例如：https / ssh" />
          </Form.Item>
          <Form.Item label="端口" name="port" rules={[{ required: true, message: t('validation.required') }]}>
            <Input type="number" min={1} max={65535} placeholder="1-65535" />
          </Form.Item>
          <Form.Item label="协议" name="protocol" rules={[{ required: true, message: t('validation.required') }]}>
            <Select options={[{ value: 'tcp', label: 'tcp' }, { value: 'udp', label: 'udp' }]} />
          </Form.Item>
          <Form.Item label="版本" name="version">
            <Input placeholder="例如：nginx 1.27" />
          </Form.Item>
          <Form.Item label="状态" name="status">
            <Select
              options={[
                { value: 'open', label: 'open' },
                { value: 'closed', label: 'closed' },
                { value: 'filtered', label: 'filtered' },
              ]}
            />
          </Form.Item>
          <Form.Item label="描述" name="description">
            <Input.TextArea rows={2} />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}
