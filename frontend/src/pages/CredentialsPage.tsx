import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { App, Button, Card, Form, Input, Modal, Popconfirm, Space, Table } from 'antd'
import { DeleteOutlined, DownloadOutlined, EditOutlined, PlusOutlined } from '@ant-design/icons'
import { credentialApi } from '../api/endpoints'
import type { Credential } from '../api/types'
import { useWorkspaceParam } from '../hooks/useWorkspaceParam'
import { t } from '../i18n/zhCN'
import { EmptyState, ErrorState, LoadingBlock, PageHeader } from '../components/common/States'

export default function CredentialsPage() {
  const { workspaceName, isReadonly } = useWorkspaceParam()
  const { message } = App.useApp()
  const queryClient = useQueryClient()
  const [open, setOpen] = useState(false)
  const [editing, setEditing] = useState<Credential | null>(null)
  const [form] = Form.useForm()

  const query = useQuery({
    queryKey: ['credentials', workspaceName],
    queryFn: () => credentialApi.list(workspaceName, 1, 100),
    enabled: Boolean(workspaceName),
  })

  const createMutation = useMutation({
    mutationFn: (values: { username: string; password: string; endpoint: string }) =>
      credentialApi.create(workspaceName, values),
    onSuccess: () => {
      message.success(t('credential.created'))
      setOpen(false)
      form.resetFields()
      queryClient.invalidateQueries({ queryKey: ['credentials', workspaceName] })
    },
    onError: (error: Error) => message.error(error.message),
  })

  const updateMutation = useMutation({
    mutationFn: (values: { username: string; password: string; endpoint: string }) =>
      credentialApi.update(workspaceName, editing!.id, values),
    onSuccess: () => {
      message.success(t('credential.updated'))
      setOpen(false)
      setEditing(null)
      form.resetFields()
      queryClient.invalidateQueries({ queryKey: ['credentials', workspaceName] })
    },
    onError: (error: Error) => message.error(error.message),
  })

  const deleteMutation = useMutation({
    mutationFn: (id: number) => credentialApi.remove(workspaceName, id),
    onSuccess: () => {
      message.success(t('credential.deleted'))
      queryClient.invalidateQueries({ queryKey: ['credentials', workspaceName] })
    },
    onError: (error: Error) => message.error(error.message),
  })

  const exportMutation = useMutation({
    mutationFn: () => credentialApi.exportCsv(workspaceName),
    onSuccess: (filename) => message.success(`${t('export.success')}：${filename}`),
    onError: (error: Error) => message.error(error.message),
  })

  if (query.isLoading) return <LoadingBlock />
  if (query.isError) {
    return <ErrorState message={(query.error as Error).message} onRetry={() => query.refetch()} />
  }

  const columns = [
    { title: t('credential.col.username'), dataIndex: 'username', key: 'username' },
    {
      title: t('credential.col.password'),
      dataIndex: 'password',
      key: 'password',
      render: (value: string) => (
        <span className="vg-mono">{value ? '••••••••' : '-'}</span>
      ),
    },
    {
      title: t('credential.col.endpoint'),
      dataIndex: 'endpoint',
      key: 'endpoint',
      render: (value: string) => (
        <span className="vg-truncate" style={{ display: 'inline-block', maxWidth: 260 }} title={value}>
          {value || '-'}
        </span>
      ),
    },
    {
      title: t('credential.col.leakDate'),
      dataIndex: 'leak_date',
      key: 'leak_date',
      width: 180,
      render: (value: string | null) => (value ? new Date(value).toLocaleString('zh-CN') : '-'),
    },
    {
      title: t('common.updatedAt'),
      dataIndex: 'update_date',
      key: 'update_date',
      width: 180,
      render: (value: string) => new Date(value).toLocaleString('zh-CN'),
    },
    {
      title: t('common.actions'),
      key: 'actions',
      width: 130,
      render: (_: unknown, record: Credential) => (
        <Space size={4}>
          <Button
            type="text"
            icon={<EditOutlined />}
            aria-label={t('common.edit')}
            disabled={isReadonly}
            onClick={() => {
              setEditing(record)
              setOpen(true)
              form.setFieldsValue({
                username: record.username,
                password: record.password,
                endpoint: record.endpoint,
              })
            }}
          />
          <Popconfirm
            title={t('credential.deleteConfirm', { name: record.username })}
            okText={t('common.ok')}
            cancelText={t('common.cancel')}
            disabled={isReadonly}
            onConfirm={() => deleteMutation.mutate(record.id)}
          >
            <Button type="text" danger icon={<DeleteOutlined />} aria-label={t('common.delete')} disabled={isReadonly} />
          </Popconfirm>
        </Space>
      ),
    },
  ]

  return (
    <div>
      <PageHeader
        title={t('credential.list.title')}
        subtitle={t('credential.list.subtitle', { count: query.data?.count ?? 0 })}
        extra={
          <Space wrap>
            <Button
              icon={<DownloadOutlined />}
              loading={exportMutation.isPending}
              onClick={() => exportMutation.mutate()}
            >
              {t('credential.exportCsv')}
            </Button>
            <Button
              type="primary"
              icon={<PlusOutlined />}
              disabled={isReadonly}
              onClick={() => {
                setEditing(null)
                setOpen(true)
              }}
            >
              {t('credential.createTitle')}
            </Button>
          </Space>
        }
      />

      <Card>
        <Table
          rowKey="id"
          columns={columns}
          dataSource={query.data?.rows ?? []}
          loading={query.isFetching}
          scroll={{ x: 'max-content' }}
          locale={{ emptyText: <EmptyState title={t('empty.credentials')} /> }}
          pagination={{ pageSize: 20, showSizeChanger: false, showTotal: (value) => t('common.total', { count: value }) }}
        />
      </Card>

      <Modal
        title={editing ? t('credential.editTitle') : t('credential.createTitle')}
        open={open}
        onCancel={() => {
          setOpen(false)
          setEditing(null)
        }}
        okText={t('common.ok')}
        cancelText={t('common.cancel')}
        confirmLoading={createMutation.isPending || updateMutation.isPending}
        onOk={() => form.submit()}
        destroyOnClose
      >
        <Form
          form={form}
          layout="vertical"
          requiredMark={false}
          onFinish={(values) =>
            editing ? updateMutation.mutate(values) : createMutation.mutate(values)
          }
        >
          <Form.Item
            label={t('credential.col.username')}
            name="username"
            rules={[{ required: true, message: t('validation.required') }]}
          >
            <Input autoComplete="off" />
          </Form.Item>
          <Form.Item
            label={t('credential.col.password')}
            name="password"
            rules={[{ required: true, message: t('validation.required') }]}
          >
            <Input.Password autoComplete="new-password" />
          </Form.Item>
          <Form.Item
            label={t('credential.col.endpoint')}
            name="endpoint"
            rules={[{ required: true, message: t('validation.required') }]}
            extra={t('credential.endpointHint')}
          >
            <Input placeholder="https://192.0.2.10/" />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}
