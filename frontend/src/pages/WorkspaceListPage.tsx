import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  App,
  Button,
  Card,
  Dropdown,
  Form,
  Input,
  Modal,
  Space,
  Table,
  Tag,
  Tooltip,
  Typography,
} from 'antd'
import { DownOutlined, PlusOutlined, ReloadOutlined } from '@ant-design/icons'
import { useNavigate } from 'react-router-dom'
import { workspaceApi } from '../api/endpoints'
import type { Workspace } from '../api/types'
import { useAuth } from '../auth/AuthContext'
import { useWorkspace } from '../workspace/WorkspaceContext'
import { t } from '../i18n/zhCN'
import { EmptyState, ErrorState, LoadingBlock, PageHeader } from '../components/common/States'

/** 后端只接受 ASCII 名称，规则见 Workspace 模型的 name 约束。 */
const WORKSPACE_NAME_PATTERN = /^[A-z0-9][A-z0-9_$()+-]{0,250}$/

export default function WorkspaceListPage() {
  const { message } = App.useApp()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const { session } = useAuth()
  const isGlobalAdmin = Boolean(session?.roles?.includes('admin'))
  const { current, select, reload: reloadContext } = useWorkspace()
  const [creating, setCreating] = useState(false)
  const [deleteTarget, setDeleteTarget] = useState<Workspace | null>(null)
  const [deleteConfirmation, setDeleteConfirmation] = useState('')
  const [form] = Form.useForm()

  const query = useQuery({
    queryKey: ['workspaces'],
    queryFn: () => workspaceApi.list(),
  })

  const createMutation = useMutation({
    mutationFn: (values: { name: string; description?: string }) => workspaceApi.create(values),
    onSuccess: async (workspace) => {
      message.success(t('workspace.created'))
      setCreating(false)
      form.resetFields()
      await queryClient.invalidateQueries({ queryKey: ['workspaces'] })
      await reloadContext()
      select(workspace.name)
      navigate(`/workspaces/${workspace.name}/dashboard`)
    },
    onError: (error: Error) => {
      message.error(error.message)
    },
  })

  const activateMutation = useMutation({
    mutationFn: (name: string) => workspaceApi.activate(name),
    onSuccess: async (_result, name) => {
      message.success(t('workspace.activated', { name }))
      await queryClient.invalidateQueries({ queryKey: ['workspaces'] })
      await reloadContext()
    },
    onError: (error: Error) => message.error(error.message),
  })

  const deactivateMutation = useMutation({
    mutationFn: (name: string) => workspaceApi.deactivate(name),
    onSuccess: async (_result, name) => {
      message.success(t('workspace.deactivated', { name }))
      await queryClient.invalidateQueries({ queryKey: ['workspaces'] })
      await reloadContext()
    },
    onError: (error: Error) => message.error(error.message),
  })

  const readonlyMutation = useMutation({
    mutationFn: ({ name, readonly }: { name: string; readonly: boolean }) =>
      workspaceApi.changeReadonly(name, readonly),
    onSuccess: async (_result, { name }) => {
      message.success(t('workspace.readonlyChanged', { name }))
      await queryClient.invalidateQueries({ queryKey: ['workspaces'] })
      await reloadContext()
    },
    onError: (error: Error) => message.error(error.message),
  })

  const deleteMutation = useMutation({
    mutationFn: workspaceApi.remove,
    onSuccess: async (_result, name) => {
      setDeleteTarget(null)
      message.success(t('workspace.deleted', { name }))
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['workspaces'] }),
        reloadContext(),
      ])
    },
    onError: (error: Error) => message.error(error.message),
  })

  const openWorkspace = (workspace: Workspace) => {
    select(workspace.name)
    navigate(`/workspaces/${workspace.name}/dashboard`)
  }

  const columns = [
    {
      title: t('workspace.name'),
      dataIndex: 'name',
      key: 'name',
      render: (name: string, record: Workspace) => (
        <a className="vg-clickable" onClick={() => openWorkspace(record)}>
          {name}
        </a>
      ),
    },
    {
      title: t('workspace.description'),
      dataIndex: 'description',
      key: 'description',
      render: (value: string) => (
        <span className="vg-truncate" title={value}>
          {value || t('common.none_')}
        </span>
      ),
    },
    {
      title: t('common.status'),
      key: 'status',
      width: 160,
      render: (_: unknown, record: Workspace) => (
        <Space size={4}>
          {record.active ? (
            <Tag color="green">{t('workspace.active')}</Tag>
          ) : (
            <Tag color="default">{t('workspace.inactive')}</Tag>
          )}
          {record.readonly ? <Tag color="orange">{t('workspace.readOnly')}</Tag> : null}
        </Space>
      ),
    },
    {
      title: t('workspace.hostCount'),
      key: 'hosts',
      width: 100,
      align: 'right' as const,
      render: (_: unknown, record: Workspace) => record.stats?.hosts ?? 0,
    },
    {
      title: t('workspace.serviceCount'),
      key: 'services',
      width: 100,
      align: 'right' as const,
      render: (_: unknown, record: Workspace) => record.stats?.services ?? 0,
    },
    {
      title: t('workspace.vulnCount'),
      key: 'vulns',
      width: 100,
      align: 'right' as const,
      render: (_: unknown, record: Workspace) => record.stats?.total_vulns ?? 0,
    },
    {
      title: t('common.createdAt'),
      dataIndex: 'create_date',
      key: 'create_date',
      width: 190,
      render: (value: string) => (value ? new Date(value).toLocaleString('zh-CN') : t('common.none_')),
    },
    {
      title: t('common.actions'),
      key: 'actions',
      width: 140,
      render: (_: unknown, record: Workspace) => (
        <Space size={4}>
          <Tooltip title={t('workspace.openAction')}>
            <Button size="small" type="link" onClick={() => openWorkspace(record)}>
              {t('common.viewDetails')}
            </Button>
          </Tooltip>
          <Dropdown
            trigger={['click']}
            menu={{
              items: [
                record.active
                  ? {
                      key: 'deactivate',
                      label: t('workspace.deactivate'),
                      onClick: () => deactivateMutation.mutate(record.name),
                    }
                  : {
                      key: 'activate',
                      label: t('workspace.activate'),
                      onClick: () => activateMutation.mutate(record.name),
                    },
                {
                  key: 'readonly',
                  label: record.readonly ? t('workspace.readonlyOff') : t('workspace.readonlyOn'),
                  onClick: () => readonlyMutation.mutate({ name: record.name, readonly: !record.readonly }),
                },
                ...(isGlobalAdmin ? [{
                  key: 'delete',
                  danger: true,
                  label: t('workspace.delete'),
                  onClick: () => {
                    setDeleteConfirmation('')
                    setDeleteTarget(record)
                  },
                }] : []),
              ],
            }}
          >
            <Button size="small" type="link" aria-label={t('common.more')}>
              {t('common.more')} <DownOutlined />
            </Button>
          </Dropdown>
        </Space>
      ),
    },
  ]

  if (query.isLoading) return <LoadingBlock />
  if (query.isError) {
    return <ErrorState message={(query.error as Error).message} onRetry={() => query.refetch()} />
  }

  const rows = query.data?.rows ?? []

  return (
    <div>
      <PageHeader
        title={t('workspace.list.title')}
        subtitle={t('workspace.list.subtitle')}
        extra={
          <Space>
            <Button icon={<ReloadOutlined />} onClick={() => query.refetch()}>
              {t('common.refresh')}
            </Button>
            <Button type="primary" icon={<PlusOutlined />} onClick={() => setCreating(true)}>
              {t('workspace.create')}
            </Button>
          </Space>
        }
      />

      <Card>
        {rows.length === 0 ? (
          <EmptyState title={t('empty.workspaces')} hint={t('empty.hint.workspaces')} />
        ) : (
          <Table
            rowKey="id"
            columns={columns}
            dataSource={rows}
            pagination={false}
            scroll={{ x: 900 }}
          />
        )}
      </Card>

      <Modal
        title={t('workspace.delete')}
        open={isGlobalAdmin && deleteTarget !== null}
        okText={t('common.delete')}
        cancelText={t('common.cancel')}
        confirmLoading={deleteMutation.isPending}
        okButtonProps={{ danger: true, disabled: !deleteTarget || deleteConfirmation !== deleteTarget.name }}
        onOk={() => {
          if (isGlobalAdmin && deleteTarget && deleteConfirmation === deleteTarget.name && !deleteMutation.isPending) {
            deleteMutation.mutate(deleteTarget.name)
          }
        }}
        onCancel={() => {
          if (!deleteMutation.isPending) setDeleteTarget(null)
        }}
      >
        {deleteTarget && (
          <Space direction="vertical" style={{ width: '100%' }}>
            <Typography.Paragraph>{t('workspace.deleteWarning', { name: deleteTarget.name })}</Typography.Paragraph>
            <label htmlFor="workspace-delete-confirmation">{t('workspace.deleteConfirmation')}</label>
            <Input
              id="workspace-delete-confirmation"
              value={deleteConfirmation}
              disabled={deleteMutation.isPending}
              onChange={(event) => setDeleteConfirmation(event.target.value)}
            />
          </Space>
        )}
      </Modal>

      <Modal
        title={t('workspace.createTitle')}
        open={creating}
        onCancel={() => setCreating(false)}
        okText={t('common.ok')}
        cancelText={t('common.cancel')}
        confirmLoading={createMutation.isPending}
        onOk={() => form.submit()}
        destroyOnClose
      >
        <Form
          form={form}
          layout="vertical"
          onFinish={(values) => createMutation.mutate(values)}
          requiredMark={false}
        >
          <Form.Item
            name="name"
            label={t('workspace.name')}
            rules={[
              { required: true, message: t('validation.required') },
              {
                pattern: WORKSPACE_NAME_PATTERN,
                message: t('workspace.nameInvalid'),
              },
            ]}
            extra={<Typography.Text type="secondary">{t('workspace.nameHint')}</Typography.Text>}
          >
            <Input placeholder={t('workspace.namePlaceholder')} autoFocus />
          </Form.Item>
          <Form.Item name="description" label={t('workspace.description')}>
            <Input.TextArea rows={3} placeholder={t('workspace.descriptionPlaceholder')} />
          </Form.Item>
        </Form>
      </Modal>

      {current ? (
        <Typography.Paragraph type="secondary" style={{ marginTop: 12 }}>
          {t('workspace.current')}：{current.name}
        </Typography.Paragraph>
      ) : null}
    </div>
  )
}
