import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Alert, App, Button, Card, Form, Modal, Popconfirm, Select, Table, Tag } from 'antd'
import { DeleteOutlined, PlusOutlined } from '@ant-design/icons'
import { memberApi, userApi } from '../api/endpoints'
import type { WorkspaceMember, WorkspaceMemberRole } from '../api/types'
import { useAuth } from '../auth/AuthContext'
import { useWorkspaceParam } from '../hooks/useWorkspaceParam'
import { t } from '../i18n/zhCN'
import { EmptyState, ErrorState, LoadingBlock, PageHeader } from '../components/common/States'

const ROLE_OPTIONS: { value: WorkspaceMemberRole; label: string }[] = [
  { value: 'admin', label: t('member.role.admin') },
  { value: 'remediator', label: t('member.role.remediator') },
  { value: 'reviewer', label: t('member.role.reviewer') },
]

function roleColor(role: WorkspaceMemberRole): string {
  if (role === 'admin') return 'purple'
  if (role === 'remediator') return 'blue'
  return 'green'
}

export default function WorkspaceMembersPage() {
  const { workspaceName, isReadonly } = useWorkspaceParam()
  const { session } = useAuth()
  const { message } = App.useApp()
  const queryClient = useQueryClient()
  const [modalOpen, setModalOpen] = useState(false)
  const [form] = Form.useForm()

  const membersQuery = useQuery({
    queryKey: ['members', workspaceName],
    queryFn: () => memberApi.list(workspaceName),
    enabled: Boolean(workspaceName),
  })

  const isWorkspaceAdmin = Boolean(
    session?.is_admin ||
      membersQuery.data?.my_role === 'admin' ||
      session?.workspace_roles?.[workspaceName] === 'admin',
  )
  const canManage = isWorkspaceAdmin && !isReadonly

  const usersQuery = useQuery({
    queryKey: ['vulnguard-users'],
    queryFn: () => userApi.list(),
    enabled: canManage && modalOpen,
  })

  const upsertMutation = useMutation({
    mutationFn: (values: { user_id: number; role: WorkspaceMemberRole }) =>
      memberApi.upsert(workspaceName, values),
    onSuccess: () => {
      message.success(t('member.saved'))
      setModalOpen(false)
      form.resetFields()
      queryClient.invalidateQueries({ queryKey: ['members', workspaceName] })
    },
    onError: (error: Error) => message.error(error.message),
  })

  const updateRoleMutation = useMutation({
    mutationFn: ({ userId, role }: { userId: number; role: WorkspaceMemberRole }) =>
      memberApi.update(workspaceName, userId, { role }),
    onSuccess: () => {
      message.success(t('member.saved'))
      queryClient.invalidateQueries({ queryKey: ['members', workspaceName] })
    },
    onError: (error: Error) => message.error(error.message),
  })

  const removeMutation = useMutation({
    mutationFn: (userId: number) => memberApi.remove(workspaceName, userId),
    onSuccess: () => {
      message.success(t('member.removed'))
      queryClient.invalidateQueries({ queryKey: ['members', workspaceName] })
    },
    onError: (error: Error) => message.error(error.message),
  })

  if (membersQuery.isLoading) return <LoadingBlock />
  if (membersQuery.isError) {
    return (
      <ErrorState
        message={(membersQuery.error as Error).message}
        onRetry={() => membersQuery.refetch()}
      />
    )
  }

  const rows = membersQuery.data?.rows ?? []

  return (
    <div>
      <PageHeader
        title={t('member.title')}
        subtitle={t('member.subtitle')}
        extra={
          canManage ? (
            <Button type="primary" icon={<PlusOutlined />} onClick={() => setModalOpen(true)}>
              {t('member.add')}
            </Button>
          ) : null
        }
      />

      {isReadonly ? (
        <Alert type="warning" showIcon message={t('workspace.readOnlyHint')} style={{ marginBottom: 16 }} />
      ) : null}

      <Card>
        <Table<WorkspaceMember>
          rowKey="user_id"
          dataSource={rows}
          loading={membersQuery.isFetching}
          pagination={false}
          locale={{ emptyText: <EmptyState title={t('member.empty')} /> }}
          columns={[
            {
              title: t('member.col.username'),
              dataIndex: 'username',
            },
            {
              title: t('member.col.email'),
              dataIndex: 'email',
              render: (email: string | null | undefined) => email || '-',
            },
            {
              title: t('member.col.role'),
              dataIndex: 'role',
              width: 200,
              render: (role: WorkspaceMemberRole, record) =>
                canManage ? (
                  <Select
                    size="small"
                    value={role}
                    style={{ width: 150 }}
                    loading={updateRoleMutation.isPending}
                    options={ROLE_OPTIONS}
                    onChange={(nextRole) => updateRoleMutation.mutate({ userId: record.user_id, role: nextRole })}
                  />
                ) : (
                  <Tag color={roleColor(role)}>{t(`member.role.${role}`)}</Tag>
                ),
            },
            ...(canManage
              ? [
                  {
                    title: t('common.actions'),
                    key: 'actions',
                    width: 110,
                    render: (_: unknown, record: WorkspaceMember) => (
                      <Popconfirm
                        title={t('member.removeConfirm', { name: record.username })}
                        okText={t('common.ok')}
                        cancelText={t('common.cancel')}
                        onConfirm={() => removeMutation.mutate(record.user_id)}
                      >
                        <Button danger size="small" icon={<DeleteOutlined />} loading={removeMutation.isPending}>
                          {t('common.delete')}
                        </Button>
                      </Popconfirm>
                    ),
                  },
                ]
              : []),
          ]}
        />
      </Card>

      <Modal
        title={t('member.add')}
        open={modalOpen}
        onCancel={() => setModalOpen(false)}
        onOk={() => form.submit()}
        confirmLoading={upsertMutation.isPending}
        okText={t('common.save')}
        cancelText={t('common.cancel')}
      >
        <Form
          form={form}
          layout="vertical"
          requiredMark={false}
          onFinish={(values) => upsertMutation.mutate(values)}
        >
          <Form.Item
            label={t('member.col.username')}
            name="user_id"
            rules={[{ required: true, message: t('validation.required') }]}
          >
            <Select
              showSearch
              optionFilterProp="label"
              loading={usersQuery.isLoading}
              placeholder={t('common.select')}
              options={(usersQuery.data?.rows ?? []).map((u) => ({
                value: u.id,
                label: `${u.username}${u.email ? ` (${u.email})` : ''}`,
              }))}
            />
          </Form.Item>
          <Form.Item
            label={t('member.col.role')}
            name="role"
            rules={[{ required: true, message: t('validation.required') }]}
            initialValue="remediator"
          >
            <Select options={ROLE_OPTIONS} />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}
