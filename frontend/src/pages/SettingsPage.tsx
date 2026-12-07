
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { App, Alert, Button, Card, Descriptions, Form, Input, Modal, Select, Space, Table, Tag, Typography } from 'antd'
import { PlusOutlined } from '@ant-design/icons'
import { useNavigate } from 'react-router-dom'
import { authApi, userApi } from '../api/endpoints'
import type { VulnGuardUser } from '../api/types'
import { useAuth } from '../auth/AuthContext'
import { useThemeMode } from '../theme/ThemeProvider'
import { t } from '../i18n/zhCN'
import { PageHeader } from '../components/common/States'

const PASSWORD_COMPLEXITY_RE = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/

const SYSTEM_ROLE_OPTIONS = [
  { value: 'client', label: '普通用户（client，按工作区分配职责）' },
  { value: 'asset_owner', label: '资产责任人（asset_owner）' },
  { value: 'pentester', label: '安全人员（pentester）' },
  { value: 'workspace_admin', label: '工作区管理员（workspace_admin）' },
  { value: 'admin', label: '系统管理员（admin）' },
]

export default function SettingsPage() {
  const { session, clearSession } = useAuth()
  const { mode, toggle } = useThemeMode()
  const { message } = App.useApp()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [prefForm] = Form.useForm()
  const [passwordForm] = Form.useForm()
  const [userForm] = Form.useForm()
  const [userModalOpen, setUserModalOpen] = useState(false)

  const isGlobalAdmin = Boolean(session?.is_admin || session?.roles?.includes('admin'))

  const usersQuery = useQuery({
    queryKey: ['vulnguard-users'],
    queryFn: () => userApi.list(),
    enabled: isGlobalAdmin,
  })

  const createUserMutation = useMutation({
    mutationFn: (values: { username: string; password: string; email?: string; name?: string; role: string }) =>
      userApi.create(values),
    onSuccess: (created) => {
      message.success(t('settings.userProvision.created', { name: created.username }))
      setUserModalOpen(false)
      userForm.resetFields()
      queryClient.invalidateQueries({ queryKey: ['vulnguard-users'] })
    },
    onError: (error: Error) => {
      message.error(error.message)
    },
  })

  const changePasswordMutation = useMutation({
    mutationFn: (values: { current_password: string; new_password: string; confirm_password: string }) =>
      authApi.changePassword({
        password: values.current_password,
        new_password: values.new_password,
        new_password_confirm: values.confirm_password,
        csrf_token: session?.csrf_token,
      }),
    onSuccess: () => {
      passwordForm.resetFields()
      message.success(t('settings.passwordChangedRelogin'))
      // Faraday 改密后会旋转 fs_uniquifier 并销毁当前会话，清理本地态并引导重新登录
      clearSession()
      navigate('/login', { replace: true })
    },
    onError: (error: Error) => {
      message.error(error.message)
    },
  })

  return (
    <div>
      <PageHeader title={t('settings.title')} />

      <Space direction="vertical" size={16} style={{ width: '100%' }}>
        <Card title={t('settings.profile')}>
          <Descriptions column={1} size="small" bordered>
            <Descriptions.Item label={t('settings.username')}>{session?.name ?? '-'}</Descriptions.Item>
            <Descriptions.Item label={t('settings.email')}>{session?.email ?? '-'}</Descriptions.Item>
            <Descriptions.Item label={t('settings.roles')}>
              <Space size={4} wrap>
                {(session?.roles ?? []).map((role) => (
                  <Tag key={role}>{role}</Tag>
                ))}
              </Space>
            </Descriptions.Item>
          </Descriptions>
        </Card>

        <Card title={t('settings.preferences')}>
          <Form form={prefForm} layout="vertical" requiredMark={false} style={{ maxWidth: 480 }}>
            <Form.Item label={t('settings.language')} extra={t('settings.languageHint')}>
              <Select
                value="zh-CN"
                options={[{ value: 'zh-CN', label: '简体中文（zh-CN）' }]}
                disabled
              />
            </Form.Item>
            <Form.Item label={t('settings.theme')}>
              <Select
                value={mode}
                onChange={toggle}
                options={[
                  { value: 'light', label: t('settings.theme.light') },
                  { value: 'dark', label: t('settings.theme.dark') },
                ]}
              />
            </Form.Item>
          </Form>
        </Card>

        <Card title={t('settings.changePassword')}>
          <Form
            form={passwordForm}
            layout="vertical"
            requiredMark={false}
            style={{ maxWidth: 480 }}
            onFinish={(values) => changePasswordMutation.mutate(values)}
          >
            <Form.Item
              label={t('settings.currentPassword')}
              name="current_password"
              rules={[{ required: true, message: t('validation.required') }]}
            >
              <Input.Password autoComplete="current-password" />
            </Form.Item>
            <Form.Item
              label={t('settings.newPassword')}
              name="new_password"
              rules={[
                { required: true, message: t('validation.required') },
                { pattern: PASSWORD_COMPLEXITY_RE, message: t('settings.passwordRule') },
              ]}
              extra={t('settings.passwordRule')}
            >
              <Input.Password autoComplete="new-password" />
            </Form.Item>
            <Form.Item
              label={t('settings.confirmPassword')}
              name="confirm_password"
              dependencies={['new_password']}
              rules={[
                { required: true, message: t('validation.required') },
                ({ getFieldValue }) => ({
                  validator(_rule, value) {
                    if (!value || getFieldValue('new_password') === value) return Promise.resolve()
                    return Promise.reject(new Error(t('settings.passwordMismatch')))
                  },
                }),
              ]}
            >
              <Input.Password autoComplete="new-password" />
            </Form.Item>
            <Button type="primary" htmlType="submit" loading={changePasswordMutation.isPending}>
              {t('common.save')}
            </Button>
          </Form>
        </Card>

        {isGlobalAdmin ? (
          <Card
            title={t('settings.userProvision.title')}
            extra={
              <Button type="primary" icon={<PlusOutlined />} onClick={() => setUserModalOpen(true)}>
                {t('settings.userProvision.create')}
              </Button>
            }
          >
            <Typography.Paragraph type="secondary" style={{ marginTop: 0 }}>
              {t('settings.userProvision.desc')}
            </Typography.Paragraph>
            <Table<VulnGuardUser>
              rowKey="id"
              size="small"
              pagination={{ pageSize: 10, showSizeChanger: false }}
              loading={usersQuery.isLoading}
              dataSource={usersQuery.data?.rows ?? []}
              columns={[
                { title: t('settings.username'), dataIndex: 'username' },
                { title: t('settings.email'), dataIndex: 'email', render: (v: string | null | undefined) => v || '-' },
                {
                  title: t('settings.roles'),
                  dataIndex: 'roles',
                  render: (roles: string[]) => (
                    <Space size={4} wrap>
                      {(roles ?? []).map((r) => (
                        <Tag key={r}>{r}</Tag>
                      ))}
                    </Space>
                  ),
                },
              ]}
            />
          </Card>
        ) : null}

        <Card title={t('nav.section.admin')}>
          <Alert
            type="warning"
            showIcon
            message={t('settings.usersUpgrade')}
            description={t('settings.notificationsUpgrade')}
          />
          <Typography.Paragraph type="secondary" style={{ marginTop: 12 }}>
            {t('upgrade.analytics')}
          </Typography.Paragraph>
          <Typography.Paragraph type="secondary">{t('upgrade.planner')}</Typography.Paragraph>
          <Typography.Paragraph type="secondary">{t('upgrade.reports')}</Typography.Paragraph>
        </Card>
      </Space>

      <Modal
        title={t('settings.userProvision.create')}
        open={userModalOpen}
        onCancel={() => setUserModalOpen(false)}
        onOk={() => userForm.submit()}
        confirmLoading={createUserMutation.isPending}
        okText={t('common.ok')}
        cancelText={t('common.cancel')}
      >
        <Form
          form={userForm}
          layout="vertical"
          requiredMark={false}
          initialValues={{ role: 'client' }}
          onFinish={(values) => createUserMutation.mutate(values)}
        >
          <Form.Item
            label={t('settings.username')}
            name="username"
            rules={[{ required: true, message: t('validation.required') }]}
          >
            <Input autoComplete="off" placeholder="例如：dev_alice" />
          </Form.Item>
          <Form.Item label={t('settings.email')} name="email">
            <Input autoComplete="off" placeholder="可选，例如：alice@example.com" />
          </Form.Item>
          <Form.Item
            label={t('login.password')}
            name="password"
            rules={[
              { required: true, message: t('validation.required') },
              { pattern: PASSWORD_COMPLEXITY_RE, message: t('settings.passwordRule') },
            ]}
            extra={t('settings.passwordRule')}
          >
            <Input.Password autoComplete="new-password" />
          </Form.Item>
          <Form.Item
            label={t('settings.userProvision.role')}
            name="role"
            rules={[{ required: true, message: t('validation.required') }]}
          >
            <Select options={SYSTEM_ROLE_OPTIONS} />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}
