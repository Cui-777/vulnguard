import { useState } from 'react'
import { Alert, Button, Card, Form, Input, Typography } from 'antd'
import { LockOutlined, MailOutlined } from '@ant-design/icons'
import { useNavigate } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { ApiError } from '../api/client'
import { t } from '../i18n/zhCN'
import BrandMark from '../components/layout/BrandMark'

export default function LoginPage() {
  const { login } = useAuth()
  const navigate = useNavigate()
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const onFinish = async (values: { email: string; password: string }) => {
    setLoading(true)
    setError(null)
    try {
      await login(values.email, values.password)
      navigate('/', { replace: true })
    } catch (err) {
      if (err instanceof ApiError && err.status === 400) {
        setError(t('login.invalidCredentials'))
      } else {
        setError(err instanceof Error ? err.message : String(err))
      }
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="vg-login-page">
      <Card className="vg-login-card" aria-label={t('login.title')}>
        <div className="vg-login-brand">
          <BrandMark />
        </div>
        <Typography.Paragraph type="secondary" style={{ padding: '0 28px' }}>
          {t('login.subtitle')}
        </Typography.Paragraph>

        {error ? (
          <Alert
            type="error"
            showIcon
            message={error}
            style={{ margin: '0 28px 16px' }}
            role="alert"
            closable
            onClose={() => setError(null)}
          />
        ) : null}

        <Form
          layout="vertical"
          onFinish={onFinish}
          requiredMark={false}
          style={{ padding: '0 28px 28px' }}
          aria-label={t('login.title')}
        >
          <Form.Item
            name="email"
            label={t('login.email')}
            rules={[{ required: true, message: t('login.emailRequired') }]}
            extra={<Typography.Text type="secondary">{t('login.usernameHint')}</Typography.Text>}
          >
            <Input
              prefix={<MailOutlined />}
              placeholder={t('login.emailPlaceholder')}
              autoComplete="username"
              autoFocus
              size="large"
            />
          </Form.Item>

          <Form.Item
            name="password"
            label={t('login.password')}
            rules={[{ required: true, message: t('login.passwordRequired') }]}
          >
            <Input.Password
              prefix={<LockOutlined />}
              placeholder={t('login.passwordPlaceholder')}
              autoComplete="current-password"
              size="large"
            />
          </Form.Item>

          <Button type="primary" htmlType="submit" block size="large" loading={loading}>
            {loading ? t('login.submitting') : t('login.submit')}
          </Button>
        </Form>
      </Card>
    </div>
  )
}
