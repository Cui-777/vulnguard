import { Button, Empty, Result, Spin } from 'antd'
import type { ReactNode } from 'react'
import { t } from '../../i18n/zhCN'

export function LoadingBlock({ tip }: { tip?: string }) {
  return (
    <div
      style={{ display: 'flex', justifyContent: 'center', padding: '48px 0' }}
      role="status"
      aria-live="polite"
      aria-label={tip ?? t('common.loading')}
    >
      <Spin tip={tip ?? t('common.loading')} />
    </div>
  )
}

export function EmptyState({
  title,
  hint,
  action,
}: {
  title: string
  hint?: string
  action?: ReactNode
}) {
  return (
    <div style={{ padding: '40px 16px', textAlign: 'center' }}>
      <Empty
        image={Empty.PRESENTED_IMAGE_SIMPLE}
        description={
          <div>
            <div style={{ fontSize: 15, color: 'rgba(0,0,0,0.72)' }}>{title}</div>
            {hint ? <div className="vg-empty-hint">{hint}</div> : null}
          </div>
        }
      >
        {action}
      </Empty>
    </div>
  )
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <Result
      status="warning"
      title={t('common.actions')}
      subTitle={message}
      extra={
        onRetry ? (
          <Button type="primary" onClick={onRetry}>
            {t('common.retry')}
          </Button>
        ) : null
      }
    />
  )
}

export function PageHeader({
  title,
  subtitle,
  extra,
}: {
  title: string
  subtitle?: ReactNode
  extra?: ReactNode
}) {
  return (
    <div className="vg-page-header">
      <div>
        <h1 className="vg-page-title">{title}</h1>
        {subtitle ? <div className="vg-page-subtitle">{subtitle}</div> : null}
      </div>
      {extra ? <div>{extra}</div> : null}
    </div>
  )
}
