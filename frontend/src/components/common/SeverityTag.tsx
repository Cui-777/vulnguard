import { Tag, Tooltip } from 'antd'
import { severityColor, severityLabel, t, vulnStatusColor, vulnStatusLabel } from '../../i18n/zhCN'

export function SeverityTag({ severity }: { severity?: string | null }) {
  const color = severityColor(severity)
  return (
    <Tag color={color} style={{ color: '#ffffff', borderColor: color }}>
      {severityLabel(severity)}
    </Tag>
  )
}

export function VulnStatusTag({ status }: { status?: string | null }) {
  return <Tag color={vulnStatusColor(status)}>{vulnStatusLabel(status)}</Tag>
}

/** 严重等级分布条，同时提供无障碍文本说明。 */
export function SeverityBar({
  data,
}: {
  data: { name: string; count: number; label: string; color: string }[]
}) {
  const total = data.reduce((sum, item) => sum + item.count, 0)
  const summary = data.map((item) => `${item.label} ${item.count}`).join('，')
  return (
    <div>
      <div className="vg-severity-bar" role="img" aria-label={`${t('dashboard.severityDistribution')}：${summary}`}>
        {total === 0 ? null : data.map((item) => (
          <Tooltip key={item.name} title={`${item.label}：${item.count}`}>
            <span
              style={{ width: `${(item.count / total) * 100}%`, background: item.color }}
              aria-hidden="true"
            />
          </Tooltip>
        ))}
      </div>
      <div style={{ marginTop: 12, display: 'flex', flexWrap: 'wrap', gap: 16 }}>
        {data.map((item) => (
          <span key={item.name} style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            <span
              style={{ width: 10, height: 10, borderRadius: 2, background: item.color, display: 'inline-block' }}
              aria-hidden="true"
            />
            <span>{item.label}</span>
            <strong>{item.count}</strong>
          </span>
        ))}
      </div>
    </div>
  )
}
