import { t } from '../../i18n/zhCN'

export default function BrandMark({ collapsed = false }: { collapsed?: boolean }) {
  return (
    <span className="vg-brand-mark">
      <svg width="26" height="26" viewBox="0 0 32 32" role="img" aria-label={t('app.name')}>
        <defs>
          <linearGradient id="vgShield" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#14b8a6" />
            <stop offset="100%" stopColor="#0d9488" />
          </linearGradient>
        </defs>
        <path
          d="M16 2.5 4.5 7v9.2C4.5 23 9.3 28.2 16 30c6.7-1.8 11.5-7 11.5-13.8V7L16 2.5Z"
          fill="url(#vgShield)"
        />
        <path
          d="M11.5 16.2l3.1 3.2 6-6.6"
          fill="none"
          stroke="#ffffff"
          strokeWidth="2.4"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
      {!collapsed && <span>{t('app.name')}</span>}
    </span>
  )
}
