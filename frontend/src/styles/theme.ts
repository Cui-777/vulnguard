import type { ThemeConfig } from 'antd'

/** VulnGuard 配色：以青绿色为主色，石板灰为界面底色，浅色/深色两套主题共用同一组语义色。 */
export const vulnguardPalette = {
  primary: '#0d9488',
  primaryHover: '#14b8a6',
  primaryActive: '#0f766e',
  accent: '#e11d48',
  info: '#2563eb',
  success: '#16a34a',
  warning: '#d97706',
  error: '#dc2626',
  critical: '#8b1a1a',
  high: '#c0392b',
  medium: '#b7791f',
  low: '#2b6cb0',
  infoSeverity: '#4a5568',
  unclassified: '#718096',
}

export const fontStack =
  '"PingFang SC", "HarmonyOS Sans SC", "Microsoft YaHei", "Source Han Sans SC", "Noto Sans CJK SC", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif'

export const monoFontStack =
  '"JetBrains Mono", "Cascadia Code", Consolas, "SF Mono", Menlo, "Courier New", monospace'

export function buildTheme(mode: 'light' | 'dark'): ThemeConfig {
  const dark = mode === 'dark'
  return {
    token: {
      colorPrimary: vulnguardPalette.primary,
      colorInfo: vulnguardPalette.info,
      colorSuccess: vulnguardPalette.success,
      colorWarning: vulnguardPalette.warning,
      colorError: vulnguardPalette.error,
      colorLink: vulnguardPalette.primary,
      borderRadius: 6,
      fontFamily: fontStack,
      fontSize: 14,
      colorBgLayout: dark ? '#0b1220' : '#f2f5f8',
      colorTextBase: dark ? '#e6edf3' : '#1f2933',
    },
    components: {
      Layout: {
        headerBg: dark ? '#111c2e' : '#ffffff',
        siderBg: dark ? '#111c2e' : '#ffffff',
        bodyBg: dark ? '#0b1220' : '#f2f5f8',
        headerHeight: 56,
        headerPadding: '0 20px',
      },
      Menu: {
        darkItemBg: dark ? '#111c2e' : '#ffffff',
        darkSubMenuItemBg: dark ? '#0d1727' : '#f7fafc',
        darkItemSelectedBg: dark ? '#0f766e' : '#e6f6f4',
        darkItemSelectedColor: dark ? '#ffffff' : '#0f766e',
        darkItemColor: dark ? '#cbd5e1' : '#334155',
        itemMarginInline: 6,
        itemHeight: 40,
      },
      Table: {
        headerBg: dark ? '#16233a' : '#f5f8fa',
        headerColor: dark ? '#cbd5e1' : '#334155',
        rowHoverBg: dark ? '#16233a' : '#f0f9f8',
        cellPaddingBlock: 10,
      },
      Card: {
        headerBg: 'transparent',
      },
      Pagination: {
        itemActiveBg: vulnguardPalette.primary,
      },
      Descriptions: {
        labelBg: dark ? '#16233a' : '#f5f8fa',
      },
      Tag: {
        defaultBg: dark ? '#1e293b' : '#f1f5f9',
      },
    },
  }
}
