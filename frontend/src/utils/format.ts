import { t } from '../i18n/zhCN'
import type { Command } from '../api/types'

/** 统一的中文时间格式化，兼容 ISO 字符串与毫秒时间戳。 */
export function formatDateTime(value?: string | number | null): string {
  if (value === undefined || value === null || value === '') return '-'
  const date = typeof value === 'number' ? new Date(value) : new Date(value)
  if (Number.isNaN(date.getTime())) return '-'
  return date.toLocaleString('zh-CN')
}

/** 命令耗时：完成时为秒数，进行中为 "In progress"，失败为 "Error"。 */
export function formatDuration(duration?: number | string): string {
  if (duration === undefined || duration === null) return '-'
  if (typeof duration === 'number') return `${duration.toFixed(2)} 秒`
  if (duration === 'In progress') return t('command.duration.running')
  if (duration === 'Error') return t('command.duration.error')
  return duration
}

export interface StatusTag {
  label: string
  color: string
}

/** 导入命令状态。接口不返回 status 字段，需要按 command / duration 推断。 */
export function commandStatus(command: Command): StatusTag {
  if (command.command === 'error' || command.duration === 'Error') {
    return { label: t('command.status.failed'), color: 'red' }
  }
  if (command.duration === 'In progress' || (command.duration === undefined && !command.metadata?.create_time)) {
    return { label: t('command.status.running'), color: 'blue' }
  }
  return { label: t('command.status.done'), color: 'green' }
}

/** 命令来源，取值为后端枚举 report / shell / agent / cloud_agent / system。 */
export function importSourceLabel(value?: string): string {
  switch (value) {
    case 'report':
      return t('command.source.report')
    case 'shell':
      return t('command.source.shell')
    case 'agent':
      return t('command.source.agent')
    case 'cloud_agent':
      return t('command.source.cloud_agent')
    case 'system':
      return t('command.source.system')
    default:
      return value || '-'
  }
}
