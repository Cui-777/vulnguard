import { t } from '../i18n/zhCN'

export const API_BASE = '/_api'

/** 后端错误可能返回 JSON、纯文本或 HTML，这里统一归一化为可展示的中文错误。 */
export class ApiError extends Error {
  status: number
  payload?: unknown

  constructor(message: string, status: number, payload?: unknown) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.payload = payload
  }

  get isUnauthorized() {
    return this.status === 401
  }

  get isForbidden() {
    return this.status === 403
  }
}

function extractMessage(payload: unknown, fallback: string): string {
  if (!payload) return fallback
  if (typeof payload === 'string') {
    const trimmed = payload.trim()
    if (!trimmed) return fallback
    if (trimmed.startsWith('<')) return fallback
    return translateErrorText(trimmed)
  }
  if (typeof payload !== 'object') return fallback

  const record = payload as Record<string, unknown>
  const response = record.response as Record<string, unknown> | undefined
  const fieldErrors = response?.field_errors as Record<string, unknown> | undefined
  if (fieldErrors && typeof fieldErrors === 'object') {
    for (const value of Object.values(fieldErrors)) {
      if (Array.isArray(value) && value.length > 0 && typeof value[0] === 'string') {
        return translateErrorText(value[0])
      }
      if (typeof value === 'string' && value.trim()) {
        return translateErrorText(value.trim())
      }
    }
  }
  const candidates: unknown[] = [
    response?.errors,
    record.errors,
    response?.message,
    record.message,
    record.detail,
  ]
  for (const candidate of candidates) {
    if (Array.isArray(candidate) && candidate.length > 0) {
      const first = candidate[0]
      if (typeof first === 'string') return translateErrorText(first)
      if (first && typeof first === 'object') {
        const obj = first as Record<string, unknown>
        if (typeof obj.message === 'string') return translateErrorText(obj.message)
      }
    }
    if (typeof candidate === 'string' && candidate.trim()) {
      return translateErrorText(candidate.trim())
    }
  }
  return fallback
}

function statusFallback(status: number): string {
  switch (status) {
    case 401:
      return t('session.unauthorized')
    case 403:
      return t('session.forbidden')
    case 404:
      return t('session.notFound')
    case 409:
      return t('session.conflict')
    case 429:
      return t('session.rateLimited')
    default:
      return status >= 500 ? t('session.serverError') : t('session.networkError')
  }
}

/** 后端固定返回的英文错误文案，统一映射为中文提示。 */
const ERROR_TEXT_MAP: Record<string, string> = {
  'Invalid username or password': t('login.invalidCredentials'),
  'Invalid CSRF token.': t('error.csrf'),
  'Altering a readonly workspace is not allowed': t('error.readonlyWorkspace'),
  'Workspace disabled': t('error.workspaceDisabled'),
  "Can't comment non-existent object": t('error.commentMissingObject'),
  "Can't comment object of another workspace": t('error.commentWrongWorkspace'),
  'Comment already exists': t('error.commentDuplicate'),
  'Invalid severity type.': t('error.invalidSeverity'),
  'Invalid vulnerability type.': t('error.invalidVulnType'),
  'Invalid parent type': t('error.invalidParent'),
  'Missing report file': t('error.missingReport'),
  'Invalid report file': t('error.invalidReport'),
  'This field is required.': t('error.fieldRequired'),
  'Missing data to create vulnerabilities templates.': t('error.missingTemplateData'),
  'Invalid password': '当前密码不正确',
  'Your new password must be different than your previous password.': '新密码不能与当前密码相同',
  'Passwords do not match': '两次输入的新密码不一致',
  'Password must be at least 8 characters long and contain at least one uppercase letter, one lowercase letter, one number,and one special character.':
    '新密码至少 8 位，且须包含大写字母、小写字母、数字和特殊字符',
  'You do not have access to this workspace': '您没有访问该工作区的权限',
  'Workspace administrator role is required': '仅工作区管理员或系统管理员可执行此操作',
  'Administrator role is required': '仅系统管理员可执行此操作',
  'Insufficient workspace role for this write operation': '当前工作区角色无权执行该写操作',
  'Assignee and reviewer must be different users': '整改人与复核人必须为不同用户',
  'Assignee must be an active workspace remediator or admin': '整改人必须是当前工作区的有效整改人或管理员',
  'Reviewer must be an active workspace reviewer or admin': '复核人必须是当前工作区的有效复核人或管理员',
  'Only the assigned remediator can submit this ticket': '仅工单指定的整改人可提交整改',
  'Only the assigned reviewer can reject this ticket': '仅工单指定的复核人可退回工单',
  'Only the assigned reviewer can close this ticket': '仅工单指定的复核人可关闭工单',
  'Ticket has been modified concurrently, please refresh and retry': '工单状态已被并发修改，请刷新后重试',
  'Asset owner must be an active member of this workspace': '资产责任人必须是当前工作区的有效成员',
  'Username already exists': '用户名已存在',
  'Email already exists': '邮箱已被使用',
  'Only workspace administrators or remediators can submit exception requests': '仅工作区管理员或整改人可提交白名单/例外申请',
  'Only workspace administrators or reviewers can approve exceptions': '仅工作区管理员或复核人可审批白名单/例外',
  'Only workspace administrators or reviewers can reject exceptions': '仅工作区管理员或复核人可驳回白名单/例外',
  'Only workspace administrators or reviewers can revoke exceptions': '仅工作区管理员或复核人可撤销白名单/例外',
  'Requester cannot approve their own exception request': '申请人不能审批自己提交的例外申请',
  'Requester cannot reject their own exception request': '申请人不能驳回自己提交的例外申请',
  'Requester cannot approve their own extension request': '申请人不能审批自己提交的延期申请',
  'Requester cannot reject their own extension request': '申请人不能驳回自己提交的延期申请',
  'A pending extension request already exists for this ticket': '该工单已存在待审批的延期申请',
  'requested_due_date must be later than the current due_date': '申请的新截止时间必须晚于当前截止时间',
  'This imported command is already linked to the ticket': '该导入记录已关联到此工单',
  'This retest report is already linked to the ticket': '该复测报告已关联到此工单',
  'Only the assigned remediator can submit a retest report': '仅该工单指定的整改人可提交复测报告',
  'Only the assigned reviewer can link submitted retest reports': '仅该工单指定的复核人可确认关联提交的复测报告',
  'Cannot submit a retest report for a closed ticket': '已关闭的工单不能提交复测报告',
  'Invalid report filename': '复测报告文件名无效',
  'Empty retest report': '复测报告为空',
  'Retest report must be at most 20 MiB': '复测报告大小不能超过 20 MiB',
  'Imported command not found in this workspace': '当前工作区未找到该导入记录',
  'Only completed report imports can be linked as retest results': '仅已完成的报告导入记录可关联为复测结果，不允许关联普通活动',
  'Only verified completed report imports can be linked as retest results': '仅经报告上传并实际入库成功的记录可关联为复测结果，不允许关联手工活动',
  'Cannot link an in-progress report import as a retest result': '处理中的报告导入尚未完成，不能关联为复测结果',
  'Cannot link a failed report import as a retest result': '导入失败的报告记录不能关联为复测结果',
  'expires_at must be in the future': '有效期必须晚于当前时间',
  'Invalid or missing CSRF token': 'CSRF 校验失败，请刷新页面后重试',
  'An NVD sync run is already queued or in progress': '已有一轮 NVD 同步任务正在排队或执行中，请勿重复触发',
  'Configure and save initial_start before triggering NVD sync': '请先填写同步起始日期并保存配置，再手动触发',
  'Enabling NVD auto-sync requires an initial_start date': '开启 NVD 自动更新前必须填写同步起始日期',
  'initial_start must precede the current cutoff (UTC now minus 15 minutes)': '同步起始时间必须早于当前采集截止时间（UTC 当前时间前 15 分钟）',
  'NVD API Key must be configured via worker environment or secret file': 'NVD API Key 仅通过后台工作进程环境变量或密钥文件配置',
  'Background task queue is unavailable': '后台任务队列暂不可用，请稍后重试',
}

function translateErrorText(text: string): string {
  return ERROR_TEXT_MAP[text] ?? text
}

let onUnauthorized: (() => void) | null = null

export function setUnauthorizedHandler(handler: () => void) {
  onUnauthorized = handler
}

async function parseBody(response: Response): Promise<unknown> {
  const contentType = response.headers.get('content-type') || ''
  if (response.status === 204) return null
  if (contentType.includes('application/json')) {
    try {
      return await response.json()
    } catch {
      return null
    }
  }
  const text = await response.text()
  return text || null
}

export interface RequestOptions {
  method?: string
  body?: unknown
  formData?: FormData
  query?: Record<string, string | number | boolean | undefined | null>
  headers?: Record<string, string>
  raw?: boolean
  signal?: AbortSignal
}

export async function request<T = unknown>(path: string, options: RequestOptions = {}): Promise<T> {
  const { method = 'GET', body, formData, query, headers = {}, raw, signal } = options

  let url = `${API_BASE}${path}`
  if (query) {
    const params = new URLSearchParams()
    Object.entries(query).forEach(([key, value]) => {
      if (value === undefined || value === null || value === '') return
      params.append(key, String(value))
    })
    const qs = params.toString()
    if (qs) url += `?${qs}`
  }

  const init: RequestInit = {
    method,
    // 会话基于 Cookie，因此所有请求都必须携带同源凭据
    credentials: 'include',
    headers: { Accept: 'application/json', ...headers },
    signal,
  }

  if (formData) {
    init.body = formData
  } else if (body !== undefined) {
    init.headers = { 'Content-Type': 'application/json', ...headers }
    init.body = JSON.stringify(body)
  }

  let response: Response
  try {
    response = await fetch(url, init)
  } catch (error) {
    if ((error as Error).name === 'AbortError') throw error
    throw new ApiError(t('session.networkError'), 0)
  }

  if (raw) {
    if (!response.ok) {
      const payload = await parseBody(response)
      throw new ApiError(extractMessage(payload, statusFallback(response.status)), response.status, payload)
    }
    return response as unknown as T
  }

  const payload = await parseBody(response)

  if (!response.ok) {
    if (response.status === 401) onUnauthorized?.()
    throw new ApiError(
      extractMessage(payload, statusFallback(response.status)),
      response.status,
      payload,
    )
  }

  return payload as T
}

/** 触发浏览器下载，保留后端返回的原始文件名。 */
export async function download(path: string, query?: RequestOptions['query'], fallbackName = 'download.csv') {
  const response = await request<Response>(path, { query, raw: true })
  const blob = await response.blob()

  const disposition = response.headers.get('content-disposition') || ''
  const utf8Match = /filename\*=UTF-8''([^;]+)/i.exec(disposition)
  const plainMatch = /filename="?([^";]+)"?/i.exec(disposition)
  let filename = fallbackName
  if (utf8Match) {
    filename = decodeURIComponent(utf8Match[1])
  } else if (plainMatch) {
    filename = plainMatch[1]
  }

  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = filename
  document.body.appendChild(anchor)
  anchor.click()
  anchor.remove()
  URL.revokeObjectURL(url)
  return filename
}
