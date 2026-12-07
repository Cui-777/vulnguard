import { request, download } from './client'
import type {
  Activity,
  Agent,
  AgentExecution,
  AssetImportItem,
  AssetImportResult,
  Attachment,
  Comment,
  Command,
  Credential,
  FilterQuery,
  Host,
  KbDetailResponse,
  KbNvdSyncConfigInput,
  KbNvdSyncState,
  KbSearchResponse,
  KbSource,
  RemediationReport,
  RemediationTicket,
  SearchFilter,
  Service,
  SessionPayload,
  TicketRetestResult,
  VulnGuardUser,
  Vulnerability,
  VulnerabilityException,
  VulnerabilityExceptionScope,
  VulnerabilityExceptionType,
  VulnerabilityPatch,
  VulnerabilityTemplate,
  VulnerabilityWrite,
  Workspace,
  WorkspaceMember,
  WorkspaceMemberRole,
  WorkspaceTodos,
} from './types'

/** 服务端列表响应统一信封：不同模块的数组键名不同，这里统一拆出 rows 与 count。 */
export interface Envelope<T> {
  rows: T[]
  count: number
}

function envelope<T>(payload: any, key = 'rows'): Envelope<T> {
  if (Array.isArray(payload)) {
    return { rows: payload as T[], count: payload.length }
  }
  const list = (payload?.[key] ?? payload?.rows ?? []) as any[]
  const count =
    typeof payload?.count === 'number'
      ? payload.count
      : Array.isArray(payload?.vulnerabilities)
        ? payload.vulnerabilities.length
        : list.length
  return { rows: list.map((item) => (item && typeof item === 'object' && 'value' in item ? item.value : item)), count }
}

// ---------------- 会话与认证 ----------------

export const authApi = {
  login: (email: string, password: string) =>
    request<{ meta?: { code: number }; response?: unknown }>('/login', {
      method: 'POST',
      body: { email, password },
    }),
  logout: () => request('/logout', { method: 'POST' }),
  changePassword: (payload: {
    password: string
    new_password: string
    new_password_confirm: string
    csrf_token?: string
  }) =>
    request<{ meta?: { code: number }; response?: unknown }>('/change', {
      method: 'POST',
      body: payload,
    }),
  session: () => request<SessionPayload>('/session'),
  config: () => request<{ sso_enabled: boolean }>('/config'),
}

// ---------------- 工作区 ----------------

export const workspaceApi = {
  list: () => request<any>('/v3/ws').then((p) => envelope<Workspace>(p)),
  filter: (query: FilterQuery) =>
    request<any>('/v3/ws/filter', { query: { q: JSON.stringify(query) } }).then((p) =>
      envelope<Workspace>(p),
    ),
  create: (data: { name: string; description?: string }) =>
    request<Workspace>('/v3/ws', { method: 'POST', body: data }),
  remove: (name: string) =>
    request<null>(`/v3/ws/${encodeURIComponent(name)}`, { method: 'DELETE' }),
  get: (id: number) => request<Workspace>(`/v3/ws/${id}`),
  update: (id: number, data: Partial<Workspace>) =>
    request<Workspace>(`/v3/ws/${id}`, { method: 'PUT', body: data }),
  /** 启用工作区。路由参数是工作区名而非 id。 */
  activate: (name: string) => request<boolean>(`/v3/ws/${name}/activate/`, { method: 'PUT' }),
  /** 停用工作区。路由参数是工作区名而非 id。 */
  deactivate: (name: string) => request<boolean>(`/v3/ws/${name}/deactivate/`, { method: 'PUT' }),
  /** 切换只读标记。路由参数是工作区名而非 id。 */
  changeReadonly: (name: string, readonly: boolean) =>
    request<boolean>(`/v3/ws/${name}/change_readonly/`, { method: 'PUT', body: { readonly } }),
  activities: (ws: string) =>
    request<any>(`/v3/ws/${ws}/activities`).then((p) => envelope<Activity>(p, 'activities')),
  exportData: (ws: string) =>
    download(`/v3/ws/${ws}/export_data`, { format: 'xml_metasploit' }, `Faraday-${ws}-data.xml`),
}

// ---------------- 资产（主机） ----------------

export const hostApi = {
  list: (ws: string, page = 1, pageSize = 50) =>
    request<any>(`/v3/ws/${ws}/hosts`, { query: { page, page_size: pageSize } }).then((p) =>
      envelope<Host>(p),
    ),
  filter: (ws: string, query: FilterQuery) =>
    request<any>(`/v3/ws/${ws}/hosts/filter`, { query: { q: JSON.stringify(query) } }).then((p) =>
      envelope<Host>(p),
    ),
  get: (ws: string, id: number) => request<Host>(`/v3/ws/${ws}/hosts/${id}`),
  create: (
    ws: string,
    data: {
      ip: string
      os?: string
      description: string
      hostnames?: string[]
      business_unit?: string
      asset_owner_id?: number | null
    },
  ) => request<Host>(`/v3/ws/${ws}/hosts`, { method: 'POST', body: data }),
  update: (ws: string, id: number, data: Partial<Host>) =>
    request<Host>(`/v3/ws/${ws}/hosts/${id}`, { method: 'PUT', body: data }),
  patch: (ws: string, id: number, data: Partial<Host>) =>
    request<Host>(`/v3/ws/${ws}/hosts/${id}`, { method: 'PATCH', body: data }),
  importAssets: (ws: string, items: AssetImportItem[]) =>
    request<AssetImportResult>(`/v3/ws/${ws}/assets/import`, { method: 'POST', body: { items } }),
  claim: (ws: string, data: { host_ids: number[]; business_unit?: string; asset_owner_id?: number | null }) =>
    request<{ claimed: number; host_ids: number[] }>(`/v3/ws/${ws}/hosts/claim`, { method: 'POST', body: data }),
  count: (ws: string, groupBy = 'os') =>
    request<{ groups: { count: number; name: string }[]; total_count: number }>(
      `/v3/ws/${ws}/hosts/count`,
      { query: { group_by: groupBy } },
    ),
  toolsHistory: (ws: string, id: number) => request<any>(`/v3/ws/${ws}/hosts/${id}/tools_history`),
}

// ---------------- 服务 ----------------

export const serviceApi = {
  list: (ws: string, page = 1, pageSize = 50) =>
    request<any>(`/v3/ws/${ws}/services`, { query: { page, page_size: pageSize } }).then((p) =>
      envelope<Service>(p, 'services'),
    ),
  filter: (ws: string, query: FilterQuery) =>
    request<any>(`/v3/ws/${ws}/services/filter`, { query: { q: JSON.stringify(query) } }).then((p) =>
      envelope<Service>(p, 'services'),
    ),
  get: (ws: string, id: number) => request<Service>(`/v3/ws/${ws}/services/${id}`),
  create: (
    ws: string,
    data: {
      name: string
      port: number | string
      protocol: string
      version?: string
      description?: string
      status?: string
      parent: number
    },
  ) =>
    request<Service>(`/v3/ws/${ws}/services`, {
      method: 'POST',
      body: { ...data, port: String(data.port) },
    }),
  update: (ws: string, id: number, data: Partial<Service>) =>
    request<Service>(`/v3/ws/${ws}/services/${id}`, { method: 'PUT', body: data }),
}

// ---------------- 漏洞 ----------------

export const vulnApi = {
  list: (ws: string, page = 1, pageSize = 50) =>
    request<any>(`/v3/ws/${ws}/vulns`, { query: { page, page_size: pageSize } }).then((p) =>
      envelope<Vulnerability>(p, 'vulnerabilities'),
    ),
  filter: (ws: string, query: FilterQuery) =>
    request<any>(`/v3/ws/${ws}/vulns/filter`, { query: { q: JSON.stringify(query) } }).then((p) =>
      envelope<Vulnerability>(p, 'vulnerabilities'),
    ),
  get: (ws: string, id: number) => request<Vulnerability>(`/v3/ws/${ws}/vulns/${id}`),
  create: (ws: string, data: VulnerabilityWrite) =>
    request<Vulnerability>(`/v3/ws/${ws}/vulns`, { method: 'POST', body: data }),
  /** 整条更新。接口要求带上 name/severity/status/parent/parent_type/type，且不接受 issuetracker。 */
  update: (ws: string, id: number, data: VulnerabilityWrite) =>
    request<Vulnerability>(`/v3/ws/${ws}/vulns/${id}`, { method: 'PUT', body: data }),
  patch: (ws: string, id: number, data: VulnerabilityPatch) =>
    request<Vulnerability>(`/v3/ws/${ws}/vulns/${id}`, { method: 'PATCH', body: data }),
  remove: (ws: string, id: number) => request(`/v3/ws/${ws}/vulns/${id}`, { method: 'DELETE' }),
  bulkUpdate: (ws: string, ids: number[], data: { status: string }) =>
    request<{ updated: number }>(`/v3/ws/${ws}/vulns`, { method: 'PATCH', body: { ids, ...data } }),
  bulkDelete: (ws: string, ids: number[]) =>
    request<{ deleted: number }>(`/v3/ws/${ws}/vulns`, { method: 'DELETE', body: { ids } }),
  count: (ws: string, groupBy = 'severity') =>
    request<{ groups: { count: number; name: string }[]; total_count: number }>(
      `/v3/ws/${ws}/vulns/count`,
      { query: { group_by: groupBy } },
    ),
  topUsers: (ws: string) => request<any>(`/v3/ws/${ws}/vulns/top_users`),
  toolsHistory: (ws: string, id: number) => request<any>(`/v3/ws/${ws}/vulns/${id}/tools_history`),
  /** 按当前筛选条件导出 CSV（全字段）。 */
  exportCsv: (ws: string, query: FilterQuery) =>
    download(`/v3/ws/${ws}/vulns/filter`, { q: JSON.stringify(query), export_csv: 'true' }, `Faraday-SR-${ws}.csv`),
  /** 按当前筛选条件导出 CSV（仅所选列）。 */
  exportCsvLimited: (ws: string, query: FilterQuery, columns: string[]) =>
    download(
      `/v3/ws/${ws}/vulns/filter`,
      { q: JSON.stringify({ ...query, columns }), export_csv_limited: 'true' },
      `Faraday-SR-${ws}.csv`,
    ),
  uploadAttachment: (ws: string, vulnId: number, file: File, csrfToken: string) => {
    const form = new FormData()
    form.append('csrf_token', csrfToken)
    form.append('file', file)
    return request(`/v3/ws/${ws}/vulns/${vulnId}/attachment`, { method: 'POST', formData: form })
  },
  listAttachments: (ws: string, vulnId: number) =>
    request<{ rows: Attachment[] }>(`/v3/ws/${ws}/vulns/${vulnId}/attachment`, {
      query: { metadata_only: true },
    }),
}

// ---------------- 评论 ----------------

export const commentApi = {
  list: (ws: string) => request<any>(`/v3/ws/${ws}/comment`).then((p) => envelope<Comment>(p)),
  create: (ws: string, data: { object_id: number; object_type: string; text: string }) =>
    request<Comment>(`/v3/ws/${ws}/comment`, { method: 'POST', body: data }),
  update: (ws: string, id: number, data: { text: string }) =>
    request<Comment>(`/v3/ws/${ws}/comment/${id}`, { method: 'PUT', body: data }),
  remove: (ws: string, id: number) => request(`/v3/ws/${ws}/comment/${id}`, { method: 'DELETE' }),
}

// ---------------- 凭据 ----------------

export const credentialApi = {
  list: (ws: string, page = 1, pageSize = 50) =>
    request<any>(`/v3/ws/${ws}/credential`, { query: { page, page_size: pageSize } }).then((p) =>
      envelope<Credential>(p),
    ),
  filter: (ws: string, query: FilterQuery) =>
    request<any>(`/v3/ws/${ws}/credential/filter`, { query: { q: JSON.stringify(query) } }).then((p) =>
      envelope<Credential>(p),
    ),
  create: (ws: string, data: { username: string; password: string; endpoint: string; description?: string }) =>
    request<Credential>(`/v3/ws/${ws}/credential`, { method: 'POST', body: data }),
  update: (ws: string, id: number, data: Partial<Credential>) =>
    request<Credential>(`/v3/ws/${ws}/credential/${id}`, { method: 'PUT', body: data }),
  remove: (ws: string, id: number) => request(`/v3/ws/${ws}/credential/${id}`, { method: 'DELETE' }),
  exportCsv: (ws: string) =>
    download(`/v3/ws/${ws}/credential`, { export_csv: 'true' }, `Faraday-credentials-${ws}.csv`),
}

// ---------------- 漏洞模板与知识库 ----------------

/**
 * 模板写接口的字段名与漏洞不同：名称是 name，修复建议是 resolution，
 * 严重等级叫 exploitation（取值走 SeverityField，写 med / medium 都接受）。
 */
export interface VulnerabilityTemplateWrite {
  name: string
  exploitation: string
  description?: string
  resolution?: string
  cve?: string[]
}

export const templateApi = {
  list: (page = 1, pageSize = 50) =>
    request<any>('/v3/vulnerability_template', { query: { page, page_size: pageSize } }).then((p) =>
      envelope<VulnerabilityTemplate>(p),
    ),
  create: (data: VulnerabilityTemplateWrite) =>
    request<VulnerabilityTemplate>('/v3/vulnerability_template', { method: 'POST', body: data }),
  update: (id: number, data: Partial<VulnerabilityTemplateWrite>) =>
    request<VulnerabilityTemplate>(`/v3/vulnerability_template/${id}`, { method: 'PUT', body: data }),
  remove: (id: number) => request(`/v3/vulnerability_template/${id}`, { method: 'DELETE' }),
  bulkCreate: (file: File, csrfToken: string) => {
    const form = new FormData()
    form.append('csrf_token', csrfToken)
    form.append('file', file)
    return request('/v3/vulnerability_template/bulk_create', { method: 'POST', formData: form })
  },
}

// ---------------- 导入与处理队列 ----------------

export const importApi = {
  uploadReport: (
    ws: string,
    file: File,
    csrfToken: string,
    options: { ignoreInfo?: boolean; minSeverity?: string; maxSeverity?: string; resolveHostname?: boolean } = {},
  ) => {
    const form = new FormData()
    form.append('csrf_token', csrfToken)
    form.append('file', file)
    if (options.ignoreInfo !== undefined) form.append('ignore_info', options.ignoreInfo ? 'True' : 'False')
    if (options.minSeverity) form.append('min_severity', options.minSeverity)
    if (options.maxSeverity) form.append('max_severity', options.maxSeverity)
    if (options.resolveHostname !== undefined) {
      form.append('resolve_hostname', options.resolveHostname ? 'True' : 'False')
    }
    return request<{ message: string; command_id: number }>(`/v3/ws/${ws}/upload_report`, {
      method: 'POST',
      formData: form,
    })
  },
  commands: (ws: string) =>
    request<any>(`/v3/ws/${ws}/commands`).then((p) => envelope<Command>(p, 'commands')),
  command: (ws: string, id: number) => request<Command>(`/v3/ws/${ws}/commands/${id}`),
}

// ---------------- Runner（Agent） ----------------

export const runnerApi = {
  agents: (page = 1, pageSize = 50) =>
    request<any>('/v3/agents', { query: { page, page_size: pageSize } }).then((p) => envelope<Agent>(p)),
  executions: (page = 1, pageSize = 50) =>
    request<any>('/v3/agent_executions', { query: { page, page_size: pageSize } }).then((p) =>
      envelope<AgentExecution>(p),
    ),
}

// ---------------- 保存的筛选 ----------------

export const searchFilterApi = {
  list: () => request<any>('/v3/searchfilter').then((p) => envelope<SearchFilter>(p)),
  create: (data: { name: string; json_query: string; user_query?: string }) =>
    request<SearchFilter>('/v3/searchfilter', { method: 'POST', body: data }),
  remove: (id: number) => request(`/v3/searchfilter/${id}`, { method: 'DELETE' }),
}

// ---------------- 账号开通（管理员受控） ----------------

export const userApi = {
  list: () => request<any>('/v3/vulnguard/users').then((p) => envelope<VulnGuardUser>(p)),
  create: (data: { username: string; password: string; email?: string; name?: string; role?: string }) =>
    request<VulnGuardUser>('/v3/vulnguard/users', { method: 'POST', body: data }),
}

// ---------------- 工作区成员与职责 ----------------

export const memberApi = {
  list: (ws: string) =>
    request<{
      rows: WorkspaceMember[]
      count: number
      my_role: WorkspaceMemberRole
      is_global_admin: boolean
    }>(`/v3/ws/${ws}/members`),
  upsert: (ws: string, data: { user_id: number; role: WorkspaceMemberRole }) =>
    request<WorkspaceMember>(`/v3/ws/${ws}/members`, { method: 'POST', body: data }),
  update: (ws: string, userId: number, data: { role: WorkspaceMemberRole }) =>
    request<WorkspaceMember>(`/v3/ws/${ws}/members/${userId}`, { method: 'PUT', body: data }),
  remove: (ws: string, userId: number) =>
    request(`/v3/ws/${ws}/members/${userId}`, { method: 'DELETE' }),
}

// ---------------- 整改工单闭环 ----------------

export const ticketApi = {
  list: (ws: string, params?: { status?: string; vulnerability_id?: number }) =>
    request<any>(`/v3/ws/${ws}/tickets`, { query: params }).then((p) => envelope<RemediationTicket>(p)),
  get: (ws: string, id: number) => request<RemediationTicket>(`/v3/ws/${ws}/tickets/${id}`),
  create: (
    ws: string,
    data: {
      vulnerability_id: number
      assignee_id: number
      reviewer_id: number
      due_date: string
      title?: string
      description?: string
    },
  ) => request<RemediationTicket>(`/v3/ws/${ws}/tickets`, { method: 'POST', body: data }),
  submit: (
    ws: string,
    id: number,
    data: { note: string; evidence_attachment_ids?: number[]; version?: number },
  ) => request<RemediationTicket>(`/v3/ws/${ws}/tickets/${id}/submit`, { method: 'POST', body: data }),
  reject: (ws: string, id: number, data: { note: string; version?: number }) =>
    request<RemediationTicket>(`/v3/ws/${ws}/tickets/${id}/reject`, { method: 'POST', body: data }),
  close: (ws: string, id: number, data: { note?: string; version?: number }) =>
    request<RemediationTicket>(`/v3/ws/${ws}/tickets/${id}/close`, { method: 'POST', body: data }),
  requestExtension: (ws: string, id: number, data: { requested_due_date: string; reason: string }) =>
    request<RemediationTicket>(`/v3/ws/${ws}/tickets/${id}/extensions`, { method: 'POST', body: data }),
  approveExtension: (ws: string, id: number, extId: number, data: { note?: string; version?: number }) =>
    request<RemediationTicket>(`/v3/ws/${ws}/tickets/${id}/extensions/${extId}/approve`, {
      method: 'POST',
      body: data,
    }),
  rejectExtension: (ws: string, id: number, extId: number, data: { note: string }) =>
    request<RemediationTicket>(`/v3/ws/${ws}/tickets/${id}/extensions/${extId}/reject`, {
      method: 'POST',
      body: data,
    }),
  uploadRetestReport: (ws: string, id: number, file: File, csrfToken: string) => {
    const form = new FormData()
    form.append('csrf_token', csrfToken)
    form.append('file', file)
    return request<RemediationTicket>(`/v3/ws/${ws}/tickets/${id}/retest-reports`, {
      method: 'POST',
      formData: form,
    })
  },
  linkRetest: (
    ws: string,
    id: number,
    data: { command_id?: number; report_id?: number; result: TicketRetestResult; note?: string; evidence_attachment_ids?: number[] },
  ) => request<RemediationTicket>(`/v3/ws/${ws}/tickets/${id}/retests`, { method: 'POST', body: data }),
}

// ---------------- 站内待办通知 ----------------

export const todoApi = {
  get: (ws: string, dueSoonHours = 72) =>
    request<WorkspaceTodos>(`/v3/ws/${ws}/todos`, { query: { due_soon_hours: dueSoonHours } }),
}

// ---------------- 白名单 / 误报 / 不可整改例外 ----------------

export const exceptionApi = {
  list: (ws: string, params?: { status?: string; effective_only?: boolean; vulnerability_id?: number }) =>
    request<any>(`/v3/ws/${ws}/exceptions`, { query: params }).then((p) => envelope<VulnerabilityException>(p)),
  get: (ws: string, id: number) => request<VulnerabilityException>(`/v3/ws/${ws}/exceptions/${id}`),
  create: (
    ws: string,
    data: {
      exception_type: VulnerabilityExceptionType
      scope_type: VulnerabilityExceptionScope
      vulnerability_id?: number
      host_id?: number
      business_unit?: string
      match_vuln_name?: string
      reason: string
      expires_at: string
    },
  ) => request<VulnerabilityException>(`/v3/ws/${ws}/exceptions`, { method: 'POST', body: data }),
  approve: (ws: string, id: number, data: { note?: string; version?: number }) =>
    request<VulnerabilityException>(`/v3/ws/${ws}/exceptions/${id}/approve`, { method: 'POST', body: data }),
  reject: (ws: string, id: number, data: { note: string; version?: number }) =>
    request<VulnerabilityException>(`/v3/ws/${ws}/exceptions/${id}/reject`, { method: 'POST', body: data }),
  revoke: (ws: string, id: number, data: { note: string; version?: number }) =>
    request<VulnerabilityException>(`/v3/ws/${ws}/exceptions/${id}/revoke`, { method: 'POST', body: data }),
}

// ---------------- 整改报表与台账导出 ----------------

export const reportApi = {
  remediation: (ws: string, params?: { business_unit?: string; severity?: string; status?: string }) =>
    request<RemediationReport>(`/v3/ws/${ws}/reports/remediation`, { query: params }),
  exportRemediationCsv: (ws: string, params?: { business_unit?: string; severity?: string; status?: string }) =>
    download(
      `/v3/ws/${ws}/reports/remediation`,
      { ...params, export_csv: 'true' },
      `VulnGuard-remediation-${ws}.csv`,
    ),
}

// ---------------- 漏洞知识库（本地只读公开元数据） ----------------

export const kbApi = {
  search: (
    ws: string,
    params?: { q?: string; severity?: string; source?: KbSource; page?: number; page_size?: number },
  ) => request<KbSearchResponse>(`/v3/ws/${ws}/knowledge_base`, { query: params }),
  detail: (ws: string, params: { cve?: string; source?: string; source_record_id?: string }) =>
    request<KbDetailResponse>(`/v3/ws/${ws}/knowledge_base/detail`, { query: params }),
  nvdSyncStatus: () => request<KbNvdSyncState>('/v3/vulnguard/knowledge_base/nvd_sync'),
  updateNvdSync: (data: KbNvdSyncConfigInput, csrfToken: string) =>
    request<KbNvdSyncState>('/v3/vulnguard/knowledge_base/nvd_sync', {
      method: 'PUT',
      headers: { 'X-CSRFToken': csrfToken },
      body: data,
    }),
  triggerNvdSync: (csrfToken: string) =>
    request<KbNvdSyncState>('/v3/vulnguard/knowledge_base/nvd_sync/trigger', {
      method: 'POST',
      headers: { 'X-CSRFToken': csrfToken },
      body: {},
    }),
}
