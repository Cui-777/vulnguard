/** 后端返回的数据结构（与 Faraday 5.25.4 API 对齐）。 */

export type WorkspaceMemberRole = 'admin' | 'remediator' | 'reviewer'

export interface SessionPayload {
  username: string
  name: string
  email: string
  roles: string[]
  csrf_token: string
  user_id: number
  is_admin?: boolean
  workspace_roles?: Record<string, WorkspaceMemberRole>
  preferences: Record<string, unknown> | null
  permissions: Record<string, Record<string, unknown>>
}

export interface Workspace {
  id: number
  _id?: number
  name: string
  description: string
  active: boolean
  readonly: boolean
  public: boolean
  customer?: string
  importance?: number
  /** 接口以 create_date / update_date 表示时间，duration 为导入周期 */
  create_date?: string
  update_date?: string
  date?: string
  duration?: { start_date: string | null; end_date: string | null }
  owner?: string
  members?: string[]
  stats?: WorkspaceStats
}

export interface WorkspaceStats {
  critical?: number
  high?: number
  medium?: number
  low?: number
  info?: number
  unclassified?: number
  hosts?: number
  services?: number
  vulns?: number
  credentials?: number
  /** 接口以 *_vulns 后缀返回统计值 */
  total_vulns?: number
  opened_vulns?: number
  closed_vulns?: number
  critical_vulns?: number
  high_vulns?: number
  medium_vulns?: number
  low_vulns?: number
  info_vulns?: number
  web_vulns?: number
  std_vulns?: number
  code_vulns?: number
}

export interface Host {
  id: number
  ip: string
  os: string
  os_version?: string
  mac?: string
  description?: string
  default_gateway?: string
  hostname?: string
  hostnames: string[]
  /** 列表接口返回的是服务数量，详情接口返回服务数组 */
  services?: number | Service[]
  services_status?: { name: string; port: number; protocol: string; status: string }[]
  service_summaries?: string[]
  severity_counts?: Record<string, number>
  vulns?: number
  update_date: string
  create_date: string
  owner?: string
  business_unit?: string
  asset_owner_id?: number | null
  asset_owner_username?: string | null
}

export interface Service {
  id: number
  name: string
  port: number
  ports?: number
  protocol: string
  version: string
  description?: string
  status?: string
  summary?: string
  /** 所属主机的 id */
  parent?: number
  /** 所属主机的 IP 或主机名 */
  parent_name?: string
  /** 该服务上的漏洞数量 */
  vulns?: number
  service_id?: number
  host_id?: number
  host_ip?: string
  host?: string
  update_date: string
  create_date: string
  owner?: string
}

/** 漏洞所属服务，接口以嵌套对象返回。 */
export interface VulnerabilityService {
  _id?: number
  name?: string
  ports?: number
  protocol?: string
  status?: string
  version?: string
  summary?: string
}

interface VulnerabilityCvss {
  base_score?: number | null
  vector_string?: string | null
}

export interface Vulnerability {
  id: number
  name: string
  description: string
  /** 接口输出的缩写值（med / info），与数据库枚举名不同 */
  severity: string
  status: string
  target: string
  cve: string[]
  cwe: string[]
  tags: string[]
  type?: string
  /** 修复建议 */
  resolution?: string
  request?: string
  response?: string
  data?: string
  cvss2?: VulnerabilityCvss | null
  cvss3?: VulnerabilityCvss | null
  cvss4?: VulnerabilityCvss | null
  custom_fields?: {
    grype_affected_packages?: {
      name: string
      installed_version: string
      fixed_versions: string[]
    }[]
    trivy_affected_packages?: {
      name: string
      installed_version: string
      fixed_version: string
    }[]
  }
  path?: string
  website?: string
  tool?: string
  /** 所属服务（嵌套对象） */
  service?: VulnerabilityService
  parent?: number
  parent_type?: 'Host' | 'Service'
  hostnames?: string[]
  host_os?: string
  host_id?: number
  service_id?: number
  template?: string
  _attachments?: Record<string, Attachment>
  comments_count?: number
  confirmed?: boolean
  impact_confirmed?: boolean
  update_date: string
  /** 接口以 date 字段表示创建时间 */
  date?: string
  create_date?: string
  owner?: string
}

/** 写接口可提交的漏洞字段。desc / resolution 是接口接受的可写别名。 */
export interface VulnerabilityWrite {
  name: string
  severity: string
  status: string
  desc?: string
  description?: string
  resolution?: string
  parent: number
  parent_type: 'Host' | 'Service'
  type: 'Vulnerability' | 'VulnerabilityWeb'
  cve?: string[]
  cwe?: string[]
  tags?: string[]
  website?: string
  path?: string
  method?: string
}

/** 局部更新漏洞时提交的字段，不传递 _attachments 以保留已有附件。 */
export type VulnerabilityPatch = Partial<VulnerabilityWrite>

export interface Attachment {
  id: number
  filename: string
  description?: string
  size?: number
  hash?: string
}

export interface Comment {
  id: number
  text: string
  object_type: string
  object_id: number
}

export interface Credential {
  id: number
  username: string
  password: string
  /** 凭据对应的服务地址，接口字段名为 endpoint */
  endpoint: string
  description?: string
  leak_date?: string | null
  tag?: string
  vulnerabilities?: Vulnerability[]
  workspace_name?: string
  update_date: string
  create_date: string
  owner?: string
}

export interface VulnerabilityTemplate {
  id: number
  _id?: number
  /** 模板名称。接口只有 name 字段，没有 title。 */
  name: string
  description: string
  /** 修复建议，对应接口的 resolution 字段 */
  resolution?: string
  /** 严重等级，接口字段名为 exploitation，值为缩写形式（med / info） */
  exploitation: string
  cve?: string[]
  /** 已废弃字段，仅读取 */
  cwe?: string
  refs?: string[]
  references?: string
  creator?: string
  create_at?: string
  update_date?: string
  create_date?: string
  owner?: string
}

export interface Command {
  id: number
  _id?: number
  /** 命令名。导入失败时后端会改写为 "error"。 */
  command: string
  tool: string
  import_source?: string
  report_import_status?: 'pending' | 'succeeded' | 'failed' | null
  /** 已完成时为秒数；进行中为 "In progress"；失败为 "Error" */
  duration?: number | string
  /** 开始时间（毫秒时间戳） */
  itime?: number
  params?: string
  user?: string
  creator?: string
  workspace?: string
  ip?: string
  hostname?: string
  tasks?: string[]
  metadata?: {
    create_time?: string
    update_time?: string
    owner?: string
    creator?: string
  }
}

/** 工作区活动流条目。 */
export interface Activity {
  _id: number
  user?: string
  import_source?: string
  command?: string
  tool?: string
  params?: string
  vulnerabilities_count?: number
  hosts_count?: number
  services_count?: number
  criticalIssue?: number
  highIssue?: number
  mediumIssue?: number
  lowIssue?: number
  infoIssue?: number
  unclassifiedIssue?: number
  /** 毫秒时间戳 */
  date?: number
}

export interface Agent {
  id: number
  name: string
  status?: string
  description?: string
  active?: boolean
  is_online?: boolean
  creator?: string
  last_run?: string
  create_date?: string
  update_date?: string
  executors?: { id?: number; executor?: string; name?: string }[]
}

export interface AgentExecution {
  id: number
  agent_name?: string
  agent_id?: number
  tool?: string
  type?: string
  category?: string
  running?: boolean
  successful?: boolean
  triggered_by?: string
  executor?: number
  parameters_data?: Record<string, unknown>
  create_date?: string
  update_date?: string
  end_date?: string
}

export interface SearchFilter {
  id: number
  name: string
  json_query: string
  user_query?: string
}

export interface Paginated<T> {
  items: T[]
  total: number
  page: number
  page_size: number
}

export interface FilterQuery {
  filters?: FilterCondition[]
  order_by?: { field: string; direction?: 'asc' | 'desc' }[]
  group_by?: { field: string; direction?: 'asc' | 'desc' }[]
  limit?: number
  offset?: number
  columns?: string[]
}

export type FilterCondition =
  | {
      name: string
      op: string
      val: unknown
      field?: string
    }
  | {
      and: FilterCondition[]
    }
  | {
      or: FilterCondition[]
    }

export interface VulnGuardUser {
  id: number
  username: string
  email?: string | null
  name: string
  active: boolean
  roles: string[]
}

export interface WorkspaceMember {
  id: number
  workspace_id: number
  user_id: number
  username: string
  email?: string | null
  name: string
  role: WorkspaceMemberRole
  create_date?: string | null
  update_date?: string | null
}

export type RemediationTicketStatus = 'open' | 'in_review' | 'rejected' | 'closed'

export interface RemediationTicketAttachment {
  id: number
  filename: string
  description?: string
}

export interface RemediationTicketEvent {
  id: number
  ticket_id: number
  actor_id?: number | null
  actor_username: string
  action: 'create' | 'submit' | 'reject' | 'close'
  from_status?: string | null
  to_status: string
  note: string
  evidence_attachment_ids: number[]
  created_at: string
}

export interface RemediationTicket {
  id: number
  workspace_id: number
  workspace_name: string
  vulnerability_id: number
  vulnerability_name: string
  vulnerability_severity: string
  vulnerability_status: string
  title: string
  description: string
  status: RemediationTicketStatus
  assignee_id: number
  assignee_username: string
  reviewer_id: number
  reviewer_username: string
  due_date: string
  remediation_note: string
  evidence_attachment_ids: number[]
  version: number
  submitted_at?: string | null
  closed_at?: string | null
  create_date?: string | null
  update_date?: string | null
  creator_username?: string
  evidence_attachments?: RemediationTicketAttachment[]
  available_attachments?: RemediationTicketAttachment[]
  events?: RemediationTicketEvent[]
  extension_requests?: TicketExtensionRequest[]
  retest_links?: TicketRetestLink[]
  retest_reports?: TicketRetestReport[]
}

export interface TicketExtensionRequest {
  id: number
  ticket_id: number
  ticket_title?: string
  requested_by_id?: number | null
  requested_by_username: string
  old_due_date: string
  requested_due_date: string
  reason: string
  status: 'pending' | 'approved' | 'rejected'
  reviewed_by_id?: number | null
  reviewed_by_username?: string
  reviewed_at?: string | null
  review_note?: string
  create_date: string
}

export type TicketRetestResult = 'passed' | 'failed' | 'inconclusive'

export interface TicketRetestReport {
  id: number
  filename: string
  submitted_by_username: string
  submitted_at: string
  linked: boolean
}

export interface TicketRetestLink {
  id: number
  ticket_id: number
  command_id: number | null
  report_id?: number | null
  report_filename?: string | null
  command_tool: string
  command_name: string
  command_import_source?: string
  command_start_date?: string | null
  result: TicketRetestResult
  note: string
  evidence_attachment_ids: number[]
  evidence_attachments?: RemediationTicketAttachment[]
  actor_id?: number | null
  actor_username: string
  created_at: string
}

export type VulnerabilityExceptionType = 'false_positive' | 'unfixable' | 'accepted_risk'
export type VulnerabilityExceptionScope = 'vulnerability' | 'host_vuln' | 'business_unit_vuln'
export type VulnerabilityExceptionStatus = 'pending' | 'approved' | 'rejected' | 'revoked' | 'expired'

export interface VulnerabilityExceptionEvent {
  id: number
  exception_id: number
  actor_id?: number | null
  actor_username: string
  action: 'create' | 'approve' | 'reject' | 'revoke'
  from_status?: string | null
  to_status: string
  note: string
  created_at: string
}

export interface VulnerabilityException {
  id: number
  workspace_id: number
  exception_type: VulnerabilityExceptionType
  scope_type: VulnerabilityExceptionScope
  vulnerability_id?: number | null
  vulnerability_name?: string
  host_id?: number | null
  host_ip?: string
  business_unit?: string
  match_vuln_name?: string
  reason: string
  status: 'pending' | 'approved' | 'rejected' | 'revoked'
  effective_status: VulnerabilityExceptionStatus
  is_effective: boolean
  expires_at: string
  requested_by_id?: number | null
  requested_by_username: string
  reviewed_by_id?: number | null
  reviewed_by_username?: string
  reviewed_at?: string | null
  review_note?: string
  version: number
  create_date?: string | null
  update_date?: string | null
  events?: VulnerabilityExceptionEvent[]
}

export interface WorkspaceTodos {
  role: WorkspaceMemberRole
  due_soon_hours: number
  summary: {
    overdue: number
    due_soon: number
    pending_review: number
    pending_extensions: number
    pending_exceptions: number
    total: number
  }
  overdue: RemediationTicket[]
  due_soon: RemediationTicket[]
  pending_review: RemediationTicket[]
  pending_extensions: TicketExtensionRequest[]
  pending_exceptions: Array<{
    id: number
    exception_type: VulnerabilityExceptionType
    scope_type: VulnerabilityExceptionScope
    vulnerability_id?: number | null
    vulnerability_name?: string
    host_ip?: string
    business_unit?: string
    match_vuln_name?: string
    reason: string
    expires_at: string
    requested_by_username: string
  }>
}

export interface AssetImportServiceItem {
  name: string
  port: number
  protocol?: string
  version?: string
  status?: string
  description?: string
}

export interface AssetImportItem {
  ip: string
  os?: string
  description?: string
  hostnames?: string[] | string
  business_unit?: string
  asset_owner_id?: number | null
  services?: AssetImportServiceItem[]
}

export interface AssetImportResult {
  created_hosts: number
  updated_hosts: number
  created_services: number
  updated_services: number
  skipped: number
  error_count: number
  errors: { index: number; ip: string; error: string }[]
}

export interface RemediationReportGroup {
  business_unit: string
  total_vulns: number
  pending_remediation: number
  overdue: number
  closed: number
  recurring: number
  exempted: number
}

export interface RemediationReportLedgerRow {
  vulnerability_id: number
  vulnerability_name: string
  vulnerability_type: string
  severity: string
  status: string
  host_id?: number | null
  host_ip: string
  business_unit: string
  asset_owner: string
  ticket_id?: number | null
  ticket_status: string
  assignee: string
  reviewer: string
  due_date?: string | null
  is_pending: boolean
  is_overdue: boolean
  is_closed: boolean
  is_recurring: boolean
  is_exempted: boolean
  exception_type: string
  exception_expires_at?: string | null
  latest_retest_result: string
  update_date?: string | null
}

export interface RemediationReport {
  workspace: string
  generated_at: string
  criteria: Record<string, string>
  totals: {
    total_vulns: number
    pending_remediation: number
    overdue: number
    closed: number
    recurring: number
    exempted: number
  }
  by_business_unit: RemediationReportGroup[]
  ledger: RemediationReportLedgerRow[]
  count: number
}

export type KbSeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'none' | 'unknown'
export type KbSource = 'NVD' | 'CNVD' | 'CNNVD'

export type KbSearchMode = 'cve_exact' | 'source_id_exact' | 'name_alias' | 'severity_only' | 'browse'

export interface KbRating {
  source?: string | null
  rating_kind?: string | null
  assessor: string
  metric_role?: string | null
  cvss_version?: string | null
  level: KbSeverityLevel
  raw_level?: string | null
  score?: number | null
  vector?: string | null
  searchable: boolean
}

export interface KbMatchedName {
  source: string
  source_record_id: string
  kind: 'title' | 'alias' | 'cisa_name' | string
  original_text: string
  match_type: 'exact' | 'prefix' | 'substring' | string
}

export interface KbListItem {
  subject_key: string
  vulnerability_id?: number | null
  cve_id?: string | null
  primary_source: string
  primary_source_record_id: string
  display_name: string
  available_sources: string[]
  ratings: KbRating[]
  matched_names: KbMatchedName[]
  published_at?: string | null
  is_rejected: boolean
  has_rejected_record?: boolean
}

export interface KbSearchResponse {
  mode: KbSearchMode
  query: string
  severity?: KbSeverityLevel | null
  source?: KbSource | null
  page: number
  page_size: number
  has_more: boolean
  total?: number | null
  count: number
  items: KbListItem[]
}

export interface KbAlias {
  kind: 'alias' | 'cisa_name' | string
  text: string
}

export interface KbDescription {
  lang: string
  text: string
}

export interface KbAffectedSummary {
  has_data: boolean
  products: string[]
  notes: string[]
}

export interface KbRemediation {
  text?: string | null
  patch_name?: string | null
  patch_description?: string | null
}

export interface KbReferenceLink {
  url: string
  source?: string | null
  tags: string[]
}

export interface KbSourceRecord {
  source: string
  source_record_id: string
  association_status?: string | null
  record_status: 'active' | 'rejected'
  title?: string | null
  aliases: KbAlias[]
  zh_description?: string | null
  fallback_description?: string | null
  fallback_lang?: string | null
  descriptions: KbDescription[]
  published_at?: string | null
  source_dates: Record<string, string>
  imported_at?: string | null
  ratings: KbRating[]
  affected: KbAffectedSummary
  remediation?: KbRemediation | null
  reference_links: KbReferenceLink[]
  field_status: {
    title: 'source_reported' | 'unknown'
    description: 'source_reported' | 'unknown'
    affected: 'source_reported' | 'unknown'
    severity: 'source_reported' | 'unknown'
    score: 'source_reported' | 'unknown'
    remediation: 'source_reported' | 'unknown'
    reference_links: 'source_reported' | 'unknown'
  }
}

export interface KbDetailResponse {
  vulnerability_id?: number | null
  cve_id?: string | null
  missing_sources?: string[] | null
  has_rejected_record: boolean
  records: KbSourceRecord[]
}

export type KbNvdSyncStatus =
  | 'queued'
  | 'running'
  | 'succeeded'
  | 'failed'
  | 'conflicts'
  | 'interrupted'

export interface KbNvdSyncTotals {
  completed_windows?: number
  fetched_count?: number
  processed_count?: number
  inserted_count?: number
  updated_count?: number
  duplicate_count?: number
  conflict_count?: number
}

export interface KbNvdSyncResult {
  start?: string | null
  end?: string | null
  target?: string | null
  completed_windows?: number
  totals?: KbNvdSyncTotals
  job_id?: string | null
  fetched_count?: number
  processed_count?: number
  inserted_count?: number
  updated_count?: number
  duplicate_count?: number
  conflict_count?: number
  pages?: number
  error?: string | null
}

export interface KbNvdSyncState {
  enabled: boolean
  initial_start?: string | null
  watermark?: string | null
  sync_interval_hours: number
  next_run_at?: string | null
  last_started_at?: string | null
  last_success_at?: string | null
  last_finished_at?: string | null
  last_status?: KbNvdSyncStatus | null
  last_trigger?: 'manual' | 'scheduled' | null
  last_error?: string | null
  last_result: KbNvdSyncResult
  api_key_configured: boolean
  kb_read_configured: boolean
  nvd_record_count?: number | null
  is_running: boolean
  updated_at?: string | null
}

export interface KbNvdSyncConfigInput {
  enabled: boolean
  initial_start?: string | null
  sync_interval_hours?: number
}
