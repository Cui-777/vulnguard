/**
 * VulnGuard 统一翻译字典（默认且唯一支持的语言：zh-CN）。
 *
 * 约定：
 * - API 字段名、枚举原始值、CVE 编号、IP 地址、工具名、报告原文与用户数据一律保留原值，
 *   仅通过本字典的显示映射呈现中文标签。
 * - 字典使用扁平点号键，组件通过 t('a.b.c') 取值；缺键时回退到键本身，便于暴露遗漏。
 */
export const zhCN = {
  'app.name': 'VulnGuard',

  'nav.workspaces': '工作区',
  'nav.dashboard': '工作台',
  'nav.assets': '资产',
  'nav.services': '服务',
  'nav.vulnerabilities': '漏洞',
  'nav.tickets': '整改工单',
  'nav.todos': '待办通知',
  'nav.exceptions': '白名单与豁免',
  'nav.reports': '整改报表',
  'nav.members': '成员与权限',
  'nav.credentials': '凭据',
  'nav.knowledgeBase': '漏洞知识库',
  'nav.templates': '漏洞模板',
  'nav.imports': '导入历史',
  'nav.processingQueue': '处理队列',
  'nav.runners': 'Runner',
  'nav.settings': '账号设置',
  'nav.section.manage': '管理',
  'nav.section.workspace': '当前工作区',
  'nav.section.admin': '系统',

  'common.ok': '确定',
  'common.cancel': '取消',
  'common.save': '保存',
  'common.delete': '删除',
  'common.edit': '编辑',
  'common.search': '搜索',
  'common.searchPlaceholder': '搜索…',
  'common.refresh': '刷新',
  'common.reset': '重置',
  'common.upload': '上传',
  'common.yes': '是',
  'common.no': '否',
  'common.loading': '加载中…',
  'common.actions': '操作',
  'common.details': '详情',
  'common.select': '请选择',
  'common.selected': '已选择 {count} 项',
  'common.total': '共 {count} 条',
  'common.status': '状态',
  'common.created': '创建时间',
  'common.updatedAt': '更新时间',
  'common.createdAt': '创建时间',
  'common.updated_by': '更新人',
  'common.none_': '暂无',
  'common.retry': '重试',
  'common.more': '更多',
  'common.expand': '展开',
  'common.collapse': '收起',
  'common.viewDetails': '查看详情',
  'common.notFound': '未找到',

  'a11y.mainNav': '主导航',
  'a11y.userMenu': '用户菜单',
  'a11y.workspaceSwitcher': '工作区切换器',
  'a11y.mainContent': '主要内容',
  'a11y.columnSettings': '列设置',
  'a11y.attachmentList': '附件列表',

  'login.title': '登录 VulnGuard',
  'login.subtitle': '请使用您的账号登录以继续',
  'login.email': '用户名',
  'login.password': '密码',
  'login.emailPlaceholder': '请输入用户名，例如 faraday',
  'login.passwordPlaceholder': '请输入密码',
  'login.submit': '登录',
  'login.submitting': '登录中…',
  'login.invalidCredentials': '用户名或密码不正确',
  'login.passwordRequired': '请输入密码',
  'login.emailRequired': '请输入用户名',
  'login.usernameHint': 'Faraday 以用户名作为登录标识（默认管理员用户名为 faraday），请填写用户名而非邮箱地址。',

  'session.unauthorized': '未授权，请重新登录',
  'session.forbidden': '没有权限执行该操作',
  'session.notFound': '请求的资源不存在',
  'session.conflict': '操作与现有数据冲突',
  'session.serverError': '服务端错误，请稍后重试',
  'session.networkError': '网络请求失败，请检查后端服务是否可用',
  'session.rateLimited': '请求过于频繁，请稍后再试',

  'error.csrf': '安全令牌校验失败，请刷新页面后重试',
  'error.readonlyWorkspace': '该工作区为只读状态，不允许执行此操作',
  'error.workspaceDisabled': '工作区已停用，无法访问',
  'error.commentMissingObject': '评论目标不存在',
  'error.commentWrongWorkspace': '不能评论其它工作区的对象',
  'error.commentDuplicate': '评论内容已存在',
  'error.invalidSeverity': '严重等级取值不合法',
  'error.invalidVulnType': '漏洞类型取值不合法',
  'error.invalidParent': '父级对象类型不合法',
  'error.missingReport': '缺少报告文件',
  'error.invalidReport': '报告文件格式无法识别',
  'error.fieldRequired': '必填项不能为空',
  'error.missingTemplateData': '缺少模板创建所需的数据',

  'workspace.list.title': '工作区',
  'workspace.list.subtitle': '选择要查看的工作区，或创建一个新的工作区',
  'workspace.create': '创建工作区',
  'workspace.createTitle': '新建工作区',
  'workspace.name': '工作区名称',
  'workspace.namePlaceholder': '例如：demo-workspace',
  'workspace.description': '描述',
  'workspace.descriptionPlaceholder': '简要说明该工作区的用途',
  'workspace.created': '工作区创建成功',
  'workspace.current': '当前工作区',
  'workspace.none': '尚未创建工作区',
  'workspace.readOnly': '只读工作区',
  'workspace.readOnlyHint': '该工作区为只读状态，无法进行新增、修改或删除操作。',
  'workspace.active': '启用中',
  'workspace.inactive': '已停用',
  'workspace.deactivate': '停用工作区',
  'workspace.activate': '启用工作区',
  'workspace.hostCount': '资产数量',
  'workspace.vulnCount': '漏洞数量',
  'workspace.serviceCount': '服务数量',
  'workspace.readonlyOn': '设为只读',
  'workspace.readonlyOff': '解除只读',
  'workspace.nameInvalid': '工作区名称只能包含字母、数字及 _ $ ( ) + - 字符，且必须以字母或数字开头',
  'workspace.nameHint': '仅支持 ASCII 字母、数字及 _ $ ( ) + - 字符，不能使用中文或空格',
  'workspace.activated': '工作区「{name}」已启用',
  'workspace.deactivated': '工作区「{name}」已停用',
  'workspace.readonlyChanged': '工作区「{name}」的只读状态已更新',
  'workspace.delete': '删除工作区',
  'workspace.deleteWarning': '删除「{name}」会永久移除该工作区及其关联数据，无法撤销。',
  'workspace.deleteConfirmation': '请输入工作区名称以确认删除',
  'workspace.deleted': '工作区「{name}」已删除',
  'workspace.openAction': '进入工作区',

  'command.status.done': '已完成',
  'command.status.running': '处理中',
  'command.status.failed': '失败',
  'command.duration.running': '处理中',
  'command.duration.error': '失败',
  'command.source.report': '报告导入',
  'command.source.shell': '命令行',
  'command.source.agent': 'Runner',
  'command.source.cloud_agent': '云端 Runner',
  'command.source.system': '系统',

  'dashboard.title': '工作台',
  'dashboard.welcome': '欢迎回来，{name}',
  'dashboard.totalHosts': '资产总数',
  'dashboard.totalServices': '服务总数',
  'dashboard.totalVulns': '漏洞总数',
  'dashboard.totalCredentials': '凭据总数',
  'dashboard.severityDistribution': '严重等级分布',
  'dashboard.severityDistributionDesc': '按严重等级统计当前工作区的漏洞数量',
  'dashboard.recentVulns': '最近漏洞',
  'dashboard.recentVulnsDesc': '最近更新的漏洞记录',
  'dashboard.recentActivity': '最近操作',
  'dashboard.noData': '当前工作区暂无数据',
  'dashboard.noDataHint': '导入一份扫描报告后，这里会显示资产与漏洞统计。',

  'severity.critical': '严重',
  'severity.high': '高危',
  'severity.medium': '中危',
  'severity.low': '低危',
  'severity.informational': '信息',
  'severity.unclassified': '未分类',

  'vuln.status.open': '待处理',
  'vuln.status.closed': '已关闭',
  'vuln.status.reopened': '重新打开',
  'vuln.status.risk_accepted': '风险已接受',

  'vuln.list.title': '漏洞',
  'vuln.list.subtitle': '共 {count} 条漏洞记录',
  'vuln.col.name': '名称',
  'vuln.col.severity': '严重等级',
  'vuln.col.status': '状态',
  'vuln.col.target': '目标',
  'vuln.col.host': '主机',
  'vuln.col.port': '端口',
  'vuln.col.service': '服务',
  'vuln.col.cve': 'CVE 编号',
  'vuln.col.cwe': 'CWE 编号',
  'vuln.col.tags': '标签',
  'vuln.col.updated': '更新时间',
  'vuln.col.created': '创建时间',
  'vuln.col.tool': '来源工具',
  'vuln.col.confirmed': '已确认',
  'vuln.detail.description': '漏洞描述',
  'vuln.detail.remediation': '修复建议',
  'vuln.detail.request': '请求',
  'vuln.detail.response': '响应',
  'vuln.detail.evidenceSection': '证据',
  'vuln.detail.affectedPackages': '受影响的软件包',
  'vuln.detail.packageName': '软件包',
  'vuln.detail.installedVersion': '已安装版本',
  'vuln.detail.fixedVersion': '修复版本',
  'vuln.detail.commentSection': '评论',
  'vuln.detail.editSuccess': '漏洞更新成功',
  'vuln.detail.update': '更新漏洞',
  'vuln.detail.applyTemplate': '应用模板',
  'vuln.detail.templateApplied': '模板已应用',
  'vuln.detail.addComment': '添加评论',
  'vuln.detail.commentPlaceholder': '写下你的评论…',
  'vuln.detail.commentEmpty': '还没有评论',
  'vuln.detail.commentAdded': '评论已添加',
  'vuln.detail.attachments': '附件',
  'vuln.detail.uploadAttachment': '上传附件',
  'vuln.detail.deleteConfirm': '确定要删除漏洞「{name}」吗？该操作不可撤销。',
  'vuln.bulkDelete': '批量删除',
  'vuln.bulkUpdateSuccess': '已更新 {count} 条漏洞',
  'vuln.bulkDeleteSuccess': '已删除 {count} 条漏洞',
  'vuln.markStatus': '标记状态',

  'filter.title': '筛选条件',
  'filter.severity': '严重等级',
  'filter.status': '状态',
  'filter.target': '目标',
  'filter.cve': 'CVE 编号',
  'filter.tag': '标签',
  'filter.dateRange': '创建时间范围',
  'filter.value': '匹配值',
  'filter.apply': '应用筛选',
  'filter.reset': '重置筛选',
  'filter.saveSuccess': '筛选已保存',
  'filter.deleteSuccess': '筛选已删除',

  'columns.title': '列设置',
  'columns.reset': '恢复默认',

  'export.button': '下载筛选结果',
  'export.success': '导出完成',
  'export.failed': '导出失败',

  'host.list.title': '资产',
  'host.list.subtitle': '共 {count} 台主机',
  'host.col.ip': 'IP 地址',
  'host.col.hostname': '主机名',
  'host.col.os': '操作系统',
  'host.col.services': '服务数',
  'host.col.vulns': '漏洞数',
  'host.col.description': '描述',
  'host.col.businessUnit': '业务归属',
  'host.col.assetOwner': '资产责任人',
  'host.action.viewDetail': '查看资产 {ip} 详情',
  'host.action.viewVulns': '查看资产 {ip} 的 {count} 条漏洞',
  'host.vulnsTooltip': '最高风险摘要与漏洞总数（共 {count} 条），点击查看该资产的漏洞列表',
  'host.vulnsCount': '{count} 条',
  'vuln.filter.byHost': '资产：{target}',
  'vuln.filter.viewHostDetail': '查看资产详情',
  'host.ownership.edit': '编辑业务归属',
  'host.ownership.saved': '资产业务归属已更新',
  'host.ownership.businessUnitPlaceholder': '例如：核心支付系统 / 华东订单域',
  'host.ownership.assetOwnerPlaceholder': '选择当前工作区成员作为责任人',
  'host.detail.title': '资产详情',
  'host.detail.services': '服务',
  'host.detail.vulns': '漏洞',
  'host.detail.mac': 'MAC 地址',
  'host.detail.empty': '暂无主机名',

  'service.list.title': '服务',
  'service.list.subtitle': '共 {count} 个服务',
  'service.col.name': '服务名称',
  'service.col.port': '端口',
  'service.col.protocol': '协议',
  'service.col.version': '版本',
  'service.col.host': '主机',
  'service.col.status': '状态',
  'service.col.description': '描述',

  'credential.list.title': '凭据',
  'credential.list.subtitle': '共 {count} 条凭据',
  'credential.col.username': '用户名',
  'credential.col.password': '密码',
  'credential.col.endpoint': '服务地址',
  'credential.col.leakDate': '泄露时间',
  'credential.endpointHint': '凭据对应的服务地址，例如 https://192.0.2.10/',
  'credential.createTitle': '新建凭据',
  'credential.editTitle': '编辑凭据',
  'credential.created': '凭据创建成功',
  'credential.updated': '凭据更新成功',
  'credential.deleted': '凭据已删除',
  'credential.deleteConfirm': '确定要删除凭据「{name}」吗？',
  'credential.exportCsv': '导出 CSV',

  'kb.title': '漏洞知识库',
  'kb.subtitle': '检索本地公开漏洞元数据（NVD / CNVD / CNNVD），按来源独立展示详情与评级',
  'kb.statusHint': '只读检索本地公开漏洞元数据，支持按 CVE / CNVD / CNNVD 精确编号、名称、别名及严重等级查询。',
  'kb.searchPlaceholder': '输入 CVE / CNVD / CNNVD 编号，或漏洞名称 / 别名',
  'kb.severityFilterPlaceholder': '按严重等级筛选',
  'kb.sourceFilterPlaceholder': '按来源筛选',
  'kb.col.identifier': '编号',
  'kb.col.name': '漏洞名称',
  'kb.col.sources': '来源',
  'kb.col.ratings': '各来源评级',
  'kb.col.publishedAt': '发布时间',
  'kb.col.cve': 'CVE 编号',
  'kb.col.severity': '严重等级',
  'kb.col.description': '描述',
  'kb.col.remediation': '修复建议',
  'kb.viewDetail': '查看详情',
  'kb.detailTitle': '漏洞知识库详情',
  'kb.notConfiguredTitle': '漏洞知识库尚未配置数据源',
  'kb.notConfiguredDesc': '当前实例未配置知识库只读数据库连接环境变量（VULNGUARD_KB_*），其他功能模块不受影响。请联系管理员完成配置后重试。',
  'kb.unavailableTitle': '漏洞知识库暂不可用',
  'kb.forbiddenTitle': '无权访问当前工作区的漏洞知识库',
  'kb.rejectedTag': '已撤回 / 拒绝',
  'kb.rejectedWarning': '该记录包含 NVD 标记为 Rejected（已撤回/拒绝）的条目，仅供参考。',
  'kb.missingSources': '未收录来源：{sources}',
  'kb.unknown': '未知',
  'kb.uploadFile': '上传漏洞模板文件',
  'kb.importSuccess': '模板文件已上传',
  'kb.importFailed': '模板文件解析失败',
  'kb.empty': '未找到匹配的漏洞知识库记录',
  'kb.emptyHint': '请尝试输入 CVE / CNVD / CNNVD 编号、中文或英文名称/别名，或调整严重等级筛选条件。',
  'kb.nvdSync.entry': 'NVD 自动更新',
  'kb.nvdSync.title': 'NVD 增量自动更新（管理员）',
  'kb.nvdSync.saved': 'NVD 自动更新配置已保存',
  'kb.nvdSync.triggered': '已提交 NVD 手动增量同步任务，后台将按窗口安全追平',
  'kb.nvdSync.apiKeyHint': 'NVD API Key 仅通过后台 worker 环境变量或密钥文件配置，界面仅展示配置状态，不回显或存储实际值。',

  'template.title': '漏洞模板',
  'template.subtitle': '共 {count} 个模板',
  'template.uploadCsv': '导入 CSV 模板',
  'template.uploadHint': '支持批量导入 CSV 格式漏洞模板（表头需包含 name 与 exploitation）。',
  'template.createTitle': '新建漏洞模板',
  'template.editTitle': '编辑漏洞模板',
  'template.col.name': '模板名称',
  'template.col.description': '描述',
  'template.col.remediation': '修复建议',
  'template.col.severity': '严重等级',
  'template.col.cve': 'CVE 编号',
  'template.cvePlaceholder': '输入 CVE 编号后回车',
  'template.created': '模板创建成功',
  'template.updated': '模板更新成功',
  'template.deleted': '模板已删除',
  'template.deleteConfirm': '确定要删除模板「{name}」吗？',
  'template.empty': '暂无漏洞模板',

  'import.title': '导入历史',
  'import.subtitle': '共 {count} 条导入记录',
  'import.col.file': '文件名',
  'import.col.tool': '导入工具',
  'import.col.source': '来源',
  'import.col.status': '状态',
  'import.col.startedAt': '开始时间',
  'import.col.duration': '耗时',
  'import.col.user': '执行用户',
  'import.uploadTitle': '上传扫描报告',
  'import.uploadHint': '支持 Netsparker、OpenVAS、Qualys、Nmap XML 以及 Trivy JSON 等格式。',
  'import.uploadSuccess': '报告已提交，正在后台解析',
  'import.uploadFailed': '报告上传失败',
  'import.ignoreInfo': '忽略信息级漏洞',
  'import.minSeverity': '最低严重等级',
  'import.maxSeverity': '最高严重等级',
  'import.dropzone': '点击或拖拽文件到此处上传',
  'import.running': '正在解析报告，请稍候…',

  'queue.title': '处理队列',
  'queue.subtitle': '当前工作区的命令与处理状态',
  'queue.col.command': '命令',
  'queue.col.tool': '工具',
  'queue.col.source': '来源',
  'queue.col.status': '状态',
  'queue.col.startedAt': '开始时间',
  'queue.col.duration': '耗时',
  'queue.col.user': '执行用户',
  'queue.empty': '处理队列为空',

  'runner.title': 'Runner',
  'runner.subtitle': '本地 Runner 与执行历史',
  'runner.col.name': '名称',
  'runner.col.status': '状态',
  'runner.col.lastSeen': '最近在线',
  'runner.col.description': '描述',
  'runner.col.creator': '创建者',
  'runner.status.online': '在线',
  'runner.status.offline': '离线',
  'runner.executions': '执行历史',
  'runner.exec.col.agent': 'Runner',
  'runner.exec.col.tool': '工具',
  'runner.exec.col.type': '类型',
  'runner.exec.col.status': '状态',
  'runner.exec.status.success': '成功',
  'runner.exec.status.running': '执行中',
  'runner.exec.status.failed': '失败',
  'runner.exec.col.startedAt': '开始时间',
  'runner.exec.col.finishedAt': '结束时间',
  'runner.empty': '尚未注册本地 Runner',
  'runner.emptyHint': '在 Faraday 客户端中运行 faraday-runner 后，其执行记录会显示在此处。',
  'runner.upgradeRequired': 'Runner 管理需要社区版之外的功能，当前实例仅展示只读信息。',

  'settings.title': '账号设置',
  'settings.profile': '个人资料',
  'settings.username': '用户名',
  'settings.email': '邮箱',
  'settings.roles': '角色',
  'settings.changePassword': '修改密码',
  'settings.currentPassword': '当前密码',
  'settings.newPassword': '新密码',
  'settings.confirmPassword': '确认新密码',
  'settings.passwordChanged': '密码修改成功',
  'settings.passwordChangedRelogin': '密码修改成功，当前会话已失效，请使用新密码重新登录',
  'settings.passwordMismatch': '两次输入的新密码不一致',
  'settings.passwordRule': '密码至少 8 位，需包含大写字母、小写字母、数字与特殊字符。',
  'settings.preferences': '偏好设置',
  'settings.language': '界面语言',
  'settings.languageHint': 'VulnGuard 当前版本内置简体中文界面。',
  'settings.theme': '主题',
  'settings.theme.light': '浅色',
  'settings.theme.dark': '深色',
  'settings.logout': '退出登录',
  'settings.usersUpgrade': '用户管理在当前社区版实例中显示升级提示。',
  'settings.notificationsUpgrade': '通知配置在当前社区版实例中显示升级提示。',

  'upgrade.analytics': 'Analytics 属于商业版功能，当前社区版实例显示升级提示。',
  'upgrade.planner': 'Planner 属于商业版功能，当前社区版实例显示升级提示。',
  'upgrade.reports': 'PDF / DOCX 报告导出属于商业版功能，当前社区版实例显示升级提示。',

  'validation.required': '此项为必填',

  'empty.workspaces': '暂无工作区',
  'empty.hosts': '暂无资产',
  'empty.services': '暂无服务',
  'empty.vulns': '暂无漏洞',
  'empty.credentials': '暂无凭据',
  'empty.imports': '暂无导入记录',
  'empty.hint.workspaces': '创建第一个工作区以开始管理漏洞。',
  'empty.hint.hosts': '导入扫描报告后，资产会自动出现在这里。',
  'empty.hint.vulns': '当前筛选条件下没有漏洞记录。',

  'ticket.list.title': '整改工单',
  'ticket.list.subtitle': '共 {count} 条工单记录',
  'ticket.create': '创建整改工单',
  'ticket.created': '整改工单已创建',
  'ticket.detail.title': '工单详情',
  'ticket.col.id': '编号',
  'ticket.col.title': '工单标题',
  'ticket.col.vuln': '关联漏洞',
  'ticket.col.status': '状态',
  'ticket.col.assignee': '整改人',
  'ticket.col.reviewer': '复核人',
  'ticket.col.dueDate': '整改期限',
  'ticket.col.updatedAt': '更新时间',
  'ticket.status.open': '待整改',
  'ticket.status.in_review': '待复核',
  'ticket.status.rejected': '已退回',
  'ticket.status.closed': '已关闭',
  'ticket.action.create': '创建工单',
  'ticket.action.submit': '提交整改',
  'ticket.action.reject': '退回整改',
  'ticket.action.close': '复核关闭',
  'ticket.submit.success': '整改说明与证据已提交，等待复核人审核',
  'ticket.reject.success': '工单已退回给整改人',
  'ticket.close.success': '工单已复核关闭',
  'ticket.note': '整改说明',
  'ticket.rejectNote': '退回原因',
  'ticket.closeNote': '复核意见（可选）',
  'ticket.evidence': '关联漏洞证据附件',
  'ticket.timeline': '流转与审计记录',
  'ticket.sameUserError': '整改人与复核人必须为不同用户',
  'ticket.empty': '暂无整改工单',
  'ticket.emptyHint': '可在漏洞详情页创建整改工单并指派整改人与复核人。',

  'member.title': '工作区成员与权限',
  'member.subtitle': '管理当前工作区成员及其最小权限职责（管理员 / 整改人 / 复核人）',
  'member.add': '添加 / 更新成员',
  'member.saved': '工作区成员已保存',
  'member.removed': '已移除工作区成员',
  'member.removeConfirm': '确定将成员「{name}」移出当前工作区吗？',
  'member.role.admin': '工作区管理员',
  'member.role.remediator': '整改人',
  'member.role.reviewer': '复核人',
  'member.col.username': '用户名',
  'member.col.email': '邮箱',
  'member.col.role': '职责角色',
  'member.empty': '暂无工作区成员',

  'settings.userProvision.title': '账号开通（管理员受控）',
  'settings.userProvision.desc': '基于 Faraday 现有用户体系开通日常整改/复核账号，开通后可在各工作区「成员与权限」中分配角色。',
  'settings.userProvision.create': '开通账号',
  'settings.userProvision.created': '账号「{name}」已开通',
  'settings.userProvision.role': '系统角色',
} as const

export type TranslationKey = keyof typeof zhCN

const dictionary: Record<string, string> = zhCN

/** 取中文文案；缺键时回退到键本身，便于在界面上暴露遗漏。 */
export function t(key: string, vars?: Record<string, string | number>): string {
  let value = dictionary[key]
  if (value === undefined) {
    return key
  }
  if (vars) {
    value = value.replace(/\{(\w+)\}/g, (match, name: string) =>
      name in vars ? String(vars[name]) : match,
    )
  }
  return value
}

/**
 * 严重等级枚举。Faraday 数据库内部使用完整枚举名，而接口输出经过 SeverityField
 * 缩写（medium→med、informational→info）。筛选条件必须提交数据库枚举名，
 * 接口返回的缩写值仅用于展示，因此这里同时保留 value 与 wire 两套取值。
 */
export interface SeverityOption {
  /** 提交给 /filter 与写接口的数据库枚举值 */
  value: string
  /** 接口返回的展示值 */
  wire: string
  label: string
  color: string
}

export const SEVERITY_OPTIONS: SeverityOption[] = [
  { value: 'critical', wire: 'critical', label: t('severity.critical'), color: '#8b1a1a' },
  { value: 'high', wire: 'high', label: t('severity.high'), color: '#c0392b' },
  { value: 'medium', wire: 'med', label: t('severity.medium'), color: '#b7791f' },
  { value: 'low', wire: 'low', label: t('severity.low'), color: '#2b6cb0' },
  { value: 'informational', wire: 'info', label: t('severity.informational'), color: '#4a5568' },
  { value: 'unclassified', wire: 'unclassified', label: t('severity.unclassified'), color: '#718096' },
]

/** 漏洞状态枚举，取值为数据库枚举名（接口原样返回）。 */
export const VULN_STATUS_OPTIONS = [
  { value: 'open', label: t('vuln.status.open') },
  { value: 'closed', label: t('vuln.status.closed') },
  { value: 're-opened', label: t('vuln.status.reopened') },
  { value: 'risk-accepted', label: t('vuln.status.risk_accepted') },
]

/**
 * 导入报告时的严重等级区间。插件层按 VulnerabilitySeverity 枚举比较，
 * 只接受 unclassified / info / low / med / high / critical 这套缩写取值。
 */
export const IMPORT_SEVERITY_OPTIONS = [
  { value: 'unclassified', label: t('severity.unclassified') },
  { value: 'info', label: t('severity.informational') },
  { value: 'low', label: t('severity.low') },
  { value: 'med', label: t('severity.medium') },
  { value: 'high', label: t('severity.high') },
  { value: 'critical', label: t('severity.critical') },
]

export function severityLabel(value?: string | null): string {
  if (!value) return t('severity.unclassified')
  const hit = SEVERITY_OPTIONS.find((item) => item.value === value || item.wire === value)
  return hit ? hit.label : value
}

export function vulnStatusLabel(value?: string | null): string {
  if (!value || value === 'opened') return t('vuln.status.open')
  const hit = VULN_STATUS_OPTIONS.find((item) => item.value === value)
  return hit ? hit.label : value
}

export function severityColor(value?: string | null): string {
  if (!value) return '#718096'
  const hit = SEVERITY_OPTIONS.find((item) => item.value === value || item.wire === value)
  return hit ? hit.color : '#718096'
}

/** 把接口返回的缩写严重等级转换为筛选与写接口要求的数据库枚举值。 */
export function severityToDbValue(value?: string | null): string | undefined {
  if (!value) return undefined
  const hit = SEVERITY_OPTIONS.find((item) => item.value === value || item.wire === value)
  return hit ? hit.value : value
}

export function vulnStatusColor(value?: string | null): string {
  switch (value) {
    case 'open':
      return 'blue'
    case 'closed':
      return 'green'
    case 're-opened':
      return 'red'
    case 'risk-accepted':
      return 'gold'
    default:
      return 'default'
  }
}

