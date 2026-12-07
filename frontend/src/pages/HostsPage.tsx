import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Alert,
  App,
  Button,
  Card,
  Checkbox,
  Form,
  Input,
  Modal,
  Select,
  Space,
  Table,
  Tag,
  Tooltip,
  Typography,
} from 'antd'
import { PlusOutlined, ReloadOutlined, SearchOutlined, UploadOutlined } from '@ant-design/icons'
import { Link } from 'react-router-dom'
import { hostApi, memberApi } from '../api/endpoints'
import type { AssetImportItem, AssetImportResult, FilterCondition, FilterQuery, Host } from '../api/types'
import { useAuth } from '../auth/AuthContext'
import { useWorkspaceParam } from '../hooks/useWorkspaceParam'
import { t } from '../i18n/zhCN'
import { EmptyState, ErrorState, LoadingBlock, PageHeader } from '../components/common/States'
import { SeverityTag } from '../components/common/SeverityTag'
import ColumnSettings, { useColumnVisibility } from '../components/common/ColumnSettings'
import type { ColumnDef } from '../components/common/ColumnSettings'

const PAGE_SIZE = 20

/** 解析 CSV 或 JSON 文本为资产导入条目。CSV 列格式：ip,os,business_unit,hostnames,services(port:name:protocol;...) */
function parseAssetImportText(raw: string): AssetImportItem[] {
  const trimmed = raw.trim()
  if (!trimmed) return []
  if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
    const parsed = JSON.parse(trimmed)
    return Array.isArray(parsed) ? parsed : Array.isArray(parsed?.items) ? parsed.items : []
  }
  const lines = trimmed.split(/\r?\n/).filter((l) => l.trim())
  const startIdx = lines[0]?.toLowerCase().startsWith('ip,') ? 1 : 0
  return lines.slice(startIdx).map((line) => {
    const cols = line.split(',').map((c) => c.trim())
    const [ip = '', os = '', business_unit = '', hostnamesRaw = '', servicesRaw = ''] = cols
    const hostnames = hostnamesRaw ? hostnamesRaw.split(';').map((h) => h.trim()).filter(Boolean) : []
    const services = servicesRaw
      ? servicesRaw
          .split(';')
          .map((s) => s.trim())
          .filter(Boolean)
          .map((entry) => {
            const [portStr, name = '', protocol = 'tcp'] = entry.split(':')
            return { port: Number(portStr), name: name || `port-${portStr}`, protocol: protocol || 'tcp' }
          })
      : []
    return { ip, os, business_unit, hostnames, services }
  })
}

export default function HostsPage() {
  const { workspaceName, isReadonly } = useWorkspaceParam()
  const { session } = useAuth()
  const { message } = App.useApp()
  const queryClient = useQueryClient()

  const [keyword, setKeyword] = useState('')
  const [searchText, setSearchText] = useState('')
  const [onlyUnassigned, setOnlyUnassigned] = useState(false)
  const [page, setPage] = useState(1)
  const [selectedRowKeys, setSelectedRowKeys] = useState<React.Key[]>([])
  const [createOpen, setCreateOpen] = useState(false)
  const [importOpen, setImportOpen] = useState(false)
  const [claimOpen, setClaimOpen] = useState(false)
  const [importText, setImportText] = useState('')
  const [importResult, setImportResult] = useState<AssetImportResult | null>(null)
  const [createForm] = Form.useForm()
  const [claimForm] = Form.useForm()

  const myWsRole = session?.is_admin ? 'admin' : session?.workspace_roles?.[workspaceName]
  const canManageAssets = !isReadonly && myWsRole === 'admin'

  const membersQuery = useQuery({
    queryKey: ['members', workspaceName],
    queryFn: () => memberApi.list(workspaceName),
    enabled: Boolean(workspaceName && (createOpen || claimOpen)),
  })

  const createMutation = useMutation({
    mutationFn: (values: {
      ip: string
      os?: string
      description?: string
      hostnames?: string
      business_unit?: string
      asset_owner_id?: number | null
    }) =>
      hostApi.create(workspaceName, {
        ip: values.ip.trim(),
        os: values.os?.trim() || 'unknown',
        description: values.description?.trim() || '',
        hostnames: values.hostnames
          ? values.hostnames.split(/[,;\s]+/).map((h) => h.trim()).filter(Boolean)
          : [],
        business_unit: values.business_unit?.trim() || '',
        asset_owner_id: values.asset_owner_id ?? null,
      }),
    onSuccess: () => {
      message.success('主机创建成功')
      setCreateOpen(false)
      createForm.resetFields()
      queryClient.invalidateQueries({ queryKey: ['hosts', workspaceName] })
    },
    onError: (err: Error) => message.error(err.message),
  })

  const importMutation = useMutation({
    mutationFn: (items: AssetImportItem[]) => hostApi.importAssets(workspaceName, items),
    onSuccess: (res) => {
      setImportResult(res)
      message.success(`导入完成：新增主机 ${res.created_hosts}，更新主机 ${res.updated_hosts}，错误 ${res.error_count}`)
      queryClient.invalidateQueries({ queryKey: ['hosts', workspaceName] })
    },
    onError: (err: Error) => message.error(err.message),
  })

  const claimMutation = useMutation({
    mutationFn: (values: { business_unit?: string; asset_owner_id?: number | null }) =>
      hostApi.claim(workspaceName, {
        host_ids: selectedRowKeys.map(Number),
        business_unit: values.business_unit?.trim() || '',
        asset_owner_id: values.asset_owner_id ?? null,
      }),
    onSuccess: (res) => {
      message.success(`已认领 ${res.claimed} 台资产`)
      setClaimOpen(false)
      setSelectedRowKeys([])
      claimForm.resetFields()
      queryClient.invalidateQueries({ queryKey: ['hosts', workspaceName] })
    },
    onError: (err: Error) => message.error(err.message),
  })

  const columns = useMemo<ColumnDef<Host>[]>(
    () => [
      {
        key: 'ip',
        title: t('host.col.ip'),
        render: (record) => (
          <Tooltip title={t('host.action.viewDetail', { ip: record.ip })}>
            <Link
              to={`/workspaces/${workspaceName}/hosts/${record.id}`}
              aria-label={t('host.action.viewDetail', { ip: record.ip })}
              style={{ fontWeight: 500 }}
            >
              {record.ip}
            </Link>
          </Tooltip>
        ),
      },
      {
        key: 'hostname',
        title: t('host.col.hostname'),
        render: (record) =>
          record.hostnames?.length ? (
            <Space size={4} wrap>
              {record.hostnames.map((name) => (
                <Tag key={name}>{name}</Tag>
              ))}
            </Space>
          ) : (
            '-'
          ),
      },
      { key: 'os', title: t('host.col.os'), render: (record) => record.os || '-' },
      {
        key: 'business_unit',
        title: t('host.col.businessUnit'),
        render: (record) => record.business_unit || '-',
      },
      {
        key: 'asset_owner',
        title: t('host.col.assetOwner'),
        render: (record) => record.asset_owner_username || '-',
      },
      {
        key: 'services_count',
        title: t('host.col.services'),
        render: (record) => (typeof record.services === 'number' ? record.services : 0),
      },
      {
        key: 'vulnerability_count',
        title: t('host.col.vulns'),
        render: (record) => {
          const counts = record.severity_counts ?? {}
          const total = counts.total ?? record.vulns ?? 0
          if (total <= 0) {
            return <Typography.Text type="secondary">0</Typography.Text>
          }
          const worst = (['critical', 'high', 'med', 'low', 'info', 'unclassified'] as const).find(
            (key) => (counts[key] ?? 0) > 0,
          )
          return (
            <Tooltip title={t('host.vulnsTooltip', { count: total })}>
              <Link
                to={`/workspaces/${workspaceName}/vulns?host_id=${record.id}`}
                aria-label={t('host.action.viewVulns', { ip: record.ip, count: total })}
              >
                <Space size={4}>
                  {worst ? <SeverityTag severity={worst} /> : null}
                  <span>{t('host.vulnsCount', { count: total })}</span>
                </Space>
              </Link>
            </Tooltip>
          )
        },
      },
      {
        key: 'description',
        title: t('host.col.description'),
        render: (record) => (
          <span className="vg-truncate" style={{ display: 'inline-block', maxWidth: 240 }} title={record.description}>
            {record.description || '-'}
          </span>
        ),
      },
      {
        key: 'update_date',
        title: t('common.updatedAt'),
        render: (record) => new Date(record.update_date).toLocaleString('zh-CN'),
      },
    ],
    [workspaceName],
  )

  const { visible, setVisible } = useColumnVisibility<Host>('vulnguard.host.columns', columns)

  const filterQuery = useMemo<FilterQuery>(() => {
    const filters: FilterCondition[] = []
    if (searchText) {
      filters.push({ name: 'ip', op: 'ilike', val: `%${searchText}%` })
    }
    if (onlyUnassigned) {
      filters.push({ name: 'business_unit', op: '==', val: '' })
    }
    return {
      filters,
      order_by: [{ field: 'ip', direction: 'asc' }],
      limit: PAGE_SIZE,
      offset: (page - 1) * PAGE_SIZE,
    }
  }, [searchText, onlyUnassigned, page])

  const query = useQuery({
    queryKey: ['hosts', workspaceName, filterQuery],
    queryFn: () => hostApi.filter(workspaceName, filterQuery),
    enabled: Boolean(workspaceName),
    placeholderData: (previous) => previous,
  })

  if (query.isLoading) return <LoadingBlock />
  if (query.isError) {
    return <ErrorState message={(query.error as Error).message} onRetry={() => query.refetch()} />
  }

  const visibleColumns = columns
    .filter((column) => visible.includes(column.key))
    .map((column) => ({
      title: column.title,
      key: column.key,
      render: (_: unknown, record: Host) => column.render?.(record),
    }))

  return (
    <div>
      <PageHeader
        title={t('host.list.title')}
        subtitle={t('host.list.subtitle', { count: query.data?.count ?? 0 })}
        extra={
          <Space wrap>
            <Checkbox
              checked={onlyUnassigned}
              onChange={(e) => {
                setOnlyUnassigned(e.target.checked)
                setPage(1)
              }}
            >
              仅看未分组/未认领
            </Checkbox>
            {canManageAssets ? (
              <>
                <Button type="primary" icon={<PlusOutlined />} onClick={() => setCreateOpen(true)}>
                  新建主机
                </Button>
                <Button
                  icon={<UploadOutlined />}
                  onClick={() => {
                    setImportResult(null)
                    setImportOpen(true)
                  }}
                >
                  导入资产
                </Button>
              </>
            ) : null}
            <Tooltip title={t('common.refresh')}>
              <Input
                allowClear
                value={keyword}
                placeholder={t('filter.value')}
                style={{ width: 200 }}
                prefix={<SearchOutlined />}
                onChange={(event) => setKeyword(event.target.value)}
                onPressEnter={() => {
                  setSearchText(keyword.trim())
                  setPage(1)
                }}
                aria-label={t('common.search')}
              />
            </Tooltip>
            <ColumnSettings
              storageKey="vulnguard.host.columns"
              columns={columns}
              visible={visible}
              onChange={setVisible}
            />
            <a role="button" tabIndex={0} onClick={() => query.refetch()} onKeyDown={() => query.refetch()}>
              <ReloadOutlined />
            </a>
          </Space>
        }
      />

      <Card>
        {canManageAssets && selectedRowKeys.length > 0 ? (
          <Space style={{ marginBottom: 12 }}>
            <Typography.Text strong>{t('common.selected', { count: selectedRowKeys.length })}</Typography.Text>
            <Button type="primary" size="small" onClick={() => setClaimOpen(true)}>
              批量认领业务归属
            </Button>
            <Button size="small" onClick={() => setSelectedRowKeys([])}>
              取消选择
            </Button>
          </Space>
        ) : null}
        <Table
          rowKey="id"
          columns={visibleColumns}
          dataSource={query.data?.rows ?? []}
          loading={query.isFetching}
          scroll={{ x: 'max-content' }}
          rowSelection={
            canManageAssets
              ? {
                  selectedRowKeys,
                  onChange: (keys) => setSelectedRowKeys(keys),
                }
              : undefined
          }
          locale={{
            emptyText: <EmptyState title={t('empty.hosts')} hint={t('empty.hint.hosts')} />,
          }}
          pagination={{
            current: page,
            pageSize: PAGE_SIZE,
            total: query.data?.count ?? 0,
            showSizeChanger: false,
            showTotal: (value) => t('common.total', { count: value }),

          }}
          onChange={(pagination) => setPage(pagination.current ?? 1)}
        />
      </Card>

      <Modal
        title="新建主机资产"
        open={createOpen}
        onCancel={() => setCreateOpen(false)}
        onOk={() => createForm.submit()}
        confirmLoading={createMutation.isPending}
        okText={t('common.save')}
        cancelText={t('common.cancel')}
      >
        <Form form={createForm} layout="vertical" requiredMark={false} onFinish={(v) => createMutation.mutate(v)}>
          <Form.Item label="IP 地址" name="ip" rules={[{ required: true, message: t('validation.required') }]}>
            <Input placeholder="例如：192.0.2.20" />
          </Form.Item>
          <Form.Item label="操作系统" name="os">
            <Input placeholder="例如：Linux / Windows" />
          </Form.Item>
          <Form.Item label="主机名（逗号分隔）" name="hostnames">
            <Input placeholder="例如：web-01.internal, app.internal" />
          </Form.Item>
          <Form.Item label={t('host.col.businessUnit')} name="business_unit">
            <Input placeholder={t('host.ownership.businessUnitPlaceholder')} />
          </Form.Item>
          <Form.Item label={t('host.col.assetOwner')} name="asset_owner_id">
            <Select
              allowClear
              showSearch
              optionFilterProp="label"
              loading={membersQuery.isLoading}
              options={(membersQuery.data?.rows ?? []).map((m) => ({
                value: m.user_id,
                label: `${m.username} (${t(`member.role.${m.role}`)})`,
              }))}
            />
          </Form.Item>
          <Form.Item label={t('host.col.description')} name="description">
            <Input.TextArea rows={2} />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title="批量导入主机与服务（幂等去重）"
        open={importOpen}
        width={640}
        onCancel={() => setImportOpen(false)}
        onOk={() => {
          try {
            const items = parseAssetImportText(importText)
            if (!items.length) {
              message.warning('请输入至少一条 CSV 或 JSON 资产记录')
              return
            }
            importMutation.mutate(items)
          } catch (err) {
            message.error(`解析失败：${(err as Error).message}`)
          }
        }}
        confirmLoading={importMutation.isPending}
        okText="开始导入"
        cancelText={t('common.cancel')}
      >
        <Space direction="vertical" size={10} style={{ width: '100%' }}>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            支持 JSON 数组或 CSV 行（格式：ip,os,business_unit,hostnames,port:name:protocol;...）。重复 IP/端口将幂等更新，单行错误不阻断其他合法行。
          </Typography.Text>
          <Input.TextArea
            rows={8}
            value={importText}
            onChange={(e) => setImportText(e.target.value)}
            placeholder={'ip,os,business_unit,hostnames,services\n192.0.2.31,Linux,核心支付系统,pay-01,443:https:tcp;22:ssh:tcp'}
          />
          {importResult ? (
            <Alert
              type={importResult.error_count > 0 ? 'warning' : 'success'}
              showIcon
              message={`新增主机 ${importResult.created_hosts}，更新主机 ${importResult.updated_hosts}，新增服务 ${importResult.created_services}，更新服务 ${importResult.updated_services}，跳过 ${importResult.skipped}，错误 ${importResult.error_count}`}
              description={
                importResult.errors.length > 0 ? (
                  <ul style={{ margin: 0, paddingLeft: 16 }}>
                    {importResult.errors.slice(0, 10).map((e) => (
                      <li key={`${e.index}-${e.ip}`}>
                        第 {e.index + 1} 行 ({e.ip || '-'})：{e.error}
                      </li>
                    ))}
                  </ul>
                ) : undefined
              }
            />
          ) : null}
        </Space>
      </Modal>

      <Modal
        title="批量认领未分组资产"
        open={claimOpen}
        onCancel={() => setClaimOpen(false)}
        onOk={() => claimForm.submit()}
        confirmLoading={claimMutation.isPending}
        okText={t('common.save')}
        cancelText={t('common.cancel')}
      >
        <Form form={claimForm} layout="vertical" requiredMark={false} onFinish={(v) => claimMutation.mutate(v)}>
          <Form.Item label={t('host.col.businessUnit')} name="business_unit">
            <Input placeholder={t('host.ownership.businessUnitPlaceholder')} />
          </Form.Item>
          <Form.Item label={t('host.col.assetOwner')} name="asset_owner_id">
            <Select
              allowClear
              showSearch
              optionFilterProp="label"
              loading={membersQuery.isLoading}
              options={(membersQuery.data?.rows ?? []).map((m) => ({
                value: m.user_id,
                label: `${m.username} (${t(`member.role.${m.role}`)})`,
              }))}
            />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}
