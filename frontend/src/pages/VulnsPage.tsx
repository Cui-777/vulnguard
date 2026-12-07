import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  App,
  Badge,
  Button,
  Card,
  DatePicker,
  Drawer,
  Form,
  Input,
  Modal,
  Select,
  Space,
  Table,
  Tabs,
  Tag,
  Tooltip,
  Typography,
} from 'antd'
import { DownloadOutlined, FilterOutlined, PlusOutlined, ReloadOutlined, SearchOutlined } from '@ant-design/icons'
import { Link, useSearchParams } from 'react-router-dom'
import { hostApi, serviceApi, templateApi, vulnApi } from '../api/endpoints'
import type { FilterCondition, FilterQuery, Vulnerability, VulnerabilityWrite } from '../api/types'
import { useAuth } from '../auth/AuthContext'
import { useWorkspaceParam } from '../hooks/useWorkspaceParam'
import { t, SEVERITY_OPTIONS, VULN_STATUS_OPTIONS, severityToDbValue } from '../i18n/zhCN'
import { EmptyState, ErrorState, LoadingBlock, PageHeader } from '../components/common/States'
import { SeverityTag, VulnStatusTag } from '../components/common/SeverityTag'
import ColumnSettings, { useColumnVisibility } from '../components/common/ColumnSettings'
import type { ColumnDef } from '../components/common/ColumnSettings'
import { useSavedFilters } from '../hooks/useSavedFilters'

const PAGE_SIZE = 20

interface VulnColumns extends ColumnDef<Vulnerability> {}

export default function VulnsPage() {
  const { workspaceName, isReadonly } = useWorkspaceParam()
  const { session } = useAuth()
  const { message } = App.useApp()
  const queryClient = useQueryClient()
  const [searchParams, setSearchParams] = useSearchParams()

  const rawHostId = searchParams.get('host_id')
  const hostId = rawHostId && /^\d+$/.test(rawHostId) && Number(rawHostId) > 0 ? Number(rawHostId) : null
  const myWsRole = session?.is_admin ? 'admin' : session?.workspace_roles?.[workspaceName]
  const canMutateVulns = !isReadonly && myWsRole === 'admin'

  const [drawerOpen, setDrawerOpen] = useState(false)
  const [createOpen, setCreateOpen] = useState(false)
  const [category, setCategory] = useState<'all' | 'host' | 'web' | 'baseline'>('all')
  const [createForm] = Form.useForm()
  const createType = Form.useWatch('type', createForm) as 'Vulnerability' | 'VulnerabilityWeb' | undefined
  const createHostId = Form.useWatch('host_id', createForm) as number | undefined

  const hostFilterQuery = useQuery({
    queryKey: ['host', workspaceName, hostId],
    queryFn: () => hostApi.get(workspaceName, hostId as number),
    enabled: Boolean(workspaceName && hostId),
  })

  const hostsPickerQuery = useQuery({
    queryKey: ['hosts-picker', workspaceName],
    queryFn: () => hostApi.list(workspaceName, 1, 200),
    enabled: Boolean(workspaceName && createOpen),
  })

  const servicesPickerQuery = useQuery({
    queryKey: ['services-picker', workspaceName, createHostId],
    queryFn: () =>
      serviceApi.filter(workspaceName, {
        filters: [{ name: 'host_id', op: '==', val: createHostId }],
        limit: 100,
        offset: 0,
      }),
    enabled: Boolean(workspaceName && createOpen && createHostId),
  })

  const templatesPickerQuery = useQuery({
    queryKey: ['templates', 'list'],
    queryFn: () => templateApi.list(1, 200),
    enabled: createOpen,
  })

  const createVulnMutation = useMutation({
    mutationFn: (values: any) => {
      const tags = (values.tags_text || '')
        .split(/[,;\s]+/)
        .map((s: string) => s.trim())
        .filter(Boolean)
      const payload: VulnerabilityWrite = {
        name: values.name.trim(),
        severity: values.severity,
        status: values.status || 'open',
        desc: values.description || '',
        description: values.description || '',
        resolution: values.resolution || '',
        parent: values.service_id ? Number(values.service_id) : Number(values.host_id),
        parent_type: values.service_id ? 'Service' : 'Host',
        type: values.type,
        cve: values.cve_text
          ? values.cve_text.split(/[,;\s]+/).map((s: string) => s.trim()).filter(Boolean)
          : [],
        tags,
        ...(values.type === 'VulnerabilityWeb'
          ? {
              website: values.website || '',
              path: values.path || '',
              method: values.method || 'GET',
            }
          : {}),
      }
      return vulnApi.create(workspaceName, payload)
    },
    onSuccess: () => {
      message.success('漏洞补录成功')
      setCreateOpen(false)
      createForm.resetFields()
      queryClient.invalidateQueries({ queryKey: ['vulns', workspaceName] })
    },
    onError: (err: Error) => message.error(err.message),
  })

  const clearHostFilter = () => {
    const next = new URLSearchParams(searchParams)
    next.delete('host_id')
    setSearchParams(next, { replace: true })
    setPage(1)
  }

  const [keyword, setKeyword] = useState('')
  const [searchText, setSearchText] = useState('')
  const [severities, setSeverities] = useState<string[]>([])
  const [statuses, setStatuses] = useState<string[]>([])
  const [targets, setTargets] = useState('')
  const [cve, setCve] = useState('')
  const [tag, setTag] = useState('')
  const [dateRange, setDateRange] = useState<[unknown, unknown] | null>(null)
  const [page, setPage] = useState(1)
  const [orderBy, setOrderBy] = useState<{ field: string; direction: 'asc' | 'desc' }>({
    field: 'update_date',
    direction: 'desc',
  })
  const [selectedRowKeys, setSelectedRowKeys] = useState<React.Key[]>([])
  const [bulkStatus, setBulkStatus] = useState<string | undefined>(undefined)

  const columns = useMemo<VulnColumns[]>(
    () => [
      {
        key: 'severity',
        title: t('vuln.col.severity'),
        sortField: 'severity',
        render: (record) => <SeverityTag severity={record.severity} />,
      },
      {
        key: 'name',
        title: t('vuln.col.name'),
        sortField: 'name',
        render: (record) => (
          <Link
            className="vg-truncate"
            style={{ display: 'inline-block', maxWidth: 320 }}
            to={`/workspaces/${workspaceName}/vulns/${record.id}`}
          >
            {record.name}
          </Link>
        ),
      },
      {
        key: 'status',
        title: t('vuln.col.status'),
        sortField: 'status',
        render: (record) => <VulnStatusTag status={record.status} />,
      },
      {
        key: 'target',
        title: t('vuln.col.target'),
        render: (record) => (
          <span className="vg-truncate" style={{ display: 'inline-block', maxWidth: 220 }} title={record.target}>
            {record.target}
          </span>
        ),
      },
      {
        key: 'host',
        title: t('vuln.col.host'),
        render: (record) => record.hostnames?.join('、') || '-',
      },
      {
        key: 'port',
        title: t('vuln.col.port'),
        render: (record) => record.service?.ports ?? '-',
      },
      {
        key: 'service',
        title: t('vuln.col.service'),
        render: (record) => record.service?.name ?? '-',
      },
      {
        key: 'cve',
        title: t('vuln.col.cve'),
        render: (record) =>
          record.cve?.length ? (
            <Space size={4} wrap>
              {record.cve.map((item) => (
                <Tag key={item}>{item}</Tag>
              ))}
            </Space>
          ) : (
            '-'
          ),
      },
      {
        key: 'tags',
        title: t('vuln.col.tags'),
        render: (record) =>
          record.tags?.length ? (
            <Space size={4} wrap>
              {record.tags.map((item) => (
                <Tag key={item} color="cyan">
                  {item}
                </Tag>
              ))}
            </Space>
          ) : (
            '-'
          ),
      },
      {
        key: 'confirmed',
        title: t('vuln.col.confirmed'),
        render: (record) =>
          record.confirmed ? (
            <Tag color="green">{t('common.yes')}</Tag>
          ) : (
            <Tag>{t('common.no')}</Tag>
          ),
      },
      {
        key: 'update_date',
        title: t('vuln.col.updated'),
        sortField: 'update_date',
        render: (record) => new Date(record.update_date).toLocaleString('zh-CN'),
      },
      {
        key: 'create_date',
        title: t('vuln.col.created'),
        sortField: 'date',
        render: (record) =>
          record.date ? new Date(record.date).toLocaleString('zh-CN') : '-',
      },
    ],
    [workspaceName],
  )

  const { visible, setVisible } = useColumnVisibility<Vulnerability>('vulnguard.vuln.columns', columns)

  const filterQuery = useMemo<FilterQuery>(() => {
    const conditions: FilterCondition[] = []
    if (hostId !== null) {
      conditions.push({
        or: [
          { name: 'host_id', op: '==', val: hostId },
          { name: 'service', op: 'has', val: { name: 'host_id', op: '==', val: hostId } },
        ],
      })
    }
    if (category === 'host') {
      conditions.push({ name: 'type', op: '==', val: 'vulnerability' })
    } else if (category === 'web') {
      conditions.push({ name: 'type', op: '==', val: 'vulnerability_web' })
    } else if (category === 'baseline') {
      // 使用明确标签或分词边界匹配 baseline / 基线 / CIS，避免 %cis% 误匹配 decision 等无关英文词
      conditions.push({
        or: [
          { name: 'tags', op: 'any', val: { name: 'name', op: 'ilike', val: 'baseline' } },
          { name: 'tags', op: 'any', val: { name: 'name', op: 'ilike', val: 'baseline-%' } },
          { name: 'tags', op: 'any', val: { name: 'name', op: 'ilike', val: 'baseline\\_%' } },
          { name: 'tags', op: 'any', val: { name: 'name', op: 'ilike', val: 'baseline:%' } },
          { name: 'tags', op: 'any', val: { name: 'name', op: 'ilike', val: 'baseline %' } },
          { name: 'tags', op: 'any', val: { name: 'name', op: 'ilike', val: '%-baseline' } },
          { name: 'tags', op: 'any', val: { name: 'name', op: 'ilike', val: '%基线%' } },
          { name: 'tags', op: 'any', val: { name: 'name', op: 'ilike', val: 'cis' } },
          { name: 'tags', op: 'any', val: { name: 'name', op: 'ilike', val: 'cis-%' } },
          { name: 'tags', op: 'any', val: { name: 'name', op: 'ilike', val: 'cis\\_%' } },
          { name: 'tags', op: 'any', val: { name: 'name', op: 'ilike', val: 'cis:%' } },
          { name: 'tags', op: 'any', val: { name: 'name', op: 'ilike', val: 'cis %' } },
          { name: 'tags', op: 'any', val: { name: 'name', op: 'ilike', val: '%-cis' } },
          { name: 'tags', op: 'any', val: { name: 'name', op: 'ilike', val: '% cis' } },
        ],
      })
    }
    if (searchText) {
      conditions.push({ name: 'name', op: 'ilike', val: `%${searchText}%` })
    }
    if (severities.length) {
      conditions.push({ name: 'severity', op: 'in', val: severities })
    }
    if (statuses.length) {
      conditions.push({ name: 'status', op: 'in', val: statuses })
    }
    if (targets) {
      conditions.push({ name: 'target', op: 'ilike', val: `%${targets}%` })
    }
    if (cve) {
      conditions.push({ name: 'cve', op: 'ilike', val: `%${cve}%` })
    }
    if (tag) {
      conditions.push({ name: 'tags', op: 'any', val: { name: 'name', op: 'ilike', val: `%${tag}%` } })
    }
    if (dateRange && dateRange[0] && dateRange[1]) {
      conditions.push({
        name: 'date',
        op: 'range',
        val: [
          (dateRange[0] as any).format('YYYY-MM-DD'),
          (dateRange[1] as any).format('YYYY-MM-DD'),
        ],
      })
    }
    return {
      filters: conditions,
      order_by: [orderBy],
      limit: PAGE_SIZE,
      offset: (page - 1) * PAGE_SIZE,
    }
  }, [hostId, category, searchText, severities, statuses, targets, cve, tag, dateRange, orderBy, page])

  const query = useQuery({
    queryKey: ['vulns', workspaceName, filterQuery],
    queryFn: () => vulnApi.filter(workspaceName, filterQuery),
    enabled: Boolean(workspaceName),
    placeholderData: (previous) => previous,
  })

  const exportMutation = useMutation({
    mutationFn: async (mode: 'full' | 'limited') => {
      const exportQuery: FilterQuery = { filters: filterQuery.filters, order_by: filterQuery.order_by }
      if (mode === 'limited') {
        return vulnApi.exportCsvLimited(workspaceName, exportQuery, visible)
      }
      return vulnApi.exportCsv(workspaceName, exportQuery)
    },
    onSuccess: (filename) => {
      message.success(`${t('export.success')}：${filename}`)
    },
    onError: (error: Error) => {
      message.error(`${t('export.failed')}：${error.message}`)
    },
  })

  const bulkUpdateMutation = useMutation({
    mutationFn: (data: { status: string }) =>
      vulnApi.bulkUpdate(
        workspaceName,
        selectedRowKeys.map(Number),
        data,
      ),
    onSuccess: (result) => {
      message.success(t('vuln.bulkUpdateSuccess', { count: result.updated }))
      setSelectedRowKeys([])
      queryClient.invalidateQueries({ queryKey: ['vulns', workspaceName] })
    },
    onError: (error: Error) => message.error(error.message),
  })

  const bulkDeleteMutation = useMutation({
    mutationFn: () => vulnApi.bulkDelete(workspaceName, selectedRowKeys.map(Number)),
    onSuccess: (result) => {
      message.success(t('vuln.bulkDeleteSuccess', { count: result.deleted }))
      setSelectedRowKeys([])
      queryClient.invalidateQueries({ queryKey: ['vulns', workspaceName] })
    },
    onError: (error: Error) => message.error(error.message),
  })

  const savedFilters = useSavedFilters()

  const resetFilters = () => {
    setKeyword('')
    setSearchText('')
    setSeverities([])
    setStatuses([])
    setTargets('')
    setCve('')
    setTag('')
    setDateRange(null)
    if (hostId !== null) {
      const next = new URLSearchParams(searchParams)
      next.delete('host_id')
      setSearchParams(next, { replace: true })
    }
    setPage(1)
  }

  const activeFilterCount =
    (hostId !== null ? 1 : 0) +
    (searchText ? 1 : 0) +
    (severities.length ? 1 : 0) +
    (statuses.length ? 1 : 0) +
    (targets ? 1 : 0) +
    (cve ? 1 : 0) +
    (tag ? 1 : 0) +
    (dateRange ? 1 : 0)

  const visibleColumns = columns
    .filter((column) => visible.includes(column.key))
    .map((column) => ({
      title: column.title,
      key: column.key,
      sorter: column.sortField ? true : undefined,
      render: (_: unknown, record: Vulnerability) => column.render?.(record),
    }))

  const onTableChange = (pagination: any, _filters: any, sorter: any) => {
    const active = Array.isArray(sorter) ? sorter[0] : sorter
    const column = columns.find((item) => item.key === active?.columnKey)
    if (column?.sortField && active?.order) {
      setOrderBy({
        field: column.sortField,
        direction: active.order === 'ascend' ? 'asc' : 'desc',
      })
    }
    if (pagination?.current) setPage(pagination.current)
  }

  if (query.isLoading) return <LoadingBlock />
  if (query.isError) {
    return <ErrorState message={(query.error as Error).message} onRetry={() => query.refetch()} />
  }

  const rows = query.data?.rows ?? []
  const total = query.data?.count ?? 0

  return (
    <div>
      <PageHeader
        title={t('vuln.list.title')}
        subtitle={t('vuln.list.subtitle', { count: total })}
        extra={
          <Space wrap>
            {canMutateVulns ? (
              <Button
                type="primary"
                icon={<PlusOutlined />}
                onClick={() => {
                  createForm.setFieldsValue({
                    type: category === 'web' ? 'VulnerabilityWeb' : 'Vulnerability',
                    severity: 'medium',
                    status: 'open',
                    tags_text: category === 'baseline' ? 'baseline' : '',
                    host_id: hostId ?? undefined,
                  })
                  setCreateOpen(true)
                }}
              >
                人工补录漏洞
              </Button>
            ) : null}
            <Tooltip title={t('common.refresh')}>
              <Button icon={<ReloadOutlined />} onClick={() => query.refetch()}>
                {t('common.refresh')}
              </Button>
            </Tooltip>
            <ColumnSettings
              storageKey="vulnguard.vuln.columns"
              columns={columns}
              visible={visible}
              onChange={setVisible}
            />
            <Button
              icon={<DownloadOutlined />}
              loading={exportMutation.isPending}
              onClick={() => exportMutation.mutate('full')}
            >
              {t('export.button')}
            </Button>
          </Space>
        }
      />

      <Card style={{ marginBottom: 12 }}>
        <Tabs
          size="small"
          style={{ marginBottom: 8 }}
          activeKey={category}
          onChange={(k) => {
            setCategory(k as 'all' | 'host' | 'web' | 'baseline')
            setPage(1)
          }}
          items={[
            { key: 'all', label: '全部结果' },
            { key: 'host', label: '主机漏洞' },
            { key: 'web', label: '网站漏洞' },
            { key: 'baseline', label: '基线结果' },
          ]}
        />
        <Space wrap style={{ width: '100%', justifyContent: 'space-between' }}>
          <Space wrap>
            <Input
              allowClear
              value={keyword}
              placeholder={t('filter.value')}
              style={{ width: 240 }}
              onChange={(event) => setKeyword(event.target.value)}
              onPressEnter={() => {
                setSearchText(keyword.trim())
                setPage(1)
              }}
              prefix={<SearchOutlined />}
              aria-label={t('common.search')}
            />
            <Button
              type="primary"
              onClick={() => {
                setSearchText(keyword.trim())
                setPage(1)
              }}
            >
              {t('common.search')}
            </Button>
            <Badge count={activeFilterCount} size="small" offset={[-4, 2]}>
              <Button icon={<FilterOutlined />} onClick={() => setDrawerOpen(true)}>
                {t('filter.title')}
              </Button>
            </Badge>
            {activeFilterCount > 0 ? (
              <Button type="link" onClick={resetFilters}>
                {t('filter.reset')}
              </Button>
            ) : null}
            {hostId !== null ? (
              <Tag closable color="geekblue" onClose={clearHostFilter}>
                {t('vuln.filter.byHost', { target: hostFilterQuery.data?.ip ?? `#${hostId}` })}
                {' · '}
                <Link to={`/workspaces/${workspaceName}/hosts/${hostId}`}>{t('vuln.filter.viewHostDetail')}</Link>
              </Tag>
            ) : null}
          </Space>

          <Space wrap>
            {savedFilters.list.map((item) => (
              <Tag
                key={item.id}
                closable
                color="blue"
                onClose={() => savedFilters.remove(item.id)}
              >
                <a onClick={() => savedFilters.apply(item)}>{item.name}</a>
              </Tag>
            ))}
          </Space>
        </Space>
      </Card>

      <Card>
        {selectedRowKeys.length > 0 ? (
          <Space style={{ marginBottom: 12 }} wrap>
            <Typography.Text strong>{t('common.selected', { count: selectedRowKeys.length })}</Typography.Text>
            <Select
              placeholder={t('vuln.markStatus')}
              style={{ width: 180 }}
              allowClear
              disabled={!canMutateVulns}
              value={bulkStatus}
              onChange={(value) => {
                setBulkStatus(value)
                if (value) bulkUpdateMutation.mutate({ status: value })
              }}
              options={VULN_STATUS_OPTIONS}
            />
            <Button
              danger
              disabled={!canMutateVulns}
              loading={bulkDeleteMutation.isPending}
              onClick={() => bulkDeleteMutation.mutate()}
            >
              {t('vuln.bulkDelete')}
            </Button>
          </Space>
        ) : null}

        <Table
          rowKey="id"
          columns={visibleColumns}
          dataSource={rows}
          loading={query.isFetching}
          scroll={{ x: 'max-content' }}
          rowSelection={{
            selectedRowKeys,
            onChange: (keys) => setSelectedRowKeys(keys),
          }}
          onChange={onTableChange}
          locale={{
            emptyText: <EmptyState title={t('empty.vulns')} hint={t('empty.hint.vulns')} />,
          }}
          pagination={{
            current: page,
            pageSize: PAGE_SIZE,
            total,
            showSizeChanger: false,
            showTotal: (value) => t('common.total', { count: value }),

          }}
        />
      </Card>

      <Drawer
        title={t('filter.title')}
        width={420}
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        extra={
          <Space>
            <Button onClick={resetFilters}>{t('filter.reset')}</Button>
            <Button
              type="primary"
              onClick={() => {
                setPage(1)
                setDrawerOpen(false)
              }}
            >
              {t('filter.apply')}
            </Button>
          </Space>
        }
      >
        <Form layout="vertical" requiredMark={false}>
          <Form.Item label={t('filter.severity')}>
            <Select
              mode="multiple"
              allowClear
              value={severities}
              onChange={(value) => {
                setSeverities(value)
                setPage(1)
              }}
              options={SEVERITY_OPTIONS.map((item) => ({ value: item.value, label: item.label }))}
              placeholder={t('common.select')}
            />
          </Form.Item>
          <Form.Item label={t('filter.status')}>
            <Select
              mode="multiple"
              allowClear
              value={statuses}
              onChange={(value) => {
                setStatuses(value)
                setPage(1)
              }}
              options={VULN_STATUS_OPTIONS}
              placeholder={t('common.select')}
            />
          </Form.Item>
          <Form.Item label={t('filter.target')}>
            <Input
              value={targets}
              onChange={(event) => setTargets(event.target.value)}
              onBlur={() => setPage(1)}
              placeholder={t('common.searchPlaceholder')}
            />
          </Form.Item>
          <Form.Item label={t('filter.cve')}>
            <Input
              value={cve}
              onChange={(event) => setCve(event.target.value)}
              onBlur={() => setPage(1)}
              placeholder={t('common.searchPlaceholder')}
            />
          </Form.Item>
          <Form.Item label={t('filter.tag')}>
            <Input
              value={tag}
              onChange={(event) => setTag(event.target.value)}
              onBlur={() => setPage(1)}
              placeholder={t('common.searchPlaceholder')}
            />
          </Form.Item>
          <Form.Item label={t('filter.dateRange')}>
            <DatePicker.RangePicker
              value={dateRange as any}
              onChange={(value) => {
                setDateRange(value as any)
                setPage(1)
              }}
              style={{ width: '100%' }}
              format="YYYY-MM-DD"
              placeholder={[t('common.created'), t('common.created')]}
            />
          </Form.Item>
        </Form>
      </Drawer>

      <Modal
        title="人工补录漏洞"
        open={createOpen}
        width={600}
        onCancel={() => setCreateOpen(false)}
        onOk={() => createForm.submit()}
        confirmLoading={createVulnMutation.isPending}
        okText={t('common.save')}
        cancelText={t('common.cancel')}
      >
        <Form form={createForm} layout="vertical" requiredMark={false} onFinish={(v) => createVulnMutation.mutate(v)}>
          <Form.Item label="套用漏洞模板（可选）">
            <Select
              allowClear
              showSearch
              optionFilterProp="label"
              loading={templatesPickerQuery.isLoading}
              placeholder={t('common.select')}
              onChange={(tplId: number | undefined) => {
                const tpl = templatesPickerQuery.data?.rows.find((item) => item.id === tplId)
                if (!tpl) return
                createForm.setFieldsValue({
                  name: tpl.name,
                  description: tpl.description,
                  resolution: tpl.resolution,
                  severity: severityToDbValue(tpl.exploitation),
                })
              }}
              options={(templatesPickerQuery.data?.rows ?? []).map((tpl) => ({
                value: tpl.id,
                label: tpl.name,
              }))}
            />
          </Form.Item>
          <Form.Item label="漏洞类型" name="type" rules={[{ required: true, message: t('validation.required') }]}>
            <Select
              options={[
                { value: 'Vulnerability', label: '主机 / 基线漏洞（Vulnerability）' },
                { value: 'VulnerabilityWeb', label: '网站漏洞（VulnerabilityWeb）' },
              ]}
            />
          </Form.Item>
          <Form.Item label="所属主机" name="host_id" rules={[{ required: true, message: t('validation.required') }]}>
            <Select
              showSearch
              optionFilterProp="label"
              loading={hostsPickerQuery.isLoading}
              onChange={() => createForm.setFieldValue('service_id', undefined)}
              options={(hostsPickerQuery.data?.rows ?? []).map((h) => ({
                value: h.id,
                label: `${h.ip}${h.business_unit ? ` (${h.business_unit})` : ''}`,
              }))}
            />
          </Form.Item>
          <Form.Item label="所属服务（网站漏洞通常关联服务）" name="service_id">
            <Select
              allowClear
              showSearch
              optionFilterProp="label"
              loading={servicesPickerQuery.isLoading}
              disabled={!createHostId}
              options={(servicesPickerQuery.data?.rows ?? []).map((s) => ({
                value: s.id,
                label: `${s.name || 'service'}:${s.port}/${s.protocol}`,
              }))}
            />
          </Form.Item>
          <Form.Item label="漏洞名称" name="name" rules={[{ required: true, message: t('validation.required') }]}>
            <Input />
          </Form.Item>
          <Space style={{ width: '100%' }} size={12}>
            <Form.Item label="严重等级" name="severity" rules={[{ required: true, message: t('validation.required') }]} style={{ width: 200 }}>
              <Select options={SEVERITY_OPTIONS.map((o) => ({ value: o.value, label: o.label }))} />
            </Form.Item>
            <Form.Item label="状态" name="status" style={{ width: 200 }}>
              <Select options={VULN_STATUS_OPTIONS} />
            </Form.Item>
          </Space>
          {createType === 'VulnerabilityWeb' ? (
            <Space style={{ width: '100%' }} size={12} wrap>
              <Form.Item label="站点" name="website" style={{ width: 220 }}>
                <Input placeholder="https://example.internal" />
              </Form.Item>
              <Form.Item label="路径" name="path" style={{ width: 220 }}>
                <Input placeholder="/api/v1/login" />
              </Form.Item>
              <Form.Item label="方法" name="method" style={{ width: 100 }}>
                <Input placeholder="GET" />
              </Form.Item>
            </Space>
          ) : null}
          <Form.Item label="标签（逗号分隔，基线结果可填 baseline）" name="tags_text">
            <Input placeholder="例如：baseline, cis" />
          </Form.Item>
          <Form.Item label="CVE 编号（逗号分隔）" name="cve_text">
            <Input placeholder="例如：CVE-2024-1234" />
          </Form.Item>
          <Form.Item label="漏洞描述" name="description">
            <Input.TextArea rows={3} />
          </Form.Item>
          <Form.Item label="修复建议" name="resolution">
            <Input.TextArea rows={3} />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}
