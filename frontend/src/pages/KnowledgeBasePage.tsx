import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  Alert,
  Button,
  Card,
  Descriptions,
  Drawer,
  Input,
  Select,
  Space,
  Table,
  Tag,
  Typography,
} from 'antd'
import {
  CloudSyncOutlined,
  LinkOutlined,
  ReloadOutlined,
  SearchOutlined,
} from '@ant-design/icons'
import { ApiError } from '../api/client'
import { kbApi } from '../api/endpoints'
import type {
  KbListItem,
  KbRating,
  KbSeverityLevel,
  KbSource,
  KbSourceRecord,
} from '../api/types'
import { useAuth } from '../auth/AuthContext'
import { useWorkspaceParam } from '../hooks/useWorkspaceParam'
import { t } from '../i18n/zhCN'
import { EmptyState, ErrorState, LoadingBlock, PageHeader } from '../components/common/States'
import NvdSyncDrawer from '../components/kb/NvdSyncDrawer'

const DEFAULT_PAGE_SIZE = 20
const KB_SOURCE_OPTIONS: KbSource[] = ['NVD', 'CNVD', 'CNNVD']

const KB_SEVERITY_OPTIONS: Array<{ value: KbSeverityLevel; label: string; color: string }> = [
  { value: 'critical', label: '严重', color: 'magenta' },
  { value: 'high', label: '高危', color: 'red' },
  { value: 'medium', label: '中危', color: 'orange' },
  { value: 'low', label: '低危', color: 'blue' },
  { value: 'none', label: '无风险', color: 'default' },
  { value: 'unknown', label: '未知', color: 'default' },
]

const SOURCE_COLOR: Record<string, string> = {
  NVD: 'geekblue',
  CNVD: 'purple',
  CNNVD: 'cyan',
}

const SOURCE_DATE_LABELS: Record<string, string> = {
  published: '发布时间',
  modified: '更新时间',
  last_modified: '最后修改',
  open_time: '公开时间',
  submit_time: '收录时间',
  update_time: '更新时间',
  discover_time: '发现时间',
}

interface DetailTarget {
  cve?: string
  source?: string
  source_record_id?: string
  label: string
}

function kbSeverityMeta(level?: string | null): { label: string; color: string } {
  const hit = KB_SEVERITY_OPTIONS.find((item) => item.value === level)
  return hit ?? { label: level || t('kb.unknown'), color: 'default' }
}

function formatDate(value?: string | null): string {
  if (!value) return t('kb.unknown')
  const trimmed = value.trim()
  if (!trimmed) return t('kb.unknown')
  if (/^\d{4}-\d{2}-\d{2}/.test(trimmed)) {
    return trimmed.slice(0, 10)
  }
  return trimmed
}

function isSafeHttpUrl(url?: string | null): boolean {
  if (!url) return false
  return /^https?:\/\//i.test(url.trim())
}

function classifyKbError(error: unknown): {
  kind: 'not_configured' | 'forbidden' | 'unavailable' | 'other'
  message: string
} {
  if (error instanceof ApiError) {
    const payload = error.payload as Record<string, unknown> | undefined
    const code = typeof payload?.code === 'string' ? payload.code : ''
    if (code === 'kb_not_configured') {
      return { kind: 'not_configured', message: error.message }
    }
    if (error.status === 403) {
      return { kind: 'forbidden', message: error.message }
    }
    if (error.status === 503) {
      return { kind: 'unavailable', message: error.message }
    }
    return { kind: 'other', message: error.message }
  }
  return {
    kind: 'other',
    message: error instanceof Error ? error.message : t('common.error'),
  }
}

function renderRatingTag(rating: KbRating, index: number) {
  const meta = kbSeverityMeta(rating.level)
  const sourcePrefix = rating.source ? `${rating.source}` : ''
  const cvssSuffix = rating.cvss_version ? ` CVSS${rating.cvss_version}` : ''
  const scoreSuffix = rating.score !== null && rating.score !== undefined ? ` ${rating.score}` : ''
  const roleSuffix = rating.metric_role && rating.metric_role !== 'Primary' ? ` (${rating.metric_role})` : ''
  const label = `${sourcePrefix}${cvssSuffix}${roleSuffix}：${meta.label}${scoreSuffix}`.replace(/^：/, '')
  return (
    <Tag key={`${rating.source ?? 'src'}-${rating.rating_kind ?? 'kind'}-${rating.assessor}-${index}`} color={meta.color}>
      {label}
    </Tag>
  )
}

function SourceRecordCard({ record }: { record: KbSourceRecord }) {
  const sourceColor = SOURCE_COLOR[record.source] ?? 'default'
  const dateEntries = Object.entries(record.source_dates ?? {})
  const safeLinks = (record.reference_links ?? []).filter((link) => isSafeHttpUrl(link.url))
  const ratingColumns = [
    {
      title: '评级类型',
      dataIndex: 'rating_kind',
      key: 'rating_kind',
      render: (value?: string | null) => value || t('kb.unknown'),
    },
    {
      title: '评估方',
      dataIndex: 'assessor',
      key: 'assessor',
      render: (value?: string | null) => value || t('kb.unknown'),
    },
    {
      title: 'CVSS 版本',
      dataIndex: 'cvss_version',
      key: 'cvss_version',
      render: (value?: string | null) => value || t('kb.unknown'),
    },
    {
      title: '等级',
      dataIndex: 'level',
      key: 'level',
      render: (value: string, row: KbRating) => {
        const meta = kbSeverityMeta(value)
        return (
          <Space size={4}>
            <Tag color={meta.color}>{meta.label}</Tag>
            {row.raw_level && row.raw_level !== value ? (
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                ({row.raw_level})
              </Typography.Text>
            ) : null}
          </Space>
        )
      },
    },
    {
      title: '分数',
      dataIndex: 'score',
      key: 'score',
      render: (value?: number | null) => (value !== null && value !== undefined ? String(value) : t('kb.unknown')),
    },
    {
      title: '向量',
      dataIndex: 'vector',
      key: 'vector',
      render: (value?: string | null) =>
        value ? (
          <Typography.Text code style={{ fontSize: 12, wordBreak: 'break-all' }}>
            {value}
          </Typography.Text>
        ) : (
          t('kb.unknown')
        ),
    },
    {
      title: '参与筛选',
      dataIndex: 'searchable',
      key: 'searchable',
      width: 90,
      render: (value: boolean) => (value ? '是' : '否'),
    },
  ]

  return (
    <Card
      size="small"
      title={
        <Space wrap>
          <Tag color={sourceColor}>{record.source}</Tag>
          <Typography.Text strong>{record.source_record_id}</Typography.Text>
          {record.record_status === 'rejected' ? <Tag color="red">{t('kb.rejectedTag')}</Tag> : null}
        </Space>
      }
      style={{ marginBottom: 16 }}
    >
      <Descriptions column={1} size="small" bordered labelStyle={{ width: 130 }}>
        <Descriptions.Item label="标题">
          {record.title || t('kb.unknown')}
        </Descriptions.Item>

        <Descriptions.Item label="别名">
          {record.aliases?.length ? (
            <Space size={[4, 4]} wrap>
              {record.aliases.map((item, idx) => (
                <Tag key={`${item.kind}-${idx}`}>
                  {item.kind === 'cisa_name' ? 'CISA：' : ''}
                  {item.text}
                </Tag>
              ))}
            </Space>
          ) : (
            t('kb.unknown')
          )}
        </Descriptions.Item>

        <Descriptions.Item label="漏洞描述">
          {record.zh_description ? (
            <Typography.Paragraph style={{ marginBottom: 0, whiteSpace: 'pre-wrap' }}>
              {record.zh_description}
            </Typography.Paragraph>
          ) : record.fallback_description ? (
            <div>
              <Tag style={{ marginBottom: 6 }}>
                无中文描述，展示来源原文（{record.fallback_lang || '原语言'}）
              </Tag>
              <Typography.Paragraph style={{ marginBottom: 0, whiteSpace: 'pre-wrap' }}>
                {record.fallback_description}
              </Typography.Paragraph>
            </div>
          ) : (
            t('kb.unknown')
          )}
        </Descriptions.Item>

        <Descriptions.Item label="时间信息">
          <Space direction="vertical" size={2}>
            <span>发布时间：{formatDate(record.published_at)}</span>
            {dateEntries.length > 0 ? (
              <Space size={[8, 4]} wrap>
                {dateEntries.map(([k, v]) => (
                  <Typography.Text key={k} type="secondary" style={{ fontSize: 12 }}>
                    {SOURCE_DATE_LABELS[k] ?? k}：{formatDate(v)}
                  </Typography.Text>
                ))}
              </Space>
            ) : (
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                来源日期：{t('kb.unknown')}
              </Typography.Text>
            )}
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              入库时间：{formatDate(record.imported_at)}
            </Typography.Text>
          </Space>
        </Descriptions.Item>

        <Descriptions.Item label="受影响产品/版本">
          {record.affected?.has_data ? (
            <Space direction="vertical" size={4} style={{ width: '100%' }}>
              {record.affected.notes?.map((note, idx) => (
                <Typography.Text key={`note-${idx}`} type="secondary">
                  {note}
                </Typography.Text>
              ))}
              {record.affected.products?.length ? (
                <div style={{ maxHeight: 160, overflowY: 'auto' }}>
                  {record.affected.products.map((prod, idx) => (
                    <div key={`prod-${idx}`} style={{ fontSize: 12, wordBreak: 'break-all' }}>
                      {prod}
                    </div>
                  ))}
                </div>
              ) : null}
            </Space>
          ) : (
            t('kb.unknown')
          )}
        </Descriptions.Item>

        <Descriptions.Item label="修复建议">
          {record.remediation ? (
            <Space direction="vertical" size={4} style={{ width: '100%' }}>
              {record.remediation.patch_name ? (
                <div>
                  <Typography.Text strong>补丁名称：</Typography.Text>
                  {record.remediation.patch_name}
                </div>
              ) : null}
              {record.remediation.patch_description ? (
                <Typography.Paragraph style={{ marginBottom: 0, whiteSpace: 'pre-wrap' }}>
                  {record.remediation.patch_description}
                </Typography.Paragraph>
              ) : null}
              {record.remediation.text ? (
                <Typography.Paragraph style={{ marginBottom: 0, whiteSpace: 'pre-wrap' }}>
                  {record.remediation.text}
                </Typography.Paragraph>
              ) : null}
            </Space>
          ) : (
            t('kb.unknown')
          )}
        </Descriptions.Item>

        <Descriptions.Item label="参考链接">
          {safeLinks.length > 0 ? (
            <Space direction="vertical" size={4} style={{ width: '100%' }}>
              {safeLinks.map((link, idx) => (
                <div key={`ref-${idx}`} style={{ wordBreak: 'break-all' }}>
                  <a href={link.url} target="_blank" rel="noopener noreferrer">
                    <LinkOutlined style={{ marginRight: 4 }} />
                    {link.url}
                  </a>
                  {link.source ? (
                    <Typography.Text type="secondary" style={{ marginLeft: 6, fontSize: 12 }}>
                      [{link.source}]
                    </Typography.Text>
                  ) : null}
                  {link.tags?.length ? (
                    <Space size={4} style={{ marginLeft: 6 }} wrap>
                      {link.tags.map((tag, tIdx) => (
                        <Tag key={`tag-${tIdx}`} style={{ fontSize: 11 }}>
                          {tag}
                        </Tag>
                      ))}
                    </Space>
                  ) : null}
                </div>
              ))}
            </Space>
          ) : (
            t('kb.unknown')
          )}
        </Descriptions.Item>
      </Descriptions>

      <div style={{ marginTop: 12 }}>
        <Typography.Text strong style={{ display: 'block', marginBottom: 8 }}>
          来源评级（独立展示，不跨源合并）
        </Typography.Text>
        {record.ratings?.length ? (
          <Table
            rowKey={(_, idx) => `${record.source}-rating-${idx}`}
            size="small"
            columns={ratingColumns}
            dataSource={record.ratings}
            pagination={false}
            scroll={{ x: 'max-content' }}
          />
        ) : (
          <Typography.Text type="secondary">{t('kb.unknown')}</Typography.Text>
        )}
      </div>
    </Card>
  )
}

export default function KnowledgeBasePage() {
  const { workspaceName } = useWorkspaceParam()
  const { session } = useAuth()
  const isGlobalAdmin = Boolean(session?.roles?.includes('admin'))
  const [nvdSyncOpen, setNvdSyncOpen] = useState(false)
  const [keywordInput, setKeywordInput] = useState('')
  const [appliedQuery, setAppliedQuery] = useState('')
  const [severity, setSeverity] = useState<KbSeverityLevel | undefined>(undefined)
  const [source, setSource] = useState<KbSource | undefined>(undefined)
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(DEFAULT_PAGE_SIZE)
  const [detailTarget, setDetailTarget] = useState<DetailTarget | null>(null)

  const listQuery = useQuery({
    queryKey: ['knowledge-base', 'search', workspaceName, appliedQuery, severity, source, page, pageSize],
    queryFn: () =>
      kbApi.search(workspaceName, {
        q: appliedQuery || undefined,
        severity: severity || undefined,
        source,
        page,
        page_size: pageSize,
      }),
    enabled: Boolean(workspaceName),
    retry: false,
  })

  const detailQuery = useQuery({
    queryKey: [
      'knowledge-base',
      'detail',
      workspaceName,
      detailTarget?.cve ?? '',
      detailTarget?.source ?? '',
      detailTarget?.source_record_id ?? '',
    ],
    queryFn: () =>
      kbApi.detail(workspaceName, {
        cve: detailTarget?.cve,
        source: detailTarget?.source,
        source_record_id: detailTarget?.source_record_id,
      }),
    enabled: Boolean(workspaceName && detailTarget),
    retry: false,
  })

  const handleSearch = () => {
    setAppliedQuery(keywordInput.trim())
    setPage(1)
  }

  const handleReset = () => {
    setKeywordInput('')
    setAppliedQuery('')
    setSeverity(undefined)
    setSource(undefined)
    setPage(1)
  }

  const openDetail = (item: KbListItem) => {
    if (item.cve_id) {
      setDetailTarget({ cve: item.cve_id, label: item.cve_id })
    } else {
      setDetailTarget({
        source: item.primary_source,
        source_record_id: item.primary_source_record_id,
        label: `${item.primary_source}:${item.primary_source_record_id}`,
      })
    }
  }

  const listErrorInfo = listQuery.isError ? classifyKbError(listQuery.error) : null
  const detailErrorInfo = detailQuery.isError ? classifyKbError(detailQuery.error) : null

  const columns = [
    {
      title: t('kb.col.identifier'),
      key: 'identifier',
      width: 210,
      render: (_: unknown, record: KbListItem) => {
        const displayId = record.cve_id || `${record.primary_source}:${record.primary_source_record_id}`
        return (
          <Space direction="vertical" size={2}>
            <Button
              type="link"
              style={{ padding: 0, height: 'auto', fontWeight: 500 }}
              onClick={() => openDetail(record)}
            >
              {displayId}
            </Button>
            {!record.cve_id ? (
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                未关联 CVE
              </Typography.Text>
            ) : null}
          </Space>
        )
      },
    },
    {
      title: t('kb.col.name'),
      dataIndex: 'display_name',
      key: 'display_name',
      render: (value: string, record: KbListItem) => {
        const seenTexts = new Set<string>([value])
        const extraAliases = (record.matched_names ?? [])
          .filter((m) => {
            if (!m.original_text || seenTexts.has(m.original_text)) return false
            seenTexts.add(m.original_text)
            return true
          })
          .slice(0, 2)
        return (
          <Space direction="vertical" size={4}>
            <Space size={6} wrap>
              <span>{value || t('kb.unknown')}</span>
              {record.is_rejected ? (
                <Tag color="red">{t('kb.rejectedTag')}</Tag>
              ) : record.has_rejected_record ? (
                <Tag color="gold">含 NVD 撤回记录</Tag>
              ) : null}
            </Space>
            {extraAliases.length > 0 ? (
              <Space size={4} wrap>
                {extraAliases.map((m, idx) => (
                  <Tag key={`${m.source}-${idx}`} style={{ fontSize: 11 }}>
                    命中{m.kind === 'alias' ? '别名' : m.kind === 'cisa_name' ? 'CISA名' : '名称'}：{m.original_text}
                  </Tag>
                ))}
              </Space>
            ) : null}
          </Space>
        )
      },
    },
    {
      title: t('kb.col.sources'),
      dataIndex: 'available_sources',
      key: 'available_sources',
      width: 170,
      render: (sources: string[]) =>
        sources?.length ? (
          <Space size={4} wrap>
            {sources.map((src) => (
              <Tag key={src} color={SOURCE_COLOR[src] ?? 'default'}>
                {src}
              </Tag>
            ))}
          </Space>
        ) : (
          t('kb.unknown')
        ),
    },
    {
      title: t('kb.col.ratings'),
      dataIndex: 'ratings',
      key: 'ratings',
      width: 280,
      render: (ratings: KbRating[]) =>
        ratings?.length ? (
          <Space size={[4, 4]} wrap>
            {ratings.slice(0, 4).map((r, idx) => renderRatingTag(r, idx))}
            {ratings.length > 4 ? (
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                +{ratings.length - 4} 项
              </Typography.Text>
            ) : null}
          </Space>
        ) : (
          <Typography.Text type="secondary">{t('kb.unknown')}</Typography.Text>
        ),
    },
    {
      title: t('kb.col.publishedAt'),
      dataIndex: 'published_at',
      key: 'published_at',
      width: 120,
      render: (value?: string | null) => formatDate(value),
    },
    {
      title: t('common.actions'),
      key: 'actions',
      width: 100,
      render: (_: unknown, record: KbListItem) => (
        <Button type="link" size="small" onClick={() => openDetail(record)}>
          {t('kb.viewDetail')}
        </Button>
      ),
    },
  ]

  const data = listQuery.data
  const items = data?.items ?? []
  const hasKnownTotal = data?.total !== null && data?.total !== undefined

  return (
    <div>
      <PageHeader
        title={t('kb.title')}
        subtitle={t('kb.subtitle')}
        extra={
          <Space>
            {isGlobalAdmin ? (
              <Button icon={<CloudSyncOutlined />} onClick={() => setNvdSyncOpen(true)}>
                {t('kb.nvdSync.entry')}
              </Button>
            ) : null}
            <Button
              icon={<ReloadOutlined />}
              onClick={() => listQuery.refetch()}
              loading={listQuery.isFetching}
            >
              {t('common.refresh')}
            </Button>
          </Space>
        }
      />

      <Card style={{ marginBottom: 16 }}>
        <Space wrap size={12} style={{ width: '100%' }}>
          <Input
            allowClear
            value={keywordInput}
            placeholder={t('kb.searchPlaceholder')}
            style={{ width: 360 }}
            prefix={<SearchOutlined />}
            onChange={(event) => setKeywordInput(event.target.value)}
            onPressEnter={handleSearch}
            aria-label={t('common.search')}
          />
          <Select<KbSource>
            allowClear
            value={source}
            placeholder={t('kb.sourceFilterPlaceholder')}
            aria-label={t('kb.sourceFilterPlaceholder')}
            style={{ width: 140 }}
            options={KB_SOURCE_OPTIONS.map((value) => ({ value, label: value }))}
            onChange={(value) => {
              setSource(value)
              setPage(1)
            }}
          />
          <Select
            allowClear
            value={severity}
            placeholder={t('kb.severityFilterPlaceholder')}
            aria-label={t('kb.severityFilterPlaceholder')}
            style={{ width: 160 }}
            options={KB_SEVERITY_OPTIONS.map((opt) => ({ value: opt.value, label: opt.label }))}
            onChange={(value) => {
              setSeverity(value as KbSeverityLevel | undefined)
              setPage(1)
            }}
          />
          <Button type="primary" icon={<SearchOutlined />} onClick={handleSearch}>
            {t('common.search')}
          </Button>
          <Button onClick={handleReset}>{t('common.reset')}</Button>
        </Space>
      </Card>

      {listQuery.isLoading ? (
        <LoadingBlock />
      ) : listErrorInfo ? (
        listErrorInfo.kind === 'not_configured' ? (
          <Alert
            type="warning"
            showIcon
            message={t('kb.notConfiguredTitle')}
            description={t('kb.notConfiguredDesc')}
          />
        ) : listErrorInfo.kind === 'forbidden' ? (
          <Alert
            type="error"
            showIcon
            message={t('kb.forbiddenTitle')}
            description={listErrorInfo.message}
          />
        ) : (
          <ErrorState
            message={
              listErrorInfo.kind === 'unavailable'
                ? `${t('kb.unavailableTitle')}：${listErrorInfo.message}`
                : listErrorInfo.message
            }
            onRetry={() => listQuery.refetch()}
          />
        )
      ) : (
        <Card>
          <Table
            rowKey="subject_key"
            columns={columns}
            dataSource={items}
            loading={listQuery.isFetching}
            scroll={{ x: 'max-content' }}
            locale={{
              emptyText: <EmptyState title={t('kb.empty')} hint={t('kb.emptyHint')} />,
            }}
            pagination={
              hasKnownTotal
                ? {
                    current: page,
                    pageSize,
                    total: data?.total ?? 0,
                    pageSizeOptions: ['20', '50'],
                    showSizeChanger: true,
                    showTotal: (value) => t('common.total', { count: value }),
                    onChange: (nextPage, nextSize) => {
                      if (nextSize !== pageSize) {
                        setPageSize(nextSize)
                        setPage(1)
                      } else {
                        setPage(nextPage)
                      }
                    },
                  }
                : false
            }
          />

          {!hasKnownTotal && (items.length > 0 || page > 1) ? (
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                marginTop: 16,
              }}
            >
              <Typography.Text type="secondary">
                第 {page} 页（本页 {items.length} 条）
              </Typography.Text>
              <Space>
                <Select
                  size="small"
                  value={pageSize}
                  style={{ width: 100 }}
                  options={[
                    { value: 20, label: '20 条/页' },
                    { value: 50, label: '50 条/页' },
                  ]}
                  onChange={(nextSize) => {
                    setPageSize(nextSize)
                    setPage(1)
                  }}
                />
                <Button disabled={page <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>
                  上一页
                </Button>
                <Button disabled={!data?.has_more} onClick={() => setPage((p) => p + 1)}>
                  下一页
                </Button>
              </Space>
            </div>
          ) : null}
        </Card>
      )}

      <Drawer
        title={detailTarget ? `${t('kb.detailTitle')} — ${detailTarget.label}` : t('kb.detailTitle')}
        open={Boolean(detailTarget)}
        onClose={() => setDetailTarget(null)}
        width={780}
        destroyOnClose
      >
        {detailQuery.isLoading ? (
          <LoadingBlock />
        ) : detailErrorInfo ? (
          detailErrorInfo.kind === 'not_configured' ? (
            <Alert
              type="warning"
              showIcon
              message={t('kb.notConfiguredTitle')}
              description={t('kb.notConfiguredDesc')}
            />
          ) : (
            <ErrorState message={detailErrorInfo.message} onRetry={() => detailQuery.refetch()} />
          )
        ) : detailQuery.data ? (
          <div>
            <Space wrap style={{ marginBottom: 16 }}>
              {detailQuery.data.cve_id ? (
                <Tag color="blue" style={{ fontSize: 13 }}>
                  {detailQuery.data.cve_id}
                </Tag>
              ) : (
                <Tag>未关联 CVE 独立条目</Tag>
              )}
              {detailQuery.data.missing_sources?.length ? (
                <Typography.Text type="secondary">
                  {t('kb.missingSources', { sources: detailQuery.data.missing_sources.join(' / ') })}
                </Typography.Text>
              ) : null}
            </Space>

            {detailQuery.data.has_rejected_record ? (
              <Alert
                type="warning"
                showIcon
                message={t('kb.rejectedWarning')}
                style={{ marginBottom: 16 }}
              />
            ) : null}

            {detailQuery.data.records.map((rec) => (
              <SourceRecordCard key={`${rec.source}-${rec.source_record_id}`} record={rec} />
            ))}
          </div>
        ) : null}
      </Drawer>

      {isGlobalAdmin ? (
        <NvdSyncDrawer
          open={nvdSyncOpen}
          onClose={() => setNvdSyncOpen(false)}
          onSyncUpdated={() => listQuery.refetch()}
        />
      ) : null}
    </div>
  )
}
