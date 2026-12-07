import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Card, Input, Space, Table } from 'antd'
import { Link } from 'react-router-dom'
import { serviceApi } from '../api/endpoints'
import type { FilterCondition, FilterQuery, Service } from '../api/types'
import { useWorkspaceParam } from '../hooks/useWorkspaceParam'
import { t } from '../i18n/zhCN'
import { EmptyState, ErrorState, LoadingBlock, PageHeader } from '../components/common/States'
import ColumnSettings, { useColumnVisibility } from '../components/common/ColumnSettings'
import type { ColumnDef } from '../components/common/ColumnSettings'

const PAGE_SIZE = 20

export default function ServicesPage() {
  const { workspaceName } = useWorkspaceParam()
  const [keyword, setKeyword] = useState('')
  const [searchText, setSearchText] = useState('')
  const [page, setPage] = useState(1)

  const columns = useMemo<ColumnDef<Service>[]>(
    () => [
      { key: 'name', title: t('service.col.name'), render: (record) => record.name || '-' },
      { key: 'port', title: t('service.col.port'), render: (record) => record.port },
      { key: 'protocol', title: t('service.col.protocol'), render: (record) => record.protocol || '-' },
      { key: 'version', title: t('service.col.version'), render: (record) => record.version || '-' },
      {
        key: 'host',
        title: t('service.col.host'),
        render: (record) =>
          record.parent ? (
            <Link to={`/workspaces/${workspaceName}/hosts/${record.parent}`}>
              {record.parent_name ?? record.parent}
            </Link>
          ) : (
            '-'
          ),
      },
      {
        key: 'vulns',
        title: t('host.col.vulns'),
        render: (record) => record.vulns ?? 0,
      },
      {
        key: 'description',
        title: t('service.col.description'),
        render: (record) => (
          <span className="vg-truncate" style={{ display: 'inline-block', maxWidth: 260 }} title={record.description}>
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

  const { visible, setVisible } = useColumnVisibility<Service>('vulnguard.service.columns', columns)

  const filterQuery = useMemo<FilterQuery>(
    () => ({
      filters: searchText
        ? ([{ name: 'name', op: 'ilike', val: `%${searchText}%` }] as FilterCondition[])
        : [],
      order_by: [{ field: 'id', direction: 'asc' }],
      limit: PAGE_SIZE,
      offset: (page - 1) * PAGE_SIZE,
    }),
    [searchText, page],
  )

  const query = useQuery({
    queryKey: ['services', workspaceName, filterQuery],
    queryFn: () => serviceApi.filter(workspaceName, filterQuery),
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
      render: (_: unknown, record: Service) => column.render?.(record),
    }))

  return (
    <div>
      <PageHeader
        title={t('service.list.title')}
        subtitle={t('service.list.subtitle', { count: query.data?.count ?? 0 })}
        extra={
          <Space>
            <Input
              allowClear
              value={keyword}
              placeholder={t('filter.value')}
              style={{ width: 220 }}
              onChange={(event) => setKeyword(event.target.value)}
              onPressEnter={() => {
                setSearchText(keyword.trim())
                setPage(1)
              }}
              aria-label={t('common.search')}
            />
            <ColumnSettings
              storageKey="vulnguard.service.columns"
              columns={columns}
              visible={visible}
              onChange={setVisible}
            />
          </Space>
        }
      />

      <Card>
        <Table
          rowKey="id"
          columns={visibleColumns}
          dataSource={query.data?.rows ?? []}
          loading={query.isFetching}
          scroll={{ x: 'max-content' }}
          locale={{ emptyText: <EmptyState title={t('empty.services')} /> }}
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
    </div>
  )
}
