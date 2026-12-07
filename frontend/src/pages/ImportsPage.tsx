import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  App,
  Button,
  Card,
  Form,
  Modal,
  Select,
  Space,
  Table,
  Tag,
  Typography,
  Upload,
} from 'antd'
import { InboxOutlined, UploadOutlined } from '@ant-design/icons'
import { importApi } from '../api/endpoints'
import type { Command } from '../api/types'
import { useWorkspaceParam } from '../hooks/useWorkspaceParam'
import { useAuth } from '../auth/AuthContext'
import { t, IMPORT_SEVERITY_OPTIONS } from '../i18n/zhCN'
import { commandStatus, formatDateTime, formatDuration, importSourceLabel } from '../utils/format'
import { EmptyState, ErrorState, LoadingBlock, PageHeader } from '../components/common/States'

export default function ImportsPage() {
  const { workspaceName, isReadonly } = useWorkspaceParam()
  const { session } = useAuth()
  const canImportReports = session?.is_admin || session?.workspace_roles?.[workspaceName] === 'admin'
  const { message } = App.useApp()
  const queryClient = useQueryClient()
  const [uploadOpen, setUploadOpen] = useState(false)
  const [file, setFile] = useState<File | null>(null)
  const [options, setOptions] = useState<{ ignoreInfo?: boolean; minSeverity?: string; maxSeverity?: string }>({})

  const commandsQuery = useQuery({
    queryKey: ['commands', workspaceName],
    queryFn: () => importApi.commands(workspaceName),
    enabled: Boolean(workspaceName),
    // 导入期间需要持续刷新状态
    refetchInterval: (query) => {
      const rows = query.state.data?.rows ?? []
      const running = rows.some((row: Command) => commandStatus(row).label === t('command.status.running'))
      return running ? 3000 : false
    },
  })

  const uploadMutation = useMutation({
    mutationFn: (payload: File) =>
      importApi.uploadReport(workspaceName, payload, session?.csrf_token ?? '', options),
    onSuccess: (result) => {
      message.success(`${t('import.uploadSuccess')}（命令 #${result.command_id}）`)
      setUploadOpen(false)
      setFile(null)
      setOptions({})
      queryClient.invalidateQueries({ queryKey: ['commands', workspaceName] })
      queryClient.invalidateQueries({ queryKey: ['vulns', workspaceName] })
      queryClient.invalidateQueries({ queryKey: ['hosts', workspaceName] })
    },
    onError: (error: Error) => {
      message.error(`${t('import.uploadFailed')}：${error.message}`)
    },
  })

  if (commandsQuery.isLoading) return <LoadingBlock />
  if (commandsQuery.isError) {
    return <ErrorState message={(commandsQuery.error as Error).message} onRetry={() => commandsQuery.refetch()} />
  }

  const rows = commandsQuery.data?.rows ?? []
  const running = rows.some((row) => commandStatus(row).label === t('command.status.running'))

  const columns = [
    { title: '#', dataIndex: 'id', key: 'id', width: 70 },
    { title: t('import.col.tool'), dataIndex: 'tool', key: 'tool', render: (value: string) => value || '-' },
    {
      title: t('import.col.source'),
      dataIndex: 'import_source',
      key: 'import_source',
      render: (value: string) => importSourceLabel(value),
    },
    {
      title: t('import.col.status'),
      key: 'status',
      width: 120,
      render: (_: unknown, record: Command) => {
        const status = commandStatus(record)
        return <Tag color={status.color}>{status.label}</Tag>
      },
    },
    {
      title: t('import.col.startedAt'),
      dataIndex: 'itime',
      key: 'itime',
      width: 190,
      render: (value: number) => formatDateTime(value),
    },
    {
      title: t('import.col.duration'),
      dataIndex: 'duration',
      key: 'duration',
      width: 110,
      render: (value: number | string) => formatDuration(value),
    },
    {
      title: t('import.col.file'),
      dataIndex: 'params',
      key: 'params',
      render: (value: string) => (
        <span className="vg-truncate" style={{ display: 'inline-block', maxWidth: 320 }} title={value}>
          {value || '-'}
        </span>
      ),
    },
    {
      title: t('import.col.user'),
      dataIndex: 'user',
      key: 'user',
      width: 120,
      render: (value: string) => value || '-',
    },
  ]

  return (
    <div>
      <PageHeader
        title={t('import.title')}
        subtitle={t('import.subtitle', { count: rows.length })}
        extra={
          <Space>
            <Button onClick={() => commandsQuery.refetch()}>{t('common.refresh')}</Button>
            {canImportReports ? (
              <Button
                type="primary"
                icon={<UploadOutlined />}
                disabled={isReadonly}
                onClick={() => setUploadOpen(true)}
              >
                {t('import.uploadTitle')}
              </Button>
            ) : null}
          </Space>
        }
      />

      {running ? (
        <Card size="small" style={{ marginBottom: 16 }}>
          <Typography.Text type="secondary">{t('import.running')}</Typography.Text>
        </Card>
      ) : null}

      <Card>
        <Table
          rowKey="id"
          columns={columns}
          dataSource={rows}
          loading={commandsQuery.isFetching}
          scroll={{ x: 'max-content' }}
          locale={{ emptyText: <EmptyState title={t('empty.imports')} hint={t('import.uploadHint')} /> }}
          pagination={{ pageSize: 20, showSizeChanger: false, showTotal: (value) => t('common.total', { count: value }) }}
        />
      </Card>

      <Modal
        title={t('import.uploadTitle')}
        open={uploadOpen}
        onCancel={() => setUploadOpen(false)}
        okText={t('common.upload')}
        cancelText={t('common.cancel')}
        okButtonProps={{ disabled: !file }}
        confirmLoading={uploadMutation.isPending}
        onOk={() => file && uploadMutation.mutate(file)}
        destroyOnClose
      >
        <Typography.Paragraph type="secondary">{t('import.uploadHint')}</Typography.Paragraph>
        <Upload.Dragger
          accept=".xml,.json,.csv,.txt"
          maxCount={1}
          beforeUpload={(selected) => {
            setFile(selected as File)
            return false
          }}
          onRemove={() => {
            setFile(null)
          }}
          fileList={file ? [{ uid: '1', name: file.name, status: 'done' }] : []}
        >
          <p className="ant-upload-drag-icon">
            <InboxOutlined />
          </p>
          <p className="ant-upload-text">{t('import.dropzone')}</p>
        </Upload.Dragger>

        <Form layout="vertical" style={{ marginTop: 16 }} requiredMark={false}>
          <Form.Item label={t('import.ignoreInfo')}>
            <Select
              allowClear
              placeholder={t('common.select')}
              onChange={(value) => setOptions((prev) => ({ ...prev, ignoreInfo: value }))}
              options={[
                { value: true, label: t('common.yes') },
                { value: false, label: t('common.no') },
              ]}
            />
          </Form.Item>
          <Form.Item label={t('import.minSeverity')}>
            <Select
              allowClear
              placeholder={t('common.select')}
              onChange={(value) => setOptions((prev) => ({ ...prev, minSeverity: value }))}
              options={IMPORT_SEVERITY_OPTIONS}
            />
          </Form.Item>
          <Form.Item label={t('import.maxSeverity')}>
            <Select
              allowClear
              placeholder={t('common.select')}
              onChange={(value) => setOptions((prev) => ({ ...prev, maxSeverity: value }))}
              options={IMPORT_SEVERITY_OPTIONS}
            />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}
