import { useEffect } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Alert,
  App,
  Button,
  Card,
  Descriptions,
  Drawer,
  Form,
  Input,
  InputNumber,
  Space,
  Switch,
  Tag,
  Typography,
} from 'antd'
import {
  PlayCircleOutlined,
  ReloadOutlined,
  SaveOutlined,
} from '@ant-design/icons'
import { kbApi } from '../../api/endpoints'
import type { KbNvdSyncConfigInput, KbNvdSyncState, KbNvdSyncStatus } from '../../api/types'
import { useAuth } from '../../auth/AuthContext'
import { t } from '../../i18n/zhCN'
import { ErrorState, LoadingBlock } from '../common/States'

const STATUS_META: Record<KbNvdSyncStatus, { label: string; color: string }> = {
  queued: { label: '排队中', color: 'processing' },
  running: { label: '同步中', color: 'processing' },
  succeeded: { label: '成功', color: 'success' },
  failed: { label: '失败，等待重试', color: 'error' },
  conflicts: { label: '存在冲突（水位未推进）', color: 'warning' },
  interrupted: { label: '已中断，等待重试', color: 'warning' },
}

function formatUtcTimestamp(value?: string | null): string {
  if (!value) return '—'
  const trimmed = value.trim()
  if (!trimmed) return '—'
  return trimmed.replace('T', ' ').replace(/\+00:00$/, ' UTC').replace(/Z$/, ' UTC')
}

function toDateInputValue(value?: string | null): string {
  if (!value) return ''
  const match = /^(\d{4}-\d{2}-\d{2})/.exec(value.trim())
  return match ? match[1] : ''
}

interface NvdSyncDrawerProps {
  open: boolean
  onClose: () => void
  onSyncUpdated?: () => void
}

export default function NvdSyncDrawer({ open, onClose, onSyncUpdated }: NvdSyncDrawerProps) {
  const { session } = useAuth()
  const { message } = App.useApp()
  const queryClient = useQueryClient()
  const [form] = Form.useForm<{
    enabled: boolean
    initial_start: string
    sync_interval_hours: number
  }>()

  const statusQuery = useQuery({
    queryKey: ['knowledge-base', 'nvd-sync'],
    queryFn: () => kbApi.nvdSyncStatus(),
    enabled: open,
    retry: false,
    refetchInterval: (query) => {
      const state = query.state.data as KbNvdSyncState | undefined
      return open && state?.is_running ? 5000 : false
    },
  })

  useEffect(() => {
    if (statusQuery.data) {
      form.setFieldsValue({
        enabled: statusQuery.data.enabled,
        initial_start: toDateInputValue(statusQuery.data.initial_start),
        sync_interval_hours: statusQuery.data.sync_interval_hours || 6,
      })
    }
  }, [statusQuery.data, form])

  const saveMutation = useMutation({
    mutationFn: (values: KbNvdSyncConfigInput) =>
      kbApi.updateNvdSync(values, session?.csrf_token ?? ''),
    onSuccess: (next) => {
      message.success(t('kb.nvdSync.saved'))
      queryClient.setQueryData(['knowledge-base', 'nvd-sync'], next)
      onSyncUpdated?.()
    },
    onError: (error: Error) => message.error(error.message),
  })

  const triggerMutation = useMutation({
    mutationFn: () => kbApi.triggerNvdSync(session?.csrf_token ?? ''),
    onSuccess: (next) => {
      message.success(t('kb.nvdSync.triggered'))
      queryClient.setQueryData(['knowledge-base', 'nvd-sync'], next)
      onSyncUpdated?.()
    },
    onError: (error: Error) => message.error(error.message),
  })

  const state = statusQuery.data
  const statusInfo = state?.last_status ? STATUS_META[state.last_status] : null
  const result = state?.last_result
  const totals = result?.totals
  const hasStats = Boolean(
    totals ||
      result?.inserted_count !== undefined ||
      result?.updated_count !== undefined ||
      result?.duplicate_count !== undefined,
  )

  return (
    <Drawer
      title={t('kb.nvdSync.title')}
      open={open}
      onClose={onClose}
      width={700}
      destroyOnClose
      extra={
        <Space>
          <Button
            icon={<ReloadOutlined />}
            onClick={() => statusQuery.refetch()}
            loading={statusQuery.isFetching}
          >
            {t('common.refresh')}
          </Button>
          <Button
            type="primary"
            icon={<PlayCircleOutlined />}
            loading={triggerMutation.isPending}
            disabled={!state?.initial_start || Boolean(state?.is_running)}
            onClick={() => triggerMutation.mutate()}
          >
            {state?.is_running ? '同步进行中' : '立即手动同步'}
          </Button>
        </Space>
      }
    >
      {statusQuery.isLoading ? (
        <LoadingBlock />
      ) : statusQuery.isError ? (
        <ErrorState
          message={(statusQuery.error as Error).message}
          onRetry={() => statusQuery.refetch()}
        />
      ) : state ? (
        <Space direction="vertical" size={16} style={{ width: '100%' }}>
          <Space wrap>
            <Tag color={state.enabled ? 'green' : 'default'}>
              {state.enabled ? '自动更新已开启' : '自动更新已关闭（默认）'}
            </Tag>
            <Tag color={statusInfo?.color ?? 'default'}>
              当前状态：{statusInfo?.label ?? '尚未运行'}
            </Tag>
            <Tag color={state.api_key_configured ? 'blue' : 'default'}>
              NVD API Key：{state.api_key_configured ? '已配置' : '未配置（匿名限速）'}
            </Tag>
          </Space>

          {state.last_error ? (
            <Alert
              type={state.last_status === 'conflicts' ? 'warning' : 'error'}
              showIcon
              message="最近一次同步提示"
              description={state.last_error}
            />
          ) : null}

          <Card size="small" title="同步配置">
            <Form
              form={form}
              layout="vertical"
              onFinish={(values) => {
                saveMutation.mutate({
                  enabled: Boolean(values.enabled),
                  initial_start: values.initial_start?.trim() || null,
                  sync_interval_hours: Number(values.sync_interval_hours) || 6,
                })
              }}
            >
              <Form.Item
                label="开启定时自动更新"
                name="enabled"
                valuePropName="checked"
                extra="默认关闭。开启后由后台调度器按周期检查并同步 NVD 官方公开 CVE 元数据；关闭后不影响正在执行的单轮任务。"
              >
                <Switch checkedChildren="开启" unCheckedChildren="关闭" />
              </Form.Item>

              <Form.Item
                label="同步起始日期（UTC）"
                name="initial_start"
                extra={
                  state.watermark
                    ? `已推进同步水位至 ${formatUtcTimestamp(state.watermark)}；后续增量将从水位前 15 分钟重叠窗口继续。`
                    : '填写早于当前 UTC 时间前 15 分钟的日期并保存，即可开启自动更新或手动触发。'
                }
              >
                <Input type="date" style={{ maxWidth: 240 }} disabled={Boolean(state.watermark)} />
              </Form.Item>

              <Form.Item
                label="追平后同步间隔（小时）"
                name="sync_interval_hours"
                rules={[{ required: true, message: t('validation.required') }]}
                extra="范围 1 ~ 168 小时，默认每 6 小时检查一次。"
              >
                <InputNumber min={1} max={168} style={{ width: 160 }} />
              </Form.Item>

              <Alert
                type="info"
                showIcon
                message={t('kb.nvdSync.apiKeyHint')}
                style={{ marginBottom: 16 }}
              />

              <Button
                type="primary"
                htmlType="submit"
                icon={<SaveOutlined />}
                loading={saveMutation.isPending}
              >
                保存配置
              </Button>
            </Form>
          </Card>

          <Card size="small" title="运行状态与时间线">
            <Descriptions column={1} size="small" bordered labelStyle={{ width: 170 }}>
              <Descriptions.Item label="本地 NVD 记录数">
                {state.nvd_record_count !== null && state.nvd_record_count !== undefined
                  ? state.nvd_record_count.toLocaleString()
                  : t('kb.unknown')}
              </Descriptions.Item>
              <Descriptions.Item label="同步起始点（UTC）">
                {formatUtcTimestamp(state.initial_start)}
              </Descriptions.Item>
              <Descriptions.Item label="当前同步水位（UTC）">
                {formatUtcTimestamp(state.watermark)}
              </Descriptions.Item>
              <Descriptions.Item label="上次开始运行（UTC）">
                {formatUtcTimestamp(state.last_started_at)}
                {state.last_trigger ? (
                  <Typography.Text type="secondary" style={{ marginLeft: 8 }}>
                    （{state.last_trigger === 'manual' ? '手动触发' : '定时调度'}）
                  </Typography.Text>
                ) : null}
              </Descriptions.Item>
              <Descriptions.Item label="上次运行结束（UTC）">
                {formatUtcTimestamp(state.last_finished_at)}
              </Descriptions.Item>
              <Descriptions.Item label="最近成功时间（UTC）">
                {formatUtcTimestamp(state.last_success_at)}
              </Descriptions.Item>
              <Descriptions.Item label="下次计划运行（UTC）">
                {state.enabled ? formatUtcTimestamp(state.next_run_at) : '自动更新已关闭'}
              </Descriptions.Item>
            </Descriptions>
          </Card>

          <Card size="small" title="最近一轮结果统计">
            {hasStats ? (
              <Descriptions column={2} size="small" bordered labelStyle={{ width: 130 }}>
                <Descriptions.Item label="完成窗口数">
                  {totals?.completed_windows ?? result?.completed_windows ?? 1}
                </Descriptions.Item>
                <Descriptions.Item label="新增 NVD 记录">
                  {totals?.inserted_count ?? result?.inserted_count ?? 0}
                </Descriptions.Item>
                <Descriptions.Item label="更新 NVD 记录">
                  {totals?.updated_count ?? result?.updated_count ?? 0}
                </Descriptions.Item>
                <Descriptions.Item label="重复 / 旧版跳过">
                  {totals?.duplicate_count ?? result?.duplicate_count ?? 0}
                </Descriptions.Item>
                <Descriptions.Item label="时间戳冲突">
                  {totals?.conflict_count ?? result?.conflict_count ?? 0}
                </Descriptions.Item>
                <Descriptions.Item label="最近导入任务 ID">
                  <Typography.Text code style={{ fontSize: 12 }}>
                    {result?.job_id || '—'}
                  </Typography.Text>
                </Descriptions.Item>
              </Descriptions>
            ) : (
              <Typography.Text type="secondary">尚无同步统计结果。</Typography.Text>
            )}
          </Card>
        </Space>
      ) : null}
    </Drawer>
  )
}
