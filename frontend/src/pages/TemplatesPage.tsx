import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { App, Button, Card, Form, Input, Modal, Popconfirm, Select, Space, Table, Tag, Tooltip, Upload } from 'antd'
import { DeleteOutlined, EditOutlined, InboxOutlined, PlusOutlined } from '@ant-design/icons'
import { templateApi } from '../api/endpoints'
import type { VulnerabilityTemplateWrite } from '../api/endpoints'
import type { VulnerabilityTemplate } from '../api/types'
import { useAuth } from '../auth/AuthContext'
import { t, severityLabel } from '../i18n/zhCN'
import { EmptyState, ErrorState, LoadingBlock, PageHeader } from '../components/common/States'

/** 模板的严重等级字段名为 exploitation，写接口接受缩写值。 */
const SEVERITY_OPTIONS = ['critical', 'high', 'med', 'low', 'info', 'unclassified'].map((value) => ({
  value,
  label: severityLabel(value),
}))

export default function TemplatesPage() {
  const { session } = useAuth()
  const { message } = App.useApp()
  const queryClient = useQueryClient()
  const [open, setOpen] = useState(false)
  const [editing, setEditing] = useState<VulnerabilityTemplate | null>(null)
  const [form] = Form.useForm()

  const query = useQuery({
    queryKey: ['templates', 'list'],
    queryFn: () => templateApi.list(1, 200),
  })

  const uploadMutation = useMutation({
    mutationFn: (file: File) => templateApi.bulkCreate(file, session?.csrf_token ?? ''),
    onSuccess: () => {
      message.success(t('kb.importSuccess'))
      queryClient.invalidateQueries({ queryKey: ['templates'] })
    },
    onError: (error: Error) => message.error(`${t('kb.importFailed')}：${error.message}`),
  })

  const createMutation = useMutation({
    mutationFn: (values: VulnerabilityTemplateWrite) => templateApi.create(values),
    onSuccess: () => {
      message.success(t('template.created'))
      setOpen(false)
      form.resetFields()
      queryClient.invalidateQueries({ queryKey: ['templates'] })
    },
    onError: (error: Error) => message.error(error.message),
  })

  const updateMutation = useMutation({
    mutationFn: (values: Partial<VulnerabilityTemplateWrite>) =>
      templateApi.update(editing!.id, values),
    onSuccess: () => {
      message.success(t('template.updated'))
      setOpen(false)
      setEditing(null)
      form.resetFields()
      queryClient.invalidateQueries({ queryKey: ['templates'] })
    },
    onError: (error: Error) => message.error(error.message),
  })

  const deleteMutation = useMutation({
    mutationFn: (id: number) => templateApi.remove(id),
    onSuccess: () => {
      message.success(t('template.deleted'))
      queryClient.invalidateQueries({ queryKey: ['templates'] })
    },
    onError: (error: Error) => message.error(error.message),
  })

  if (query.isLoading) return <LoadingBlock />
  if (query.isError) {
    return <ErrorState message={(query.error as Error).message} onRetry={() => query.refetch()} />
  }

  const columns = [
    {
      title: t('template.col.name'),
      dataIndex: 'name',
      key: 'name',
      render: (value: string) => value || '-',
    },
    {
      title: t('template.col.severity'),
      dataIndex: 'exploitation',
      key: 'exploitation',
      width: 110,
      render: (value: string) => severityLabel(value),
    },
    {
      title: t('template.col.cve'),
      dataIndex: 'cve',
      key: 'cve',
      render: (value: string[]) =>
        value?.length ? value.map((item) => <Tag key={item}>{item}</Tag>) : '-',
    },
    {
      title: t('template.col.description'),
      dataIndex: 'description',
      key: 'description',
      render: (value: string) => (
        <span className="vg-truncate" style={{ display: 'inline-block', maxWidth: 320 }} title={value}>
          {value || '-'}
        </span>
      ),
    },
    {
      title: t('template.col.remediation'),
      dataIndex: 'resolution',
      key: 'resolution',
      render: (value: string) => (
        <span className="vg-truncate" style={{ display: 'inline-block', maxWidth: 320 }} title={value}>
          {value || '-'}
        </span>
      ),
    },
    {
      title: t('common.actions'),
      key: 'actions',
      width: 120,
      render: (_: unknown, record: VulnerabilityTemplate) => (
        <Space size={4}>
          <Button
            type="text"
            icon={<EditOutlined />}
            aria-label={t('common.edit')}
            onClick={() => {
              setEditing(record)
              setOpen(true)
              form.setFieldsValue({
                name: record.name,
                description: record.description,
                resolution: record.resolution,
                exploitation: record.exploitation,
                cve: record.cve,
              })
            }}
          />
          <Popconfirm
            title={t('template.deleteConfirm', { name: record.name })}
            okText={t('common.ok')}
            cancelText={t('common.cancel')}
            onConfirm={() => deleteMutation.mutate(record.id)}
          >
            <Button type="text" danger icon={<DeleteOutlined />} aria-label={t('common.delete')} />
          </Popconfirm>
        </Space>
      ),
    },
  ]

  return (
    <div>
      <PageHeader
        title={t('template.title')}
        subtitle={t('template.subtitle', { count: query.data?.count ?? 0 })}
        extra={
          <Space>
            <Tooltip title={t('template.uploadHint')}>
              <Upload
                accept=".csv"
                showUploadList={false}
                beforeUpload={(file) => {
                  uploadMutation.mutate(file as File)
                  return false
                }}
              >
                <Button icon={<InboxOutlined />} loading={uploadMutation.isPending}>
                  {t('template.uploadCsv')}
                </Button>
              </Upload>
            </Tooltip>
            <Button
              type="primary"
              icon={<PlusOutlined />}
              onClick={() => {
                setEditing(null)
                setOpen(true)
              }}
            >
              {t('template.createTitle')}
            </Button>
          </Space>
        }
      />

      <Card>
        <Table
          rowKey="id"
          columns={columns}
          dataSource={query.data?.rows ?? []}
          loading={query.isFetching}
          scroll={{ x: 'max-content' }}
          locale={{ emptyText: <EmptyState title={t('template.empty')} /> }}
          pagination={{ pageSize: 20, showSizeChanger: false, showTotal: (value) => t('common.total', { count: value }) }}
        />
      </Card>

      <Modal
        title={editing ? t('template.editTitle') : t('template.createTitle')}
        open={open}
        onCancel={() => {
          setOpen(false)
          setEditing(null)
        }}
        okText={t('common.ok')}
        cancelText={t('common.cancel')}
        confirmLoading={createMutation.isPending || updateMutation.isPending}
        onOk={() => form.submit()}
        destroyOnClose
      >
        <Form
          form={form}
          layout="vertical"
          requiredMark={false}
          onFinish={(values) =>
            editing ? updateMutation.mutate(values) : createMutation.mutate(values)
          }
        >
          <Form.Item
            label={t('template.col.name')}
            name="name"
            rules={[{ required: true, message: t('validation.required') }]}
          >
            <Input />
          </Form.Item>
          <Form.Item
            label={t('template.col.severity')}
            name="exploitation"
            rules={[{ required: true, message: t('validation.required') }]}
          >
            <Select options={SEVERITY_OPTIONS} />
          </Form.Item>
          <Form.Item label={t('template.col.description')} name="description">
            <Input.TextArea rows={4} />
          </Form.Item>
          <Form.Item label={t('template.col.remediation')} name="resolution">
            <Input.TextArea rows={3} />
          </Form.Item>
          <Form.Item label={t('template.col.cve')} name="cve">
            <Select mode="tags" tokenSeparators={[',', ' ']} placeholder={t('template.cvePlaceholder')} />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}
