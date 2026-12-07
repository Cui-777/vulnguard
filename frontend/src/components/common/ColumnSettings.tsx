import { useEffect, useMemo, useState } from 'react'
import { Button, Checkbox, Modal, Space } from 'antd'
import { SettingOutlined } from '@ant-design/icons'
import { t } from '../../i18n/zhCN'

export interface ColumnDef<T> {
  key: string
  title: string
  /** 默认是否显示 */
  defaultVisible?: boolean
  render?: (record: T) => React.ReactNode
  /** 排序所依据的服务端字段名；设置后该列可点击表头排序 */
  sortField?: string
}

interface Props<T> {
  storageKey: string
  columns: ColumnDef<T>[]
  visible: string[]
  onChange: (visible: string[]) => void
}

/** 列设置弹窗：勾选结果持久化到 localStorage。 */
export default function ColumnSettings<T>({ storageKey, columns, visible, onChange }: Props<T>) {
  const [open, setOpen] = useState(false)
  const [draft, setDraft] = useState<string[]>(visible)

  useEffect(() => {
    setDraft(visible)
  }, [visible])

  const selectable = useMemo(() => columns.filter((column) => column.defaultVisible !== false), [columns])

  const reset = () => {
    const defaults = selectable.map((column) => column.key)
    localStorage.setItem(storageKey, JSON.stringify(defaults))
    onChange(defaults)
    setDraft(defaults)
  }

  return (
    <>
      <Button
        icon={<SettingOutlined />}
        onClick={() => setOpen(true)}
        aria-label={t('a11y.columnSettings')}
      >
        {t('columns.title')}
      </Button>
      <Modal
        title={t('columns.title')}
        open={open}
        onCancel={() => setOpen(false)}
        onOk={() => {
          localStorage.setItem(storageKey, JSON.stringify(draft))
          onChange(draft)
          setOpen(false)
        }}
        okText={t('common.ok')}
        cancelText={t('common.cancel')}
        footer={[
          <Button key="reset" onClick={reset}>
            {t('columns.reset')}
          </Button>,
          <Button key="cancel" onClick={() => setOpen(false)}>
            {t('common.cancel')}
          </Button>,
          <Button
            key="ok"
            type="primary"
            onClick={() => {
              localStorage.setItem(storageKey, JSON.stringify(draft))
              onChange(draft)
              setOpen(false)
            }}
          >
            {t('common.ok')}
          </Button>,
        ]}
      >
        <Space direction="vertical" style={{ width: '100%' }}>
          <Checkbox.Group
            value={draft}
            onChange={(values) => setDraft(values as string[])}
            style={{ display: 'flex', flexDirection: 'column', gap: 8 }}
          >
            {selectable.map((column) => (
              <Checkbox key={column.key} value={column.key}>
                {column.title}
              </Checkbox>
            ))}
          </Checkbox.Group>
        </Space>
      </Modal>
    </>
  )
}

/** 从 localStorage 读取列可见性，缺省时使用 columns 的默认值。 */
export function useColumnVisibility<T>(storageKey: string, columns: ColumnDef<T>[]) {
  const defaults = useMemo(
    () => columns.filter((column) => column.defaultVisible !== false).map((column) => column.key),
    [columns],
  )
  const [visible, setVisible] = useState<string[]>(() => {
    try {
      const stored = localStorage.getItem(storageKey)
      if (!stored) return defaults
      const parsed = JSON.parse(stored)
      return Array.isArray(parsed) && parsed.length > 0 ? parsed : defaults
    } catch {
      return defaults
    }
  })

  return { visible, setVisible }
}
