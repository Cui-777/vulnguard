import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { App } from 'antd'
import { searchFilterApi } from '../api/endpoints'
import type { FilterQuery, SearchFilter } from '../api/types'
import { t } from '../i18n/zhCN'

/**
 * 「保存的筛选」：把当前筛选条件持久化到后端 /_api/v3/searchfilter，
 * 便于在多次会话之间复用同一组条件。
 */
export function useSavedFilters() {
  const { message } = App.useApp()
  const queryClient = useQueryClient()

  const query = useQuery({
    queryKey: ['searchfilter'],
    queryFn: () => searchFilterApi.list(),
  })

  const createMutation = useMutation({
    mutationFn: (payload: { name: string; json_query: string; user_query?: string }) =>
      searchFilterApi.create(payload),
    onSuccess: () => {
      message.success(t('filter.saveSuccess'))
      queryClient.invalidateQueries({ queryKey: ['searchfilter'] })
    },
    onError: (error: Error) => message.error(error.message),
  })

  const deleteMutation = useMutation({
    mutationFn: (id: number) => searchFilterApi.remove(id),
    onSuccess: () => {
      message.success(t('filter.deleteSuccess'))
      queryClient.invalidateQueries({ queryKey: ['searchfilter'] })
    },
    onError: (error: Error) => message.error(error.message),
  })

  return {
    list: query.data?.rows ?? ([] as SearchFilter[]),
    save: (name: string, filterQuery: FilterQuery) =>
      createMutation.mutate({
        name,
        json_query: JSON.stringify(filterQuery),
        user_query: JSON.stringify(filterQuery.filters ?? []),
      }),
    remove: (id: number) => deleteMutation.mutate(id),
    apply: (item: SearchFilter) => {
      try {
        return JSON.parse(item.json_query) as FilterQuery
      } catch {
        return null
      }
    },
  }
}
