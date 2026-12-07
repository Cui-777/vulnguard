import { useParams } from 'react-router-dom'
import { useWorkspace } from '../workspace/WorkspaceContext'

/** 从路由参数读取当前工作区名称，并同步到全局工作区上下文。 */
export function useWorkspaceParam() {
  const params = useParams()
  const { current, select, isReadonly } = useWorkspace()
  const name = params.ws ?? current?.name ?? ''

  if (params.ws && current && current.name !== params.ws) {
    select(params.ws)
  }

  return { workspaceName: name, isReadonly }
}
