/** 工作台的记录、分页结果与操作回执。 */

export type EntryRow = {
  id: number
  status: string
  pending: boolean
  abnormal: boolean
  [field: string]: string | number | boolean
}

export type ModuleMeta = {
  key: string
  name: string
  entity: string
  desc: string
  fields: string[]
  statuses: string[]
  actions: string[]
  actionTargets: Record<string, string>
  hold?: { action: string; source: string; match_field: string; source_status: string; message: string } | null
  metrics: string[]
}

export type PageResult = {
  items: EntryRow[]
  total: number
  page: number
  size: number
}

export type ActionResult = {
  ok: boolean
  message: string
  entry?: EntryRow
  detail?: Record<string, EntryRow | null>
}

export type RecomputeResult = {
  ok: boolean
  message?: string
  result?: {
    评估报告ID: number
    观测强度: number
    干扰阈值: number
    复算等级: string
    原等级: string
    一致: boolean
    规则凭据编号: string
    判定依据: string
    报告威胁程度?: string
    威胁程度?: string
    严重度与规则版本一致?: boolean
    有无判定单?: boolean
    说明?: string
  }
}

export type OverviewResult = {
  cards: { label: string; value: number }[]
  modules: { name: string; created: number; pending: number; abnormal: number }[]
}
