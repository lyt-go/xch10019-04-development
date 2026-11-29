import { request } from './client'
import { moduleMeta } from '@/data/modules'
import type { ActionResult, EntryRow, OverviewResult, PageResult, RecomputeResult } from '@/data/types'

export { moduleMeta }

export async function listEntries(
  key: string,
  filters: Record<string, string> = {},
): Promise<PageResult> {
  const query = new URLSearchParams(filters)
  query.set('size', '200')
  const items: EntryRow[] = []
  for (let page = 1; ; page++) {
    query.set('page', String(page))
    const response = await request(`/api/${key}?${query}`)
    if (!response.ok) throw new Error('业务数据读取失败')
    const result: PageResult = await response.json()
    items.push(...result.items)
    if (!result.items.length || items.length >= result.total) {
      return { ...result, items, total: items.length }
    }
  }
}

export async function createEntry(
  key: string,
  values: Record<string, string>,
): Promise<ActionResult> {
  const response = await request(`/api/${key}`, {
    method: 'POST',
    body: JSON.stringify({ values }),
  })
  return await response.json()
}

export async function runAction(
  key: string,
  id: number,
  action: string,
): Promise<ActionResult> {
  const response = await request(`/api/${key}/${id}/actions`, {
    method: 'POST',
    body: JSON.stringify({ action }),
  })
  return await response.json()
}

export async function downloadEntries(
  key: string,
  filters: Record<string, string> = {},
): Promise<void> {
  const query = new URLSearchParams(filters).toString()
  const response = await request(`/api/${key}/export?${query}`)
  if (!response.ok) throw new Error('业务数据导出失败')
  const url = URL.createObjectURL(await response.blob())
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = `${key}.csv`
  document.body.appendChild(anchor)
  anchor.click()
  document.body.removeChild(anchor)
  URL.revokeObjectURL(url)
}

export async function loadOverview(): Promise<OverviewResult> {
  const response = await request('/api/overview')
  if (!response.ok) throw new Error('运营概览读取失败')
  return await response.json()
}

// ---------- 威胁评估签发流程 ----------

export type SubmitIssuanceInput = {
  habitat_survey_id?: number | null
  region?: string
  intensity?: number | string | null
  basis_date?: string
}

export async function submitIssuance(id: number, input: SubmitIssuanceInput): Promise<ActionResult> {
  const response = await request(`/api/threat_assessment/${id}/submit-issuance`, {
    method: 'POST',
    body: JSON.stringify(input),
  })
  return await response.json()
}

export async function issueAssessment(id: number): Promise<ActionResult> {
  const response = await request(`/api/threat_assessment/${id}/issue`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  return await response.json()
}

export async function reissueAssessment(id: number): Promise<ActionResult> {
  const response = await request(`/api/threat_assessment/${id}/reissue`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  return await response.json()
}

export async function recomputeAssessment(id: number): Promise<RecomputeResult> {
  const response = await request(`/api/threat_assessment/${id}/recompute`)
  if (!response.ok) throw new Error('等级复算请求失败')
  return await response.json()
}
