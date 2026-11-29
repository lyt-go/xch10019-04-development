<template>
  <section class="page" :data-module="meta.key">
    <header class="page-head">
      <div>
        <h2>{{ meta.name }}</h2>
        <p class="page-desc">{{ meta.desc }}</p>
      </div>
      <div class="page-actions">
        <button class="btn primary" data-testid="open-create" type="button" @click="openCreate">
          登记{{ meta.entity }}
        </button>
        <button class="btn" data-testid="export" type="button" @click="exportRows">
          导出{{ meta.name }}清单
        </button>
      </div>
    </header>

    <div class="stat-row">
      <article v-for="item in stats" :key="item.label" class="stat-card">
        <span class="stat-label">{{ item.label }}</span>
        <strong class="stat-value">{{ item.value }}</strong>
      </article>
    </div>

    <p class="status-legend">
      <span v-for="item in statusSummary" :key="item.status" class="legend-item">
        {{ item.status }}：{{ item.count }}
      </span>
    </p>

    <div v-if="isThreat" class="workflow-banner" data-testid="issuance-banner">
      <strong>威胁评估签发流程</strong>
      <span>① 评估中 → 提交签发请求（按栖息地调查区域与调查日期生成干扰判定单，冻结规则凭据）</span>
      <span>② 签发中 → 签发处理（规则切换校验，通过后生成下一班巡护交接）</span>
      <span>③ 需重签 → 回到评估重签；已签发 → 可复算同一干扰等级</span>
    </div>

    <form class="filter-bar" @submit.prevent="reload">
      <label v-for="field in filterFields" :key="field" class="filter-item">
        <span>{{ field }}</span>
        <input v-model="filters[field]" :data-testid="`filter-${field}`" :placeholder="`按${field}检索`" />
      </label>
      <button class="btn" data-testid="query" type="submit">查询</button>
      <button class="btn ghost" data-testid="reset" type="button" @click="resetFilters">重置条件</button>
    </form>

    <div class="table-scroll"><table class="data-table">
      <thead>
        <tr>
          <th v-for="column in meta.fields" :key="column">{{ column }}</th>
          <th>当前状态</th>
          <th>可执行动作</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="row in rows" :key="String(row.id)" :data-testid="`row-${row.id}`" :data-status="String(row.status)">
          <td v-for="column in meta.fields" :key="column">{{ row[column] ?? '—' }}</td>
          <td>{{ row.status }}</td>
          <td class="row-actions">
            <template v-if="isThreat">
              <button
                v-if="row.status === '评估中' || row.status === '需重签'"
                class="link"
                type="button"
                :data-testid="`action-${row.id}-提交签发请求`"
                @click="openSubmitIssuance(row)"
              >
                提交签发请求
              </button>
              <button
                v-if="row.status === '待评估'"
                class="link"
                type="button"
                :data-testid="`action-${row.id}-开始评估`"
                @click="runAction('开始评估', row)"
              >
                开始评估
              </button>
              <button
                v-if="row.status === '签发中'"
                class="link primary-link"
                type="button"
                :data-testid="`action-${row.id}-签发处理`"
                @click="handleIssue(row)"
              >
                签发处理
              </button>
              <button
                v-if="row.status === '需重签'"
                class="link warn-link"
                type="button"
                :data-testid="`action-${row.id}-重新签发`"
                @click="handleReissue(row)"
              >
                回到评估重签
              </button>
              <button
                v-if="row.status === '已签发'"
                class="link"
                type="button"
                :data-testid="`action-${row.id}-复算等级`"
                @click="handleRecompute(row)"
              >
                复算等级
              </button>
              <button
                v-if="row.status === '评估中'"
                class="link"
                type="button"
                :data-testid="`action-${row.id}-申请更新`"
                @click="runAction('申请更新', row)"
              >
                申请更新
              </button>
            </template>
            <button
              v-else
              v-for="action in meta.actions"
              :key="action"
              class="link"
              type="button"
              :data-testid="`action-${row.id}-${action}`"
              @click="runAction(action, row)"
            >
              {{ action }}
            </button>
          </td>
        </tr>
        <tr v-if="!rows.length">
          <td :colspan="meta.fields.length + 2" class="empty-state">
            暂无{{ meta.name }}数据，可先登记{{ meta.entity }}
          </td>
        </tr>
      </tbody>
    </table></div>

    <div v-if="showCreate" class="modal-backdrop" data-testid="create-modal">
      <form class="modal" @submit.prevent="submitCreate">
        <h3>登记{{ meta.entity }}</h3>
        <label v-for="field in meta.fields" :key="field" class="create-field">
          <span>{{ field }}</span>
          <input v-model="createValues[field]" :data-testid="`create-${field}`" :required="meta.fields.slice(0, 3).includes(field)" />
        </label>
        <div class="page-actions">
          <button class="btn" type="button" @click="showCreate = false">取消</button>
          <button class="btn primary" data-testid="submit-create" type="submit" :disabled="creating">
            {{ creating ? '提交中…' : '确认登记' }}
          </button>
        </div>
      </form>
    </div>

    <div v-if="showIssuance" class="modal-backdrop" data-testid="issuance-modal">
      <form class="modal" @submit.prevent="submitIssuanceForm">
        <h3>提交签发请求 · 报告 {{ issuanceForm.reportId }}</h3>
        <p class="modal-tip">
          按调查区域归属与基准日期选取已发布阈值规则；邻区更严阈值不参与。
          判定口径：观测强度 &lt; 阈值为低干扰，≥ 阈值（含恰好等于）为高干扰。
        </p>
        <label class="create-field">
          <span>栖息地调查ID（可选，留空按区域取最新调查）</span>
          <input v-model="issuanceForm.habitat_survey_id" data-testid="issuance-survey-id" inputmode="numeric" />
        </label>
        <label class="create-field">
          <span>调查区域（留空取报告关联区域）</span>
          <input v-model="issuanceForm.region" data-testid="issuance-region" :placeholder="String(activeRow?.关联调查区域 ?? '')" />
        </label>
        <label class="create-field">
          <span>观测强度（留空取栖息地调查的人为干扰）</span>
          <input v-model="issuanceForm.intensity" data-testid="issuance-intensity" inputmode="decimal" />
        </label>
        <label class="create-field">
          <span>基准日期（留空取栖息地调查日期；重签时默认当前日期）</span>
          <input v-model="issuanceForm.basis_date" data-testid="issuance-basis-date" placeholder="YYYY-MM-DD" />
        </label>
        <div class="page-actions">
          <button class="btn" type="button" @click="showIssuance = false">取消</button>
          <button class="btn primary" data-testid="submit-issuance" type="submit" :disabled="creating">
            {{ creating ? '提交中…' : '生成判定单并提交' }}
          </button>
        </div>
      </form>
    </div>

    <div v-if="recomputeData" class="modal-backdrop" data-testid="recompute-modal">
      <div class="modal">
        <h3>干扰等级复算 · 报告 {{ recomputeData.评估报告ID }}</h3>
        <template v-if="recomputeData.有无判定单 === false">
          <p class="modal-tip">{{ recomputeData.说明 }}</p>
          <p>当前威胁程度：<strong>{{ recomputeData.威胁程度 }}</strong></p>
        </template>
        <template v-else>
          <table class="data-table recompute-table">
            <tbody>
              <tr><th>观测强度</th><td>{{ recomputeData.观测强度 }}</td></tr>
              <tr><th>规则快照阈值</th><td>{{ recomputeData.干扰阈值 }}</td></tr>
              <tr><th>判定单原等级</th><td>{{ recomputeData.原等级 }}</td></tr>
              <tr><th>复算等级</th><td>
                <strong data-testid="recompute-level">{{ recomputeData.复算等级 }}</strong>
              </td></tr>
              <tr><th>等级是否一致</th><td>{{ recomputeData.一致 ? '一致' : '不一致' }}</td></tr>
              <tr><th>规则凭据</th><td>{{ recomputeData.规则凭据编号 }}</td></tr>
              <tr><th>严重度与规则版本一致</th><td>{{ recomputeData.严重度与规则版本一致 ? '一致' : '不一致' }}</td></tr>
            </tbody>
          </table>
          <p class="modal-tip">{{ recomputeData.判定依据 }}</p>
        </template>
        <div class="page-actions">
          <button class="btn primary" type="button" data-testid="close-recompute" @click="recomputeData = null">关闭</button>
        </div>
      </div>
    </div>

    <footer class="page-foot">
      <span>共 {{ total }} 条{{ meta.name }}记录</span>
      <span v-if="errorMessage" class="error-text">{{ errorMessage }}</span>
    </footer>
  </section>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'

import {
  createEntry,
  downloadEntries,
  issueAssessment,
  listEntries,
  moduleMeta,
  recomputeAssessment,
  reissueAssessment,
  runAction as applyAction,
  submitIssuance,
} from '@/api/backend-service'
import type { ActionResult, EntryRow, RecomputeResult } from '@/data/types'

const props = defineProps<{ moduleKey: string }>()
const meta = moduleMeta(props.moduleKey)
const isThreat = computed(() => props.moduleKey === 'threat_assessment')
const rows = ref<EntryRow[]>([])
const total = ref(0)
const errorMessage = ref('')
const filters = ref<Record<string, string>>({})
const filterFields = meta.fields.slice(0, 3)
const showCreate = ref(false)
const creating = ref(false)
const createValues = ref<Record<string, string>>({})

// 威胁评估签发流程状态
const showIssuance = ref(false)
const activeRow = ref<EntryRow | null>(null)
const issuanceForm = ref({
  reportId: 0,
  habitat_survey_id: '' as string,
  region: '',
  intensity: '' as string,
  basis_date: '',
})
const recomputeData = ref<RecomputeResult['result'] | null>(null)
const stats = computed(() => {
  // 签发流程相关模块按各自指标口径定制统计，其余模块沿用通用状态计数。
  const statusCount = (status: string) => rows.value.filter((row) => row.status === status).length
  if (props.moduleKey === 'threat_assessment') {
    return [
      { label: meta.metrics[0], value: total.value },
      { label: meta.metrics[1], value: statusCount('已签发') },
      { label: '待处理报告', value: rows.value.filter((row) => row.pending).length },
    ]
  }
  if (props.moduleKey === 'disturbance_threshold') {
    return [
      { label: meta.metrics[0], value: total.value },
      { label: meta.metrics[1], value: statusCount('已发布') },
      { label: meta.metrics[2], value: statusCount('待发布') },
    ]
  }
  if (props.moduleKey === 'disturbance_determination') {
    return [
      { label: meta.metrics[0], value: total.value },
      { label: meta.metrics[1], value: statusCount('已引用') },
      { label: meta.metrics[2], value: statusCount('已作废') },
    ]
  }
  if (props.moduleKey === 'patrol_handoff') {
    return [
      { label: meta.metrics[0], value: total.value },
      { label: meta.metrics[1], value: statusCount('待领取') },
      { label: meta.metrics[2], value: statusCount('待重签') },
    ]
  }
  return [
    { label: meta.metrics[0], value: total.value },
    { label: meta.metrics[1], value: rows.value.filter((row) => row.status === meta.statuses[1]).length },
    {
      label: meta.metrics[2],
      value: rows.value.filter((row) => row.status === (meta.statuses.includes('已确认') ? '已确认' : meta.statuses[meta.statuses.length - 1])).length,
    },
  ]
})
const statusSummary = computed(() =>
  meta.statuses.map((status) => ({
    status,
    count: rows.value.filter((row) => String(row.status) === status).length,
  })),
)

function resetFilters() {
  filters.value = {}
  void reload()
}

async function exportRows() {
  errorMessage.value = ''
  try {
    await downloadEntries(meta.key, filters.value)
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '导出失败'
  }
}

function openCreate() {
  createValues.value = Object.fromEntries(meta.fields.map((field) => [field, '']))
  errorMessage.value = ''
  showCreate.value = true
}

async function submitCreate() {
  creating.value = true
  errorMessage.value = ''
  try {
    const result = await createEntry(meta.key, createValues.value)
    if (!result.ok) throw new Error(result.message)
    showCreate.value = false
    await reload()
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '登记失败'
  } finally {
    creating.value = false
  }
}

async function runAction(action: string, row: EntryRow) {
  errorMessage.value = ''
  try {
    const result = await applyAction(meta.key, Number(row.id), action)
    if (!result.ok) throw new Error(result.message)
    await reload()
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '操作失败'
  }
}

// ---------- 威胁评估签发流程 ----------

function openSubmitIssuance(row: EntryRow) {
  activeRow.value = row
  issuanceForm.value = {
    reportId: Number(row.id),
    habitat_survey_id: row.栖息地调查ID != null ? String(row.栖息地调查ID) : '',
    region: String(row.关联调查区域 ?? ''),
    intensity: '',
    basis_date: '',
  }
  errorMessage.value = ''
  showIssuance.value = true
}

async function submitIssuanceForm() {
  creating.value = true
  errorMessage.value = ''
  try {
    const form = issuanceForm.value
    const result = await submitIssuance(form.reportId, {
      habitat_survey_id: form.habitat_survey_id.trim() ? Number(form.habitat_survey_id) : null,
      region: form.region.trim() || undefined,
      intensity: form.intensity.trim() === '' ? null : form.intensity,
      basis_date: form.basis_date.trim() || undefined,
    })
    if (!result.ok) throw new Error(result.message)
    showIssuance.value = false
    await reload()
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '签发请求提交失败'
  } finally {
    creating.value = false
  }
}

async function handleIssue(row: EntryRow) {
  errorMessage.value = ''
  try {
    const result: ActionResult = await issueAssessment(Number(row.id))
    if (!result.ok) throw new Error(result.message)
    await reload()
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '签发处理失败'
  }
}

async function handleReissue(row: EntryRow) {
  errorMessage.value = ''
  try {
    const result = await reissueAssessment(Number(row.id))
    if (!result.ok) throw new Error(result.message)
    await reload()
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '重签操作失败'
  }
}

async function handleRecompute(row: EntryRow) {
  errorMessage.value = ''
  try {
    const payload = await recomputeAssessment(Number(row.id))
    if (!payload.ok) throw new Error(payload.message ?? '复算失败')
    recomputeData.value = payload.result ?? null
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '等级复算失败'
  }
}

let requestNumber = 0
async function reload() {
  const current = ++requestNumber
  errorMessage.value = ''
  try {
    const payload = await listEntries(meta.key, filters.value)
    if (current !== requestNumber) return
    rows.value = payload.items
    total.value = payload.total
  } catch (error) {
    if (current === requestNumber) errorMessage.value = error instanceof Error ? error.message : '业务列表读取失败'
  }
}

onMounted(reload)
</script>
