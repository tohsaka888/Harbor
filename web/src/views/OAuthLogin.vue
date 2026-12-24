<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'

type OAuthAcc = {
  id: number
  email: string
  has_password: number
  has_mfa: number
  session_at: number
  price_country: string
  plan_type?: string
  current_plan?: string
  created_at?: number
  updated_at?: number
  oauth_target: string | null
  oauth_plan: string | null
  has_oauth: number
}

type ExportSettings = {
  include_proxy: boolean
  fetch_upstream_models: boolean
  custom_scheduling: boolean
  concurrency: number
  load_factor: number | string | null
  priority: number
  rate_multiplier: number
  openai_passthrough: boolean
  ws_mode_enabled: boolean
  ws_mode: string
  long_context_billing: boolean
  codex_cli_only: boolean
  codex_cli_only_allow_app_server: boolean
  codex_fingerprint_enabled: boolean
  codex_fingerprint_mode: string
  auto_reset_credit_enabled: boolean
  auto_reset_credit_5h_threshold: number
  auto_reset_credit_7d_threshold: number
  sub2api_base_url: string
  sub2api_api_key: string
  group_ids: number[]
}

type Sub2Group = {
  id: number
  name: string
  platform: string
  description: string
  status: string
}

const defaultCfg: ExportSettings = {
  include_proxy: false,
  fetch_upstream_models: false,
  custom_scheduling: false,
  concurrency: 10,
  load_factor: '',
  priority: 50,
  rate_multiplier: 1,
  openai_passthrough: false,
  ws_mode_enabled: false,
  ws_mode: 'ctx_pool',
  long_context_billing: false,
  codex_cli_only: false,
  codex_cli_only_allow_app_server: true,
  codex_fingerprint_enabled: false,
  codex_fingerprint_mode: 'session',
  auto_reset_credit_enabled: false,
  auto_reset_credit_5h_threshold: 1,
  auto_reset_credit_7d_threshold: 1,
  sub2api_base_url: '',
  sub2api_api_key: '',
  group_ids: [],
}

type ExportTarget = 'sub2api' | 'cpa' | 'cpr'
const target = ref<ExportTarget>('sub2api')

function targetLabel(value: ExportTarget) {
  return value === 'cpa' ? 'CPA' : value === 'cpr' ? 'CPR' : 'sub2api'
}

function targetJson(value: any, format: ExportTarget) {
  return format === 'cpa' ? value.cpa_json : format === 'cpr' ? value.cpr_json : value.sub2api_json
}
const accounts = ref<OAuthAcc[]>([])
const total = ref(0)
const page = ref(1)
const pages = ref(1)
const size = ref(30)
const q = ref('')
const flt = ref<'all' | 'authorized' | 'unauthorized' | 'mfa'>('all')
const sortBy = ref<'' | 'plan' | 'time'>('')
const sortDir = ref<'desc' | 'asc'>('desc')
const summary = ref({ all: 0, authorized: 0, mfa: 0 })
const loading = ref(false)
const selected = ref<Set<number>>(new Set())
const runningIds = ref<Set<number>>(new Set())
const rowStatus = ref<Record<number, { state: string; text: string }>>({})

const batchRunning = ref(false)
const batchStop = ref(false)
const batchProg = ref({ done: 0, total: 0, ok: 0, fail: 0 })
const savedConc = Number(window.localStorage.getItem('harbor_oauth_conc')) || 5
const concurrency = ref([1, 3, 5, 10, 20].includes(savedConc) ? savedConc : 5)

const notice = ref('')
const noticeBad = ref(false)

const activeAuth = ref<any>(null)
const callbackInput = ref('')
const exchanging = ref(false)
const totpCode = ref('')
const totpTtl = ref(0)

const previewJson = ref('')
const previewFilename = ref('')
const previewTitle = ref('')

const logs = ref<{ i: number | string; at: string; text: string }[]>([])
const logCollapsed = ref(false)

const cfgOpen = ref(false)
const cfg = ref<ExportSettings>({ ...defaultCfg })
const cfgSaving = ref(false)
const pushingSub2 = ref(false)
const groupsList = ref<Sub2Group[]>([])
const groupsLoading = ref(false)
const groupsErr = ref('')

let logSeq = 0
let logTimer: number | null = null
let totpTimer: number | null = null
let searchTimer: number | null = null

const allPageSelected = computed(
  () => accounts.value.length > 0 && accounts.value.every((a) => selected.value.has(a.id)),
)

const enabledCfgCount = computed(() => {
  const c = cfg.value
  let n = 0
  if (c.include_proxy) n++
  if (c.fetch_upstream_models) n++
  if (c.custom_scheduling) n++
  if (c.openai_passthrough) n++
  if (c.ws_mode_enabled) n++
  if (c.long_context_billing) n++
  if (c.codex_cli_only) n++
  if (c.codex_fingerprint_enabled) n++
  if (c.auto_reset_credit_enabled) n++
  if (Array.isArray(c.group_ids) && c.group_ids.length) n++
  return n
})

function setConcurrency(v: number) {
  const n = Number(v) || 5
  concurrency.value = n
  try {
    window.localStorage.setItem('harbor_oauth_conc', String(n))
  } catch {}
}

function setNotice(msg: string, bad = false) {
  notice.value = msg
  noticeBad.value = bad
}

function addLocalLog(msg: string) {
  const at = new Date().toTimeString().slice(0, 8)
  logs.value = [{ i: `l-${Date.now()}-${Math.random()}`, at, text: msg }, ...logs.value].slice(0, 200)
}

function logLineClass(text: string) {
  const t = String(text || '')
  if (/成功|通过|已捕获|已导入/.test(t)) return 'oauth-log-line ok'
  if (/失败|异常|错误|超时|触发|缺少|不匹配/.test(t)) return 'oauth-log-line bad'
  if (/开始|1\/5|2\/5|3\/5|4\/5|5\/5|尝试选择|自动确认/.test(t)) return 'oauth-log-line info'
  return 'oauth-log-line'
}

async function copyText(txt: string, label = '已复制') {
  if (!txt) return
  try {
    await navigator.clipboard.writeText(String(txt))
    setNotice(label, false)
  } catch {
    const ta = document.createElement('textarea')
    ta.value = String(txt)
    document.body.appendChild(ta)
    ta.select()
    document.execCommand('copy')
    document.body.removeChild(ta)
    setNotice(label, false)
  }
}

function copyLogs() {
  if (!logs.value.length) return
  copyText(logs.value.map((l) => `[${l.at}] ${l.text}`).join('\n'), '已复制全部日志')
}

function toggleSort(col: 'plan' | 'time') {
  if (sortBy.value === col) {
    if (sortDir.value === 'desc') sortDir.value = 'asc'
    else {
      sortBy.value = ''
      sortDir.value = 'desc'
    }
  } else {
    sortBy.value = col
    sortDir.value = 'desc'
  }
  fetchAccounts(1)
}

function sortArrow(col: 'plan' | 'time') {
  if (sortBy.value !== col) return '↕'
  return sortDir.value === 'desc' ? '↓' : '↑'
}

function planLabel(acc: OAuthAcc) {
  const s = (acc.current_plan || acc.plan_type || acc.oauth_plan || '').trim().toLowerCase()
  return s ? s.toUpperCase() : '—'
}

function isPaidPlan(acc: OAuthAcc) {
  const s = (acc.current_plan || acc.plan_type || acc.oauth_plan || '').trim().toLowerCase()
  return s === 'plus' || s === 'team' || s === 'pro' || s === 'business'
}

function fmtTime(ts?: number) {
  if (!ts) return '—'
  const d = new Date(ts * 1000)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`
}

async function fetchAccounts(p?: number) {
  if (typeof p === 'number') page.value = p
  loading.value = true
  try {
    const u = `/api/oauth/accounts?page=${page.value}&size=${size.value}&filter=${encodeURIComponent(flt.value)}&q=${encodeURIComponent(q.value.trim())}&sort=${encodeURIComponent(sortBy.value)}&dir=${encodeURIComponent(sortDir.value)}`
    const r = await fetch(u, { cache: 'no-store' })
    const j = await r.json()
    if (r.ok) {
      accounts.value = j.items || []
      total.value = j.total || 0
      pages.value = j.pages || 1
      if (j.summary) summary.value = j.summary
    }
  } catch {
    setNotice('加载账号列表失败', true)
  } finally {
    loading.value = false
  }
}

async function pollLogs() {
  try {
    const r = await fetch(`/api/oauth/logs?since=${logSeq}`, { cache: 'no-store' })
    if (!r.ok) return
    const j = await r.json()
    if (typeof j.seq === 'number') logSeq = j.seq
    if (Array.isArray(j.items) && j.items.length) {
      logs.value = [...[...j.items].reverse(), ...logs.value].slice(0, 200)
    }
  } catch {}
}

async function refreshActiveTotp() {
  if (!activeAuth.value?.account?.id || !activeAuth.value.account.has_mfa) return
  try {
    const r = await fetch(`/api/oauth/account?id=${activeAuth.value.account.id}`, { cache: 'no-store' })
    const j = await r.json()
    if (j.ok && j.account) {
      totpCode.value = j.account.totp_code || ''
      totpTtl.value = j.account.totp_ttl || 0
    }
  } catch {}
}

function onSearchInput() {
  if (searchTimer) clearTimeout(searchTimer)
  searchTimer = window.setTimeout(() => fetchAccounts(1), 250)
}

function toggleSelect(id: number) {
  const s = new Set(selected.value)
  s.has(id) ? s.delete(id) : s.add(id)
  selected.value = s
}

function toggleSelectPage() {
  const s = new Set(selected.value)
  if (allPageSelected.value) accounts.value.forEach((a) => s.delete(a.id))
  else accounts.value.forEach((a) => s.add(a.id))
  selected.value = s
}

function clearSelection() {
  selected.value = new Set()
}

async function generateAuthUrl(acc: { id: number; email: string } | null) {
  setNotice('')
  try {
    const r = await fetch('/api/oauth/auth-url', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ account_id: acc ? acc.id : null, target: target.value }),
    })
    const j = await r.json()
    if (!r.ok || !j.ok) {
      setNotice(j.error || '生成授权链接失败', true)
      return null
    }
    activeAuth.value = j
    callbackInput.value = ''
    totpCode.value = j.account?.totp_code || ''
    totpTtl.value = j.account?.totp_ttl || 0
    setNotice(`已为 ${acc ? acc.email : '当前会话'} 生成 ${targetLabel(target.value)} 授权链接`)
    pollLogs()
    return j
  } catch {
    setNotice('生成授权链接请求异常', true)
    return null
  }
}

async function generateForFirstSelected() {
  const ids = Array.from(selected.value)
  if (!ids.length) {
    setNotice('请先在下方列表勾选至少一个账号', true)
    return
  }
  const first = accounts.value.find((a) => a.id === ids[0]) || { id: ids[0], email: `#${ids[0]}` }
  await generateAuthUrl(first)
}

async function exchangeManualCallback() {
  if (!activeAuth.value) return setNotice('请先生成授权链接', true)
  if (!callbackInput.value.trim()) return setNotice('请粘贴回调链接', true)
  exchanging.value = true
  setNotice('')
  try {
    const r = await fetch('/api/oauth/exchange', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        session_id: activeAuth.value.session_id,
        callback_url: callbackInput.value.trim(),
        account_id: activeAuth.value.account?.id || 0,
        target: target.value,
      }),
    })
    const j = await r.json()
    if (!r.ok || !j.ok) return setNotice(j.error || '换取 Token 失败', true)
    callbackInput.value = ''
    setNotice(`授权成功：${j.token.email} (${j.token.plan_type})`)
    const fmt = target.value
    previewTitle.value = `${j.token.email} (${targetLabel(fmt)} 格式)`
    previewFilename.value = fmt === 'cpa' ? `codex-${j.token.email}.json` : fmt === 'cpr' ? `cpr-${j.token.email}.json` : `sub2api-${j.token.email}.json`
    previewJson.value = JSON.stringify(targetJson(j, fmt), null, 2)
    await fetchAccounts()
    pollLogs()
  } catch {
    setNotice('换取 Token 请求异常', true)
  } finally {
    exchanging.value = false
  }
}

async function autoLoginOne(acc: { id: number; email: string }, sessionId = '') {
  const id = acc.id
  const rs = new Set(runningIds.value)
  rs.add(id)
  runningIds.value = rs
  rowStatus.value = { ...rowStatus.value, [id]: { state: 'running', text: '自动登录中…' } }
  try {
    const r = await fetch('/api/oauth/auto-login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ account_id: id, target: target.value, session_id: sessionId }),
    })
    const j = await r.json()
    if (!r.ok || !j.ok) {
      rowStatus.value = { ...rowStatus.value, [id]: { state: 'bad', text: j.error || '登录失败' } }
      if (j.auth_url) {
        const det = await fetch(`/api/oauth/account?id=${id}`)
          .then((x) => x.json())
          .catch(() => ({}))
        activeAuth.value = {
          session_id: j.session_id || '',
          auth_url: j.auth_url,
          target: target.value,
          account: det.account || { id, email: acc.email },
        }
        if (det.account) {
          totpCode.value = det.account.totp_code || ''
          totpTtl.value = det.account.totp_ttl || 0
        }
      }
      setNotice(`${acc.email} 自动登录失败：${j.error || '未知错误'}`, true)
      pollLogs()
      return false
    }
    rowStatus.value = { ...rowStatus.value, [id]: { state: 'ok', text: `已授权 · ${j.token.plan_type}` } }
    setNotice(`自动授权成功：${j.token.email} (${j.token.plan_type})`)
    const fmt = target.value
    previewTitle.value = `${j.token.email} (${targetLabel(fmt)} 格式)`
    previewFilename.value = fmt === 'cpa' ? `codex-${j.token.email}.json` : fmt === 'cpr' ? `cpr-${j.token.email}.json` : `sub2api-${j.token.email}.json`
    previewJson.value = JSON.stringify(targetJson(j, fmt), null, 2)
    await fetchAccounts()
    pollLogs()
    return true
  } catch {
    rowStatus.value = { ...rowStatus.value, [id]: { state: 'bad', text: '请求异常' } }
    setNotice(`${acc.email} 自动登录请求异常`, true)
    return false
  } finally {
    const rs2 = new Set(runningIds.value)
    rs2.delete(id)
    runningIds.value = rs2
  }
}

function stopBatchAutoLogin() {
  if (!batchRunning.value) return
  batchStop.value = true
  addLocalLog('已请求停止批量授权，等待当前线程完成…')
}

async function runBatchAutoLogin() {
  const ids = Array.from(selected.value)
  if (!ids.length) return setNotice('请先勾选要自动登录授权的账号', true)
  batchRunning.value = true
  batchStop.value = false
  batchProg.value = { done: 0, total: ids.length, ok: 0, fail: 0 }
  const conc = Math.max(1, Math.min(20, Number(concurrency.value) || 5))
  addLocalLog(`开始批量自动登录：共 ${ids.length} 个账号，并发 ${conc} 线程，目标格式 ${target.value}`)
  let cursor = 0
  const workers = Array.from({ length: Math.min(conc, ids.length) }, async () => {
    while (cursor < ids.length && !batchStop.value) {
      const id = ids[cursor++]
      const acc = accounts.value.find((a) => a.id === id) || { id, email: `#${id}` }
      const ok = await autoLoginOne(acc)
      batchProg.value = {
        done: batchProg.value.done + 1,
        total: ids.length,
        ok: batchProg.value.ok + (ok ? 1 : 0),
        fail: batchProg.value.fail + (ok ? 0 : 1),
      }
    }
  })
  try {
    await Promise.all(workers)
    const p = batchProg.value
    const msg = batchStop.value
      ? `批量授权已停止：完成 ${p.done}/${p.total}（成功 ${p.ok}，失败 ${p.fail}）`
      : `批量自动登录完成：成功 ${p.ok}/${p.total}，失败 ${p.fail}`
    addLocalLog(msg)
    setNotice(msg, p.ok === 0 && p.fail > 0)
  } finally {
    batchRunning.value = false
    batchStop.value = false
  }
}

async function previewExport(fmt?: ExportTarget, ids: number[] | null = null) {
  const useFmt = fmt || target.value
  const useIds = ids || (selected.value.size ? Array.from(selected.value) : null)
  try {
    const r = await fetch('/api/oauth/export', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ format: useFmt, ids: useIds, all: !useIds }),
    })
    const j = await r.json()
    if (!r.ok || !j.ok) return setNotice(j.error || '暂无可导出的已授权账号', true)
    previewFilename.value = j.filename
    previewTitle.value = `${targetLabel(useFmt)} 格式预览（共 ${j.count} 个账号）`
    previewJson.value = JSON.stringify(j.data, null, 2)
    setNotice(`已生成 ${targetLabel(useFmt)} JSON（${j.count} 个账号）`)
  } catch {
    setNotice('导出预览请求异常', true)
  }
}

function downloadExport(fmt?: ExportTarget, ids: number[] | null = null) {
  const useFmt = fmt || target.value
  const useIds = ids || (selected.value.size ? Array.from(selected.value) : null)
  const qs =
    useIds && useIds.length
      ? `format=${encodeURIComponent(useFmt)}&ids=${useIds.join(',')}`
      : `format=${encodeURIComponent(useFmt)}&all=1`
  window.location.href = `/api/oauth/export?${qs}`
}

function downloadPreview() {
  if (!previewJson.value) return
  const blob = new Blob([previewJson.value], { type: 'application/json;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = previewFilename.value || 'export.json'
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  URL.revokeObjectURL(url)
}

async function pushToSub2Api(ids: number[] | null = null) {
  if (pushingSub2.value) return
  const useIds = ids || (selected.value.size ? Array.from(selected.value) : null)
  pushingSub2.value = true
  setNotice('正在一键导入到 sub2api…')
  try {
    const r = await fetch('/api/oauth/push-sub2api', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids: useIds, all: !useIds }),
    })
    const j = await r.json().catch(() => ({}))
    if (!r.ok || !j.ok) setNotice(j.error || j.summary || '一键导入 sub2api 失败', true)
    else setNotice(j.summary || '一键导入 sub2api 成功')
    pollLogs()
  } catch {
    setNotice('一键导入 sub2api 请求异常', true)
  } finally {
    pushingSub2.value = false
  }
}

async function clearSelectedTokens() {
  const ids = Array.from(selected.value)
  if (!ids.length) return setNotice('请先勾选要清除授权记录的账号', true)
  if (!window.confirm(`确认清除所选 ${ids.length} 个账号的 OAuth 授权记录？（不会删除 Harbor 账号本身）`)) return
  try {
    const r = await fetch('/api/oauth/delete', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids }),
    })
    const j = await r.json()
    if (r.ok && j.ok) {
      setNotice(`已清除 ${j.deleted} 条授权记录`)
      await fetchAccounts()
    }
  } catch {
    setNotice('清除失败', true)
  }
}

async function loadSettings() {
  try {
    const r = await fetch('/api/oauth/settings', { cache: 'no-store' })
    const j = await r.json()
    if (r.ok && j.ok && j.settings) {
      const s = { ...defaultCfg, ...j.settings }
      if (s.load_factor === null || s.load_factor === undefined) s.load_factor = ''
      cfg.value = s
    }
  } catch {}
}

async function saveSettings() {
  cfgSaving.value = true
  try {
    const payload: any = { ...cfg.value }
    payload.load_factor = payload.load_factor === '' || payload.load_factor === null ? null : Number(payload.load_factor)
    const r = await fetch('/api/oauth/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    })
    const j = await r.json()
    if (!r.ok || !j.ok) return setNotice(j.error || '保存设置失败', true)
    const s = { ...defaultCfg, ...j.settings }
    if (s.load_factor === null || s.load_factor === undefined) s.load_factor = ''
    cfg.value = s
    cfgOpen.value = false
    setNotice('导出设置已保存')
  } catch {
    setNotice('保存设置请求异常', true)
  } finally {
    cfgSaving.value = false
  }
}

function resetSettings() {
  cfg.value = {
    ...defaultCfg,
    sub2api_base_url: cfg.value.sub2api_base_url,
    sub2api_api_key: cfg.value.sub2api_api_key,
  }
}

async function fetchGroups() {
  groupsErr.value = ''
  if (!String(cfg.value.sub2api_api_key || '').trim()) {
    groupsErr.value = '请先输入 sub2api 后台 API Key'
    return
  }
  groupsLoading.value = true
  try {
    const r = await fetch('/api/oauth/sub2api-groups', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ base_url: cfg.value.sub2api_base_url, api_key: cfg.value.sub2api_api_key }),
    })
    const j = await r.json()
    if (!r.ok || !j.ok) {
      groupsErr.value = j.error || '获取分组失败'
      return
    }
    groupsList.value = j.groups || []
    if (!groupsList.value.length) groupsErr.value = '未获取到任何分组'
  } catch {
    groupsErr.value = '获取分组请求异常'
  } finally {
    groupsLoading.value = false
  }
}

function toggleGroupId(gid: number) {
  const cur = Array.isArray(cfg.value.group_ids) ? [...cfg.value.group_ids] : []
  const idx = cur.indexOf(gid)
  if (idx >= 0) cur.splice(idx, 1)
  else cur.push(gid)
  cfg.value = { ...cfg.value, group_ids: cur }
}

onMounted(() => {
  loadSettings()
  fetchAccounts(1)
  pollLogs()
  logTimer = window.setInterval(pollLogs, 1500)
  totpTimer = window.setInterval(() => {
    if (totpTtl.value > 1) totpTtl.value -= 1
    else if (activeAuth.value?.account?.has_mfa) refreshActiveTotp()
  }, 1000)
})

onUnmounted(() => {
  if (logTimer) clearInterval(logTimer)
  if (totpTimer) clearInterval(totpTimer)
  if (searchTimer) clearTimeout(searchTimer)
})
</script>

<template>
  <div class="head">
    <div>
      <h1>授权登录与 JSON 导出</h1>
      <p>选择账号，生成 sub2api、CPA 或 CPR 授权链接并完成登录，导出对应格式 JSON</p>
    </div>
    <div class="row">
      <select
        :value="concurrency"
        :disabled="batchRunning"
        style="width: 110px"
        @change="setConcurrency(Number(($event.target as HTMLSelectElement).value))"
      >
        <option :value="1">并发 1 线程</option>
        <option :value="3">并发 3 线程</option>
        <option :value="5">并发 5 线程</option>
        <option :value="10">并发 10 线程</option>
        <option :value="20">并发 20 线程</option>
      </select>
      <button class="btn-plain" :disabled="!selected.size" @click="generateForFirstSelected">生成授权链接</button>
      <button class="btn-primary" :disabled="batchRunning || !selected.size" @click="runBatchAutoLogin">
        {{ batchRunning ? `批量中 (${batchProg.done}/${batchProg.total})` : `自动登录授权${selected.size ? ` (${selected.size})` : ''}` }}
      </button>
      <button v-if="batchRunning" class="btn-danger" @click="stopBatchAutoLogin">停止</button>
      <button class="btn-ghost" @click="cfgOpen = true">
        {{ enabledCfgCount ? `导出设置 (${enabledCfgCount})` : '导出设置' }}
      </button>
      <button class="btn-plain" :disabled="pushingSub2" @click="pushToSub2Api()">
        {{ pushingSub2 ? '导入中…' : '一键导入 sub2api' }}
      </button>
      <button class="btn-plain" @click="downloadExport(target)">
        {{ `导出 ${targetLabel(target)} JSON` }}
      </button>
      <button class="btn-ghost" @click="previewExport(target)">预览 JSON</button>
    </div>
  </div>

  <div v-if="notice" class="banner" :class="{ bad: noticeBad }">
    <span>{{ notice }}</span>
    <a href="#" @click.prevent="notice = ''">关闭</a>
  </div>

  <div class="oauth-targets">
    <div class="card oauth-target-card" :class="{ active: target === 'sub2api' }" @click="target = 'sub2api'">
      <div class="oauth-target-head">
        <div class="oauth-target-title">
          <span class="oauth-dot"></span>
          <strong>sub2api 授权模式</strong>
          <span class="tag ok">sub2api-data v1</span>
        </div>
      </div>
      <div class="muted" style="font-size: 12px; margin-top: 6px">
        生成 OpenAI Codex OAuth 授权链接，完成后导出 sub2api-data 格式 JSON 或一键推送到 sub2api
      </div>
    </div>
    <div class="card oauth-target-card" :class="{ active: target === 'cpa' }" @click="target = 'cpa'">
      <div class="oauth-target-head">
        <div class="oauth-target-title">
          <span class="oauth-dot"></span>
          <strong>CPA 授权模式</strong>
          <span class="tag warn">codex-*.json</span>
        </div>
      </div>
      <div class="muted" style="font-size: 12px; margin-top: 6px">
        生成 OpenAI Codex OAuth 授权链接，完成后导出 CPA 标准 codex JSON（多账号自动打包 ZIP）
      </div>
    </div>
    <div class="card oauth-target-card" :class="{ active: target === 'cpr' }" @click="target = 'cpr'">
      <div class="oauth-target-head">
        <div class="oauth-target-title">
          <span class="oauth-dot"></span>
          <strong>CPR 授权模式</strong>
          <span class="tag ok">CPR v1</span>
        </div>
      </div>
      <div class="muted" style="font-size: 12px; margin-top: 6px">
        直接导出 Codex Proxy RS 官方账号文件，可导入 CPR 管理端账号池
      </div>
    </div>
  </div>

  <div v-if="activeAuth" class="card" style="margin-bottom: 14px">
    <div class="row" style="justify-content: space-between; margin-bottom: 10px">
      <div class="row">
        <strong>当前授权会话 · {{ targetLabel(activeAuth.target as ExportTarget) }}</strong>
        <span v-if="activeAuth.account" class="tag ok">{{ activeAuth.account.email }}</span>
      </div>
      <div class="row">
        <button
          v-if="activeAuth.account"
          class="btn-primary oauth-mini"
          :disabled="runningIds.has(activeAuth.account.id)"
          @click="autoLoginOne(activeAuth.account, activeAuth.session_id)"
        >
          {{ runningIds.has(activeAuth.account.id) ? '自动登录中…' : '使用此链接自动登录' }}
        </button>
        <button class="btn-ghost oauth-mini" @click="activeAuth = null">收起</button>
      </div>
    </div>

    <div v-if="activeAuth.account" class="oauth-cred-bar">
      <div class="oauth-cred-item">
        <span class="muted">邮箱：</span><code>{{ activeAuth.account.email }}</code>
        <button class="btn-ghost oauth-mini" @click="copyText(activeAuth.account.email, '已复制邮箱')">复制</button>
      </div>
      <div v-if="activeAuth.account.password" class="oauth-cred-item">
        <span class="muted">密码：</span><code>{{ activeAuth.account.password }}</code>
        <button class="btn-ghost oauth-mini" @click="copyText(activeAuth.account.password, '已复制密码')">复制</button>
      </div>
      <div v-if="activeAuth.account.has_mfa" class="oauth-cred-item">
        <span class="muted">实时 2FA：</span>
        <code style="color: #6ee7b7; font-weight: 600; letter-spacing: 1px">{{ totpCode || '------' }}</code>
        <span class="muted" style="font-size: 11px">({{ totpTtl }}s)</span>
        <button class="btn-ghost oauth-mini" @click="copyText(totpCode, '已复制 2FA 验证码')">复制</button>
      </div>
    </div>

    <div class="row" style="margin-top: 10px; gap: 8px">
      <input
        type="text"
        readonly
        :value="activeAuth.auth_url"
        style="flex: 1; font-family: monospace; font-size: 12px"
        @focus="($event.target as HTMLInputElement).select()"
      />
      <button class="btn-plain" @click="copyText(activeAuth.auth_url, '已复制授权链接')">复制链接</button>
      <a class="btn-plain" :href="activeAuth.auth_url" target="_blank" rel="noopener" style="text-decoration: none">打开授权页 ↗</a>
    </div>

    <div class="row" style="margin-top: 10px; gap: 8px">
      <input
        v-model="callbackInput"
        type="text"
        placeholder="手动登录完成后，粘贴回调链接（http://localhost:1455/auth/callback?code=...）"
        style="flex: 1; font-size: 12px"
        @keydown.enter="exchangeManualCallback"
      />
      <button class="btn-primary" :disabled="exchanging || !callbackInput.trim()" @click="exchangeManualCallback">
        {{ exchanging ? '换取中…' : '提交回调并换取 Token' }}
      </button>
    </div>
  </div>

  <div v-if="previewJson" class="card" style="margin-bottom: 14px">
    <div class="row" style="justify-content: space-between; margin-bottom: 8px">
      <div class="row">
        <strong>{{ previewTitle || 'JSON 导出预览' }}</strong>
        <span class="muted" style="font-size: 12px">{{ previewFilename }}</span>
      </div>
      <div class="row">
        <button class="btn-ghost oauth-mini" @click="previewExport('sub2api')">切到 sub2api</button>
        <button class="btn-ghost oauth-mini" @click="previewExport('cpa')">切到 CPA</button>
        <button class="btn-ghost oauth-mini" @click="previewExport('cpr')">切到 CPR</button>
        <button class="btn-plain oauth-mini" @click="copyText(previewJson, '已复制 JSON')">复制 JSON</button>
        <button class="btn-primary oauth-mini" @click="downloadPreview">下载 JSON</button>
        <button class="btn-ghost oauth-mini" @click="previewJson = ''">关闭</button>
      </div>
    </div>
    <pre class="oauth-pre">{{ previewJson }}</pre>
  </div>

  <div class="card" style="margin-bottom: 14px">
    <div class="row" style="justify-content: space-between" :style="{ marginBottom: logCollapsed ? '0' : '8px' }">
      <div class="row" style="gap: 8px">
        <span class="oauth-log-dot" :class="{ active: batchRunning || runningIds.size > 0 }"></span>
        <strong>实时执行日志</strong>
        <span class="tag">{{ logs.length }} 条</span>
      </div>
      <div class="row" style="gap: 6px">
        <button class="btn-ghost oauth-mini" @click="pollLogs">刷新</button>
        <button class="btn-ghost oauth-mini" :disabled="!logs.length" @click="copyLogs">复制日志</button>
        <button class="btn-ghost oauth-mini" :disabled="!logs.length" @click="logs = []">清空</button>
        <button class="btn-ghost oauth-mini" @click="logCollapsed = !logCollapsed">{{ logCollapsed ? '展开' : '收起' }}</button>
      </div>
    </div>
    <div v-if="!logCollapsed" class="oauth-logs-box">
      <div v-for="l in logs.slice(0, 150)" :key="l.i" :class="logLineClass(l.text)">
        <span class="oauth-log-ts">{{ l.at }}</span>
        <span>{{ l.text }}</span>
      </div>
      <div v-if="!logs.length" class="muted" style="font-size: 12px">
        暂无日志，点击“生成链接”或“自动登录”后将在此实时显示协议执行过程…
      </div>
    </div>
  </div>

  <div class="card">
    <div class="row" style="justify-content: space-between; flex-wrap: wrap; gap: 8px; margin-bottom: 12px">
      <div class="row" style="gap: 6px">
        <button class="btn-ghost" :class="{ active: flt === 'all' }" @click="flt = 'all'; fetchAccounts(1)">全部 ({{ summary.all }})</button>
        <button class="btn-ghost" :class="{ active: flt === 'authorized' }" @click="flt = 'authorized'; fetchAccounts(1)">已授权 ({{ summary.authorized }})</button>
        <button class="btn-ghost" :class="{ active: flt === 'unauthorized' }" @click="flt = 'unauthorized'; fetchAccounts(1)">未授权</button>
        <button class="btn-ghost" :class="{ active: flt === 'mfa' }" @click="flt = 'mfa'; fetchAccounts(1)">有 2FA ({{ summary.mfa }})</button>
      </div>
      <div class="row" style="gap: 8px">
        <input v-model="q" type="text" placeholder="搜索邮箱…" style="width: 210px" @input="onSearchInput" />
        <button v-if="selected.size" class="btn-ghost" @click="clearSelection">取消已选 ({{ selected.size }})</button>
        <button v-if="selected.size" class="btn-ghost" @click="clearSelectedTokens">清除授权</button>
        <button class="btn-plain" :disabled="loading" @click="fetchAccounts()">{{ loading ? '刷新中…' : '刷新' }}</button>
      </div>
    </div>

    <div class="table-wrap">
      <table class="oauth-table" style="width: 100%; table-layout: fixed">
        <thead>
          <tr>
            <th style="width: 36px"><input type="checkbox" :checked="allPageSelected" @change="toggleSelectPage" /></th>
            <th style="width: 24%">账号邮箱</th>
            <th style="width: 9%; cursor: pointer; user-select: none; white-space: nowrap" title="点击按当前套餐排序" @click="toggleSort('plan')">
              当前套餐 <span class="muted">{{ sortArrow('plan') }}</span>
            </th>
            <th style="width: 13%">凭据</th>
            <th style="width: 15%">OAuth 授权状态</th>
            <th style="width: 13%; cursor: pointer; user-select: none; white-space: nowrap" title="点击按创建时间排序" @click="toggleSort('time')">
              时间 <span class="muted">{{ sortArrow('time') }}</span>
            </th>
            <th class="col-actions" style="width: 26%; text-align: right">操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="acc in accounts" :key="acc.id">
            <td><input type="checkbox" :checked="selected.has(acc.id)" @change="toggleSelect(acc.id)" /></td>
            <td style="overflow: hidden">
              <div style="font-weight: 500; overflow: hidden; text-overflow: ellipsis; white-space: nowrap" :title="acc.email">{{ acc.email }}</div>
              <div class="muted" style="font-size: 11px">#{{ acc.id }}{{ acc.price_country ? ` · ${acc.price_country}` : '' }}</div>
            </td>
            <td>
              <span
                v-if="planLabel(acc) !== '—'"
                class="tag"
                :class="{ ok: isPaidPlan(acc) }"
                style="font-size: 11px; padding: 2px 7px; text-transform: uppercase"
              >
                {{ planLabel(acc) }}
              </span>
              <span v-else class="muted">—</span>
            </td>
            <td>
              <div class="row" style="gap: 4px">
                <span v-if="acc.has_password" class="tag">密码</span>
                <span v-if="acc.has_mfa" class="tag ok">2FA</span>
                <span v-if="acc.session_at" class="tag">Session</span>
              </div>
            </td>
            <td>
              <span v-if="runningIds.has(acc.id)" class="tag run">自动登录中…</span>
              <span v-else-if="rowStatus[acc.id]?.state === 'bad'" class="tag bad oauth-status-tag" :title="rowStatus[acc.id].text">{{ rowStatus[acc.id].text }}</span>
              <div v-else-if="acc.has_oauth" class="row" style="gap: 6px">
                <span class="tag ok">已授权 · {{ acc.oauth_plan || 'free' }}</span>
                <span class="muted" style="font-size: 11px">{{ acc.oauth_target || '' }}</span>
              </div>
              <span v-else class="tag">未授权</span>
            </td>
            <td class="mono muted" style="font-size: 12px; white-space: nowrap">
              {{ fmtTime(acc.created_at || acc.updated_at) }}
            </td>
            <td class="col-actions">
              <div class="row" style="justify-content: flex-end; gap: 6px">
                <button class="btn-ghost oauth-mini" :disabled="runningIds.has(acc.id)" @click="generateAuthUrl(acc)">生成链接</button>
                <button class="btn-ghost oauth-mini" :disabled="runningIds.has(acc.id) || batchRunning" @click="autoLoginOne(acc)">
                  {{ runningIds.has(acc.id) ? '登录中…' : '自动登录' }}
                </button>
                <button v-if="acc.has_oauth" class="btn-ghost oauth-mini" @click="previewExport(target, [acc.id])">JSON</button>
                <button v-if="acc.has_oauth" class="btn-ghost oauth-mini" @click="downloadExport(target, [acc.id])">下载</button>
                <button v-if="acc.has_oauth" class="btn-ghost oauth-mini" :disabled="pushingSub2" @click="pushToSub2Api([acc.id])">导入sub2api</button>
              </div>
            </td>
          </tr>
          <tr v-if="!accounts.length">
            <td colspan="7" class="empty">{{ loading ? '加载中…' : '暂无匹配账号' }}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="row" style="justify-content: space-between; margin-top: 12px">
      <span class="muted" style="font-size: 12px">共 {{ total }} 条 · 第 {{ page }} / {{ pages }} 页</span>
      <div class="row" style="gap: 6px">
        <button class="btn-ghost oauth-mini" :disabled="page <= 1" @click="fetchAccounts(page - 1)">上一页</button>
        <button class="btn-ghost oauth-mini" :disabled="page >= pages" @click="fetchAccounts(page + 1)">下一页</button>
      </div>
    </div>
  </div>

  <div v-if="cfgOpen" class="oauth-modal-mask" @click.self="cfgOpen = false">
    <div class="oauth-modal">
      <div class="oauth-modal-head">
        <div>
          <strong style="font-size: 15px">sub2api 导出高级设置</strong>
          <div class="muted" style="font-size: 12px">所有开关默认关闭，按需开启后导出 JSON 或一键推送将自动注入对应字段</div>
        </div>
        <button class="btn-ghost oauth-mini" @click="cfgOpen = false">✕</button>
      </div>

      <div class="oauth-modal-body">
        <div class="oauth-cfg-sec">
          <div class="oauth-cfg-sec-title">代理与上游模型</div>
          <label class="oauth-cfg-row">
            <div class="oauth-cfg-text">
              <div class="oauth-cfg-title">导出代理 IP 到 JSON</div>
              <div class="muted" style="font-size: 11px">开启后将授权使用的代理写入 proxies 与 account.proxy_key</div>
            </div>
            <input v-model="cfg.include_proxy" type="checkbox" class="oauth-switch" />
          </label>
          <label class="oauth-cfg-row">
            <div class="oauth-cfg-text">
              <div class="oauth-cfg-title">自动获取上游模型</div>
              <div class="muted" style="font-size: 11px">开启后自动拉取 Codex 上游模型列表并写入 extra.upstream_model_metadata</div>
            </div>
            <input v-model="cfg.fetch_upstream_models" type="checkbox" class="oauth-switch" />
          </label>
        </div>

        <div class="oauth-cfg-sec">
          <div class="oauth-cfg-sec-title">调度与计费参数</div>
          <label class="oauth-cfg-row">
            <div class="oauth-cfg-text">
              <div class="oauth-cfg-title">自定义并发 / 负载因子 / 优先级 / 倍率</div>
              <div class="muted" style="font-size: 11px">关闭时使用默认值（并发 10、优先级 50、倍率 1）</div>
            </div>
            <input v-model="cfg.custom_scheduling" type="checkbox" class="oauth-switch" />
          </label>
          <div v-if="cfg.custom_scheduling" class="oauth-cfg-grid">
            <label class="oauth-cfg-field">
              <span class="muted">并发数 (concurrency)</span>
              <input v-model.number="cfg.concurrency" type="number" min="1" />
            </label>
            <label class="oauth-cfg-field">
              <span class="muted">负载因子 (load_factor，可留空)</span>
              <input v-model="cfg.load_factor" type="number" placeholder="留空不写" />
            </label>
            <label class="oauth-cfg-field">
              <span class="muted">优先级 (priority)</span>
              <input v-model.number="cfg.priority" type="number" />
            </label>
            <label class="oauth-cfg-field">
              <span class="muted">账号计费倍率 (rate_multiplier)</span>
              <input v-model.number="cfg.rate_multiplier" type="number" step="0.1" min="0" />
            </label>
          </div>
        </div>

        <div class="oauth-cfg-sec">
          <div class="oauth-cfg-sec-title">OpenAI / Codex 高级开关</div>
          <label class="oauth-cfg-row">
            <div class="oauth-cfg-text">
              <div class="oauth-cfg-title">自动透传</div>
              <div class="muted" style="font-size: 11px">写入 extra.openai_passthrough = true</div>
            </div>
            <input v-model="cfg.openai_passthrough" type="checkbox" class="oauth-switch" />
          </label>
          <label class="oauth-cfg-row">
            <div class="oauth-cfg-text">
              <div class="oauth-cfg-title">WS mode</div>
              <div class="muted" style="font-size: 11px">写入 openai_oauth_responses_websockets_v2_enabled 与模式</div>
            </div>
            <input v-model="cfg.ws_mode_enabled" type="checkbox" class="oauth-switch" />
          </label>
          <div v-if="cfg.ws_mode_enabled" class="oauth-cfg-sub">
            <span class="muted">WS 模式：</span>
            <select v-model="cfg.ws_mode">
              <option value="ctx_pool">ctx_pool（上下文池）</option>
              <option value="passthrough">passthrough（透传）</option>
            </select>
          </div>
          <label class="oauth-cfg-row">
            <div class="oauth-cfg-text">
              <div class="oauth-cfg-title">API 长上下文计费</div>
              <div class="muted" style="font-size: 11px">写入 extra.openai_long_context_billing_enabled = true</div>
            </div>
            <input v-model="cfg.long_context_billing" type="checkbox" class="oauth-switch" />
          </label>
          <label class="oauth-cfg-row">
            <div class="oauth-cfg-text">
              <div class="oauth-cfg-title">仅允许 Codex 官方客户端</div>
              <div class="muted" style="font-size: 11px">写入 extra.codex_cli_only = true</div>
            </div>
            <input v-model="cfg.codex_cli_only" type="checkbox" class="oauth-switch" />
          </label>
          <label class="oauth-cfg-row">
            <div class="oauth-cfg-text">
              <div class="oauth-cfg-title">Codex 指纹收敛</div>
              <div class="muted" style="font-size: 11px">写入 extra.codex_fingerprint_mode 并生成独立 UUID 种子</div>
            </div>
            <input v-model="cfg.codex_fingerprint_enabled" type="checkbox" class="oauth-switch" />
          </label>
          <div v-if="cfg.codex_fingerprint_enabled" class="oauth-cfg-sub">
            <span class="muted">收敛模式：</span>
            <select v-model="cfg.codex_fingerprint_mode">
              <option value="session">session</option>
              <option value="account">account</option>
            </select>
          </div>
          <label class="oauth-cfg-row">
            <div class="oauth-cfg-text">
              <div class="oauth-cfg-title">自动使用重置卡</div>
              <div class="muted" style="font-size: 11px">写入 auto_reset_credit_enabled 及 5h / 7d 阈值</div>
            </div>
            <input v-model="cfg.auto_reset_credit_enabled" type="checkbox" class="oauth-switch" />
          </label>
          <div v-if="cfg.auto_reset_credit_enabled" class="oauth-cfg-grid">
            <label class="oauth-cfg-field">
              <span class="muted">5h 自动用卡阈值 (%)</span>
              <input v-model.number="cfg.auto_reset_credit_5h_threshold" type="number" min="0" max="100" />
            </label>
            <label class="oauth-cfg-field">
              <span class="muted">7d 自动用卡阈值 (%)</span>
              <input v-model.number="cfg.auto_reset_credit_7d_threshold" type="number" min="0" max="100" />
            </label>
          </div>
        </div>

        <div class="oauth-cfg-sec">
          <div class="oauth-cfg-sec-title">sub2api 分组绑定</div>
          <div class="oauth-cfg-grid" style="margin-bottom: 8px">
            <label class="oauth-cfg-field">
              <span class="muted">sub2api 后台地址</span>
              <input v-model="cfg.sub2api_base_url" type="text" placeholder="https://your-sub2api.example.com" />
            </label>
            <label class="oauth-cfg-field">
              <span class="muted">sub2api 后台 API Key</span>
              <div class="row" style="gap: 6px">
                <input v-model="cfg.sub2api_api_key" type="password" placeholder="输入 Admin API Key" style="flex: 1" />
                <button class="btn-plain oauth-mini" :disabled="groupsLoading" @click="fetchGroups">
                  {{ groupsLoading ? '获取中…' : '获取分组' }}
                </button>
              </div>
            </label>
          </div>
          <div v-if="groupsErr" style="color: #fca5a5; font-size: 12px; margin-bottom: 6px">{{ groupsErr }}</div>
          <div v-if="groupsList.length" class="oauth-group-list">
            <label
              v-for="g in groupsList"
              :key="g.id"
              class="oauth-group-chip"
              :class="{ active: cfg.group_ids.includes(g.id) }"
              @click.prevent="toggleGroupId(g.id)"
            >
              <input type="checkbox" :checked="cfg.group_ids.includes(g.id)" style="pointer-events: none" />
              <span>{{ g.name }}</span>
              <span class="muted" style="font-size: 11px">#{{ g.id }}{{ g.platform ? ` · ${g.platform}` : '' }}</span>
            </label>
          </div>
          <div v-else class="muted" style="font-size: 12px">
            {{ cfg.group_ids.length ? `已选分组 ID: ${cfg.group_ids.join(', ')}（点击“获取分组”可重新勾选）` : '输入后台 API Key 后点击“获取分组”即可展示并选择分组' }}
          </div>
        </div>
      </div>

      <div class="oauth-modal-foot">
        <button class="btn-ghost" @click="resetSettings">重置默认(全关)</button>
        <div class="row" style="gap: 8px">
          <button class="btn-ghost" @click="cfgOpen = false">取消</button>
          <button class="btn-primary" :disabled="cfgSaving" @click="saveSettings">{{ cfgSaving ? '保存中…' : '保存设置' }}</button>
        </div>
      </div>
    </div>
  </div>
</template>
