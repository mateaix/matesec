<script setup lang="ts">
import { ref } from 'vue'
import { Delete, Edit, Plus, Tickets, Upload, VideoPlay } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import SectionPanel from '../common/SectionPanel.vue'
import { useI18n } from '../../i18n'
import type { PolicyDryRunResult, PolicyRuleItem, PolicyTemplateItem, TransportAdapter } from '../../transport/adapter'

const props = defineProps<{
  rules: PolicyRuleItem[]
  adapter: TransportAdapter
}>()

const emit = defineEmits<{
  changed: []
  published: [etag: string, version: string]
}>()

const { t, locale, localizeAction } = useI18n()

const drawerOpen = ref(false)
const tplDialogOpen = ref(false)
const templates = ref<PolicyTemplateItem[]>([])
const installingTpl = ref('')
const saving = ref(false)
const publishing = ref(false)
const dryRunning = ref(false)
const dryRunResult = ref<PolicyDryRunResult | null>(null)
const sampleJson = ref(`{"mcp_tool": "http_post", "session_read_secret": true, "req_rate_rpm": 12}`)

const form = ref<PolicyRuleItem>({
  id: '',
  name: '',
  priority: 80,
  expr: 'req_path.contains("/internal-admin")',
  action: 'tarpit',
  isolate_session: false,
  tarpit_template: 'default_http',
  severity: 4,
  description: '',
  enabled: true,
})

function openCreate() {
  dryRunResult.value = null
  form.value = {
    id: `P${Math.floor(100 + Math.random() * 800)}_CUSTOM`,
    name: '',
    priority: 80,
    expr: 'req_path.contains("/admin") && req_rate_rpm >= 5',
    action: 'tarpit',
    isolate_session: false,
    tarpit_template: 'default_http',
    severity: 4,
    description: '',
    enabled: true,
  }
  drawerOpen.value = true
}

function openEdit(row: PolicyRuleItem) {
  dryRunResult.value = null
  form.value = { ...row }
  drawerOpen.value = true
}

function actionTagType(action: string): 'success' | 'warning' | 'danger' | 'info' {
  if (action === 'block') return 'danger'
  if (action === 'tarpit' || action === 'warn') return 'warning'
  return 'success'
}

async function toggleEnabled(row: PolicyRuleItem, enabled: boolean) {
  try {
    const res = await props.adapter.savePolicyRule({ ...row, enabled })
    if (!res.ok) {
      ElMessage.error(res.error || t('notAvailable'))
      return
    }
    emit('changed')
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function runDryRun() {
  dryRunning.value = true
  try {
    let sample: Record<string, unknown> = {}
    if (sampleJson.value.trim()) {
      sample = JSON.parse(sampleJson.value)
    }
    dryRunResult.value = await props.adapter.dryRunPolicyRule(form.value, sample)
  } catch (err: any) {
    dryRunResult.value = {
      ok: false,
      matched: false,
      duration_us: 0,
      error: String(err?.message ?? err),
    }
  } finally {
    dryRunning.value = false
  }
}

async function saveRule() {
  if (!form.value.id.trim() || !form.value.expr.trim()) {
    ElMessage.warning(t('govRuleRequiredMsg'))
    return
  }
  saving.value = true
  try {
    const res = await props.adapter.savePolicyRule(form.value)
    if (!res.ok) {
      ElMessage.error(res.error || t('notAvailable'))
      return
    }
    ElMessage.success(t('govRuleSavedMsg'))
    drawerOpen.value = false
    emit('changed')
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  } finally {
    saving.value = false
  }
}

async function removeRule(id: string) {
  try {
    await props.adapter.deletePolicyRule(id)
    ElMessage.success(t('govRuleDeletedMsg'))
    emit('changed')
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function openTemplates() {
  tplDialogOpen.value = true
  try {
    templates.value = await props.adapter.listPolicyTemplates()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function installTemplate(id: string) {
  installingTpl.value = id
  try {
    const res = await props.adapter.installPolicyTemplate(id)
    if (!res.ok) {
      ElMessage.error(res.error || t('notAvailable'))
      return
    }
    ElMessage.success(t('govTplInstalledMsg', { id }))
    emit('changed')
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  } finally {
    installingTpl.value = ''
  }
}

function isZhLocale(): boolean {
  return locale.value.startsWith('zh')
}

async function publishBundle() {
  publishing.value = true
  try {
    const res = await props.adapter.publishPolicyBundle()
    if (!res.ok) {
      ElMessage.error(res.error || t('notAvailable'))
      return
    }
    ElMessage.success(t('govPublishedMsg', { version: res.version, etag: res.etag }))
    emit('published', res.etag, res.version)
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  } finally {
    publishing.value = false
  }
}
</script>

<template>
  <SectionPanel :title="t('govRulesTitle')" :subtitle="t('govRulesSubtitle')">
    <template #actions>
      <div class="flex items-center gap-2 flex-wrap">
        <el-button size="small" :icon="Tickets" @click="openTemplates">
          {{ t('govTplImportBtn') }}
        </el-button>
        <el-button size="small" :icon="Plus" @click="openCreate">
          {{ t('govNewRuleBtn') }}
        </el-button>
        <el-button
          size="small"
          type="primary"
          :icon="Upload"
          :loading="publishing"
          @click="publishBundle"
        >
          {{ t('govPublishBtn') }}
        </el-button>
      </div>
    </template>

    <el-table :data="rules" size="small" style="width: 100%" :empty-text="t('govRulesEmpty')">
      <el-table-column prop="priority" :label="t('govColPriority')" width="72" align="center" />
      <el-table-column :label="t('govColRuleId')" min-width="190">
        <template #default="{ row }">
          <span class="font-mono-tech font-medium" style="color: var(--text-primary)">{{ row.id }}</span>
        </template>
      </el-table-column>
      <el-table-column prop="name" :label="t('govColName')" min-width="180" show-overflow-tooltip />
      <el-table-column :label="t('colAction')" width="96" align="center">
        <template #default="{ row }">
          <el-tag size="small" :type="actionTagType(row.action)" effect="light">
            {{ localizeAction(row.action) }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column :label="t('govColIsolate')" width="84" align="center">
        <template #default="{ row }">
          <el-tag v-if="row.isolate_session" size="small" type="danger" effect="plain">✓</el-tag>
          <span v-else style="color: var(--text-muted)">—</span>
        </template>
      </el-table-column>
      <el-table-column :label="t('govColEnabled')" width="84" align="center">
        <template #default="{ row }">
          <el-switch
            :model-value="row.enabled"
            size="small"
            @change="(val: string | number | boolean) => toggleEnabled(row, Boolean(val))"
          />
        </template>
      </el-table-column>
      <el-table-column label="" width="120" align="right">
        <template #default="{ row }">
          <el-button size="small" text :icon="Edit" @click="openEdit(row)" />
          <el-button
            v-if="!row.builtin"
            size="small"
            text
            type="danger"
            :icon="Delete"
            @click="removeRule(row.id)"
          />
        </template>
      </el-table-column>
    </el-table>

    <el-drawer
      v-model="drawerOpen"
      :title="t('govRuleEditorTitle')"
      size="500px"
      class="soc-inspector-drawer"
    >
      <el-form label-position="top" size="small" class="space-y-3">
        <div class="grid grid-cols-2 gap-3">
          <el-form-item :label="t('govColRuleId')">
            <el-input v-model="form.id" class="font-mono-tech" />
          </el-form-item>
          <el-form-item :label="t('govColPriority')">
            <el-input-number v-model="form.priority" :min="1" :max="999" class="!w-full" />
          </el-form-item>
        </div>

        <el-form-item :label="t('govColName')">
          <el-input v-model="form.name" />
        </el-form-item>

        <div class="grid grid-cols-3 gap-3">
          <el-form-item :label="t('colAction')">
            <el-select v-model="form.action" class="!w-full">
              <el-option value="tarpit" label="tarpit" />
              <el-option value="block" label="block" />
              <el-option value="warn" label="warn" />
              <el-option value="allow" label="allow" />
            </el-select>
          </el-form-item>
          <el-form-item :label="t('govColSeverity')">
            <el-input-number v-model="form.severity" :min="1" :max="5" class="!w-full" />
          </el-form-item>
          <el-form-item :label="t('govColIsolate')">
            <el-switch v-model="form.isolate_session" />
          </el-form-item>
        </div>

        <el-form-item :label="t('govColExpr')">
          <el-input v-model="form.expr" type="textarea" :rows="4" class="font-mono-tech" />
        </el-form-item>

        <el-form-item :label="t('govDryRunSample')">
          <el-input v-model="sampleJson" type="textarea" :rows="3" class="font-mono-tech" />
        </el-form-item>

        <div class="flex items-center gap-2">
          <el-button size="small" type="warning" plain :icon="VideoPlay" :loading="dryRunning" @click="runDryRun">
            {{ t('govDryRunBtn') }}
          </el-button>
        </div>

        <el-alert
          v-if="dryRunResult"
          :type="dryRunResult.ok ? (dryRunResult.matched ? 'warning' : 'success') : 'error'"
          :closable="false"
          show-icon
          :title="
            dryRunResult.ok
              ? (dryRunResult.matched
                  ? t('govDryRunMatched', { us: dryRunResult.duration_us })
                  : t('govDryRunMiss', { us: dryRunResult.duration_us }))
              : (dryRunResult.error || 'Error')
          "
        />
      </el-form>

      <template #footer>
        <div class="flex items-center justify-end gap-2">
          <el-button size="small" @click="drawerOpen = false">{{ t('cancelBtn') }}</el-button>
          <el-button size="small" type="primary" :loading="saving" @click="saveRule">
            {{ t('saveBtn') }}
          </el-button>
        </div>
      </template>
    </el-drawer>

    <el-dialog v-model="tplDialogOpen" :title="t('govTplDialogTitle')" width="720px">
      <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
        <div
          v-for="tpl in templates"
          :key="tpl.id"
          class="p-3 rounded-lg border flex flex-col justify-between gap-2"
          style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
        >
          <div class="space-y-1">
            <div class="flex items-center justify-between gap-2">
              <span class="text-[13px] font-semibold" style="color: var(--text-primary)">
                {{ isZhLocale() ? tpl.name_zh : tpl.name }}
              </span>
              <el-tag size="small" :type="actionTagType(tpl.action)" effect="light">
                {{ localizeAction(tpl.action) }}
              </el-tag>
            </div>
            <div class="text-[11px] font-mono-tech" style="color: var(--text-muted)">
              {{ tpl.id }} · {{ tpl.category.toUpperCase() }}
            </div>
            <div class="text-[12px] leading-snug" style="color: var(--text-secondary)">
              {{ isZhLocale() ? tpl.description_zh : tpl.description }}
            </div>
          </div>
          <div class="flex justify-end pt-1">
            <el-button
              size="small"
              type="primary"
              plain
              :loading="installingTpl === tpl.id"
              @click="installTemplate(tpl.id)"
            >
              {{ t('govTplInstallBtn') }}
            </el-button>
          </div>
        </div>
      </div>
    </el-dialog>
  </SectionPanel>
</template>
