<script setup lang="ts">
import { computed, reactive, watch } from 'vue'
import { useI18n } from '../../i18n'
import type { McpServerItem, SecuritySlmItem } from '../../transport/adapter'

const open = defineModel<boolean>({ default: false })

const props = defineProps<{
  server: McpServerItem | null
  isNew: boolean
  slms: SecuritySlmItem[]
}>()

const emit = defineEmits<{
  save: [server: McpServerItem, isNew: boolean]
}>()

const { locale, t } = useI18n()
const drawerDirection = computed(() => (locale.value === 'ar' ? 'ltr' : 'rtl'))

const form = reactive<McpServerItem>({
  id: '',
  name: '',
  transport: 'streamable_http',
  endpoint: '',
  bound_slm_id: 'qwen3guard-stream-0.6b',
  defense_action: 'tarpit',
  guard_tool_poisoning: true,
  guard_rug_pull: true,
  enabled: true,
  tools: [],
  health_status: 'unknown',
  last_latency_ms: 0,
  inspected_count: 0,
  blocked_count: 0,
  updated_at_ms: 0,
})

watch(
  () => [open.value, props.server],
  () => {
    if (!open.value) return
    if (props.server) {
      Object.assign(form, JSON.parse(JSON.stringify(props.server)))
    } else {
      Object.assign(form, {
        id: `mcp-${Date.now() % 10000}`,
        name: '',
        transport: 'streamable_http',
        endpoint: 'http://127.0.0.1:8090/mcp',
        bound_slm_id: props.slms[0]?.id ?? 'qwen3guard-stream-0.6b',
        defense_action: 'tarpit',
        guard_tool_poisoning: true,
        guard_rug_pull: true,
        enabled: true,
        tools: [],
        health_status: 'unknown',
        last_latency_ms: 0,
        inspected_count: 0,
        blocked_count: 0,
        updated_at_ms: 0,
      })
    }
  },
  { immediate: true },
)

function handleSave() {
  if (!form.id.trim() || !form.name.trim()) return
  emit('save', JSON.parse(JSON.stringify(form)), props.isNew)
}
</script>

<template>
  <el-drawer
    v-model="open"
    :direction="drawerDirection"
    size="480px"
    append-to-body
    class="soc-inspector-drawer"
  >
    <template #header>
      <div class="text-[15px] font-semibold" style="color: var(--text-primary)">
        {{ isNew ? t('mcpAddServerBtn') : t('providerConfigBtn') }} — {{ form.name || form.id }}
      </div>
    </template>

    <el-form label-position="top" size="small" class="space-y-1">
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <el-form-item :label="t('colEtag')">
          <el-input v-model="form.id" :disabled="!isNew" class="font-mono-tech" />
        </el-form-item>
        <el-form-item :label="t('expertsNameLabel')">
          <el-input v-model="form.name" />
        </el-form-item>
      </div>

      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <el-form-item :label="t('mcpTransportLabel')">
          <el-select v-model="form.transport" class="w-full">
            <el-option value="streamable_http" label="streamable_http" />
            <el-option value="sse" label="sse" />
            <el-option value="stdio" label="stdio" />
          </el-select>
        </el-form-item>
        <el-form-item :label="t('mcpDefenseActionLabel')">
          <el-select v-model="form.defense_action" class="w-full">
            <el-option value="tarpit" label="tarpit" />
            <el-option value="block" label="block" />
            <el-option value="sanitize" label="sanitize" />
            <el-option value="monitor" label="monitor" />
          </el-select>
        </el-form-item>
      </div>

      <el-form-item :label="t('providerBaseUrlLabel')">
        <el-input v-model="form.endpoint" class="font-mono-tech" />
      </el-form-item>

      <el-form-item :label="t('expertsModelLabel')">
        <el-select v-model="form.bound_slm_id" class="w-full" filterable>
          <el-option v-for="s in slms" :key="s.id" :value="s.id" :label="`${s.name} (${s.est_cpu_latency_ms}ms)`" />
        </el-select>
      </el-form-item>

      <div class="grid grid-cols-2 gap-3 pt-1">
        <div class="flex items-center justify-between px-3 py-2 rounded-md border" style="background-color: var(--bg-subtle); border-color: var(--border-hairline)">
          <span class="text-[12px]" style="color: var(--text-secondary)">{{ t('mcpGuardPoisonLabel') }}</span>
          <el-switch v-model="form.guard_tool_poisoning" size="small" />
        </div>
        <div class="flex items-center justify-between px-3 py-2 rounded-md border" style="background-color: var(--bg-subtle); border-color: var(--border-hairline)">
          <span class="text-[12px]" style="color: var(--text-secondary)">{{ t('mcpGuardRugPullLabel') }}</span>
          <el-switch v-model="form.guard_rug_pull" size="small" />
        </div>
      </div>
    </el-form>

    <template #footer>
      <div class="flex items-center justify-end gap-2 w-full">
        <el-button @click="open = false">{{ t('expertsCancelBtn') }}</el-button>
        <el-button type="primary" :disabled="!form.id.trim() || !form.name.trim()" @click="handleSave">
          {{ t('expertsSaveBtn') }}
        </el-button>
      </div>
    </template>
  </el-drawer>
</template>
