<script setup lang="ts">
import { reactive, ref } from 'vue'
import { CopyDocument, Cpu, Delete, Edit, Plus, VideoPlay } from '@element-plus/icons-vue'
import ExpertEditorDrawer from './ExpertEditorDrawer.vue'
import { useI18n } from '../../i18n'
import type {
  ModelProviderItem,
  SecurityExpertItem,
  SecurityTeamItem,
  TeamRunResult,
} from '../../transport/adapter'

const props = defineProps<{
  experts: SecurityExpertItem[]
  teams: SecurityTeamItem[]
  providers: ModelProviderItem[]
  lastTeamRun?: TeamRunResult | null
}>()

const emit = defineEmits<{
  saveExpert: [expert: SecurityExpertItem, isNew: boolean]
  cloneExpert: [expert: SecurityExpertItem]
  toggleExpert: [expert: SecurityExpertItem, enabled: boolean]
  deleteExpert: [id: string]
  saveTeam: [team: SecurityTeamItem, isNew: boolean]
  deleteTeam: [id: string]
  runTeam: [id: string]
}>()

const { t } = useI18n()

const drawerOpen = ref(false)
const editingExpert = ref<SecurityExpertItem | null>(null)
const isNewExpert = ref(false)

const teamDialogOpen = ref(false)
const teamForm = reactive<SecurityTeamItem>({
  id: '',
  name: '',
  description: '',
  lead_expert_id: 'sentinel-zero-trust',
  member_expert_ids: ['sentinel-zero-trust'],
  routing_strategy: 'supervisor',
  builtin: false,
  enabled: true,
  updated_at_ms: 0,
})

function openCreateExpert() {
  editingExpert.value = null
  isNewExpert.value = true
  drawerOpen.value = true
}

function openEditExpert(exp: SecurityExpertItem) {
  editingExpert.value = exp
  isNewExpert.value = false
  drawerOpen.value = true
}

function onSaveExpert(exp: SecurityExpertItem, isNew: boolean) {
  emit('saveExpert', exp, isNew)
  drawerOpen.value = false
}

function openCreateTeam() {
  Object.assign(teamForm, {
    id: `squad-${Date.now() % 10000}`,
    name: '',
    description: '',
    lead_expert_id: props.experts[0]?.id ?? 'sentinel-zero-trust',
    member_expert_ids: props.experts.slice(0, 2).map((e) => e.id),
    routing_strategy: 'supervisor',
    builtin: false,
    enabled: true,
    updated_at_ms: 0,
  })
  teamDialogOpen.value = true
}

function submitTeam() {
  if (!teamForm.id.trim() || !teamForm.name.trim()) return
  emit('saveTeam', JSON.parse(JSON.stringify(teamForm)), true)
  teamDialogOpen.value = false
}
</script>

<template>
  <div class="space-y-5">
    <!-- Security Experts Grid -->
    <div class="space-y-3">
      <div class="flex items-center justify-between gap-3">
        <div class="text-[14px] font-semibold" style="color: var(--text-primary)">
          {{ t('expertsSectionTitle') }}
        </div>
        <el-button type="primary" size="small" :icon="Plus" @click="openCreateExpert">
          {{ t('expertsCreateBtn') }}
        </el-button>
      </div>

      <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        <el-card
          v-for="exp in experts"
          :key="exp.id"
          shadow="never"
          class="soc-card !p-0 flex flex-col overflow-hidden"
          :body-style="{ padding: '0', display: 'flex', flexDirection: 'column', height: '100%' }"
        >
          <!-- Header (Octop Card Anatomy) -->
          <div class="px-5 pt-4 flex items-start gap-3">
            <div
              class="w-10 h-10 rounded-lg flex items-center justify-center shrink-0 text-white"
              :style="{ backgroundColor: exp.avatar_color || '#2563eb' }"
            >
              <el-icon :size="20"><Cpu /></el-icon>
            </div>
            <div class="min-w-0 flex-1">
              <div class="flex items-center gap-1.5 flex-wrap">
                <span class="text-[14px] font-semibold truncate" style="color: var(--text-primary)">
                  {{ exp.name }}
                </span>
                <el-tag size="small" effect="plain" :type="exp.builtin ? 'info' : 'primary'">
                  {{ exp.builtin ? t('expertsBuiltinTag') : t('expertsCustomTag') }}
                </el-tag>
              </div>
              <div class="text-[11px] font-mono-tech truncate mt-0.5" style="color: var(--text-muted)">
                {{ exp.id }}
              </div>
            </div>
            <el-switch
              :model-value="exp.enabled"
              size="small"
              @change="(val: string | number | boolean) => emit('toggleExpert', exp, Boolean(val))"
            />
          </div>

          <!-- Body -->
          <div class="px-5 py-3 flex-1 space-y-2.5">
            <p class="text-[12.5px] leading-relaxed line-clamp-2 min-h-[38px]" style="color: var(--text-secondary)">
              {{ exp.description }}
            </p>
            <div class="flex flex-wrap gap-1.5">
              <el-tag size="small" effect="light" :type="exp.defense_mode === 'active' ? 'success' : 'warning'">
                {{ exp.defense_mode === 'active' ? t('modeActive') : t('modeMonitor') }}
              </el-tag>
              <el-tag size="small" effect="plain" class="font-mono-tech">
                {{ exp.model_profile }}
              </el-tag>
              <el-tag size="small" effect="plain">
                {{ exp.reasoning_effort }}
              </el-tag>
            </div>
            <div class="flex flex-wrap gap-1">
              <el-tag
                v-for="sk in exp.enabled_skills"
                :key="sk"
                size="small"
                type="info"
                effect="plain"
                class="font-mono-tech"
              >
                {{ sk }}
              </el-tag>
            </div>
          </div>

          <!-- Footer (Right-aligned actions) -->
          <div
            class="px-4 h-12 hairline-t flex items-center justify-end gap-1.5"
            style="background-color: var(--bg-subtle)"
          >
            <el-button text size="small" :icon="Edit" @click="openEditExpert(exp)">
              {{ t('expertsEditBtn') }}
            </el-button>
            <el-button text size="small" :icon="CopyDocument" @click="emit('cloneExpert', exp)">
              {{ t('expertsCloneBtn') }}
            </el-button>
            <el-button
              v-if="!exp.builtin"
              text
              type="danger"
              size="small"
              :icon="Delete"
              @click="emit('deleteExpert', exp.id)"
            >
              {{ t('expertsDeleteBtn') }}
            </el-button>
          </div>
        </el-card>
      </div>
    </div>

    <!-- Security Response Squads -->
    <div class="space-y-3 pt-1">
      <div class="flex items-center justify-between gap-3">
        <div class="text-[14px] font-semibold" style="color: var(--text-primary)">
          {{ t('teamsSectionTitle') }}
        </div>
        <el-button size="small" :icon="Plus" @click="openCreateTeam">
          {{ t('teamsCreateBtn') }}
        </el-button>
      </div>

      <el-alert
        v-if="lastTeamRun"
        type="success"
        show-icon
        :closable="false"
        :title="t('teamsRunOkMsg', { summary: lastTeamRun.summary })"
      />

      <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
        <el-card
          v-for="tm in teams"
          :key="tm.id"
          shadow="never"
          class="soc-card"
        >
          <div class="flex items-start justify-between gap-3">
            <div class="min-w-0">
              <div class="flex items-center gap-2">
                <span class="text-[14px] font-semibold truncate" style="color: var(--text-primary)">
                  {{ tm.name }}
                </span>
                <el-tag size="small" effect="plain">{{ tm.routing_strategy }}</el-tag>
              </div>
              <p class="text-[12px] mt-1 leading-relaxed" style="color: var(--text-secondary)">
                {{ tm.description }}
              </p>
              <div class="flex flex-wrap items-center gap-1.5 mt-2.5 text-[11.5px]" style="color: var(--text-muted)">
                <span>{{ t('teamsLeadLabel') }}:</span>
                <el-tag size="small" type="primary" effect="plain" class="font-mono-tech">
                  {{ tm.lead_expert_id }}
                </el-tag>
                <span class="ms-2">{{ t('teamsMembersLabel') }}: {{ tm.member_expert_ids.length }}</span>
              </div>
            </div>
            <div class="flex items-center gap-1.5 shrink-0">
              <el-button type="primary" plain size="small" :icon="VideoPlay" @click="emit('runTeam', tm.id)">
                {{ t('teamsRunBtn') }}
              </el-button>
              <el-button
                v-if="!tm.builtin"
                text
                type="danger"
                size="small"
                :icon="Delete"
                @click="emit('deleteTeam', tm.id)"
              />
            </div>
          </div>
        </el-card>
      </div>
    </div>

    <ExpertEditorDrawer
      v-model="drawerOpen"
      :expert="editingExpert"
      :is-new="isNewExpert"
      :providers="providers"
      @save="onSaveExpert"
    />

    <el-dialog v-model="teamDialogOpen" :title="t('teamsCreateBtn')" width="460px">
      <el-form label-position="top" size="small">
        <el-form-item :label="t('expertsIdLabel')">
          <el-input v-model="teamForm.id" class="font-mono-tech" />
        </el-form-item>
        <el-form-item :label="t('expertsNameLabel')">
          <el-input v-model="teamForm.name" />
        </el-form-item>
        <el-form-item :label="t('expertsDescLabel')">
          <el-input v-model="teamForm.description" type="textarea" :rows="2" />
        </el-form-item>
        <div class="grid grid-cols-2 gap-3">
          <el-form-item :label="t('teamsLeadLabel')">
            <el-select v-model="teamForm.lead_expert_id" class="w-full">
              <el-option v-for="e in experts" :key="e.id" :value="e.id" :label="e.name" />
            </el-select>
          </el-form-item>
          <el-form-item :label="t('teamsStrategyLabel')">
            <el-select v-model="teamForm.routing_strategy" class="w-full">
              <el-option value="supervisor" label="supervisor" />
              <el-option value="sequential" label="sequential" />
              <el-option value="parallel" label="parallel" />
            </el-select>
          </el-form-item>
        </div>
        <el-form-item :label="t('teamsMembersLabel')">
          <el-select v-model="teamForm.member_expert_ids" multiple class="w-full">
            <el-option v-for="e in experts" :key="e.id" :value="e.id" :label="e.name" />
          </el-select>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="teamDialogOpen = false">{{ t('expertsCancelBtn') }}</el-button>
        <el-button type="primary" :disabled="!teamForm.id.trim() || !teamForm.name.trim()" @click="submitTeam">
          {{ t('expertsSaveBtn') }}
        </el-button>
      </template>
    </el-dialog>
  </div>
</template>
