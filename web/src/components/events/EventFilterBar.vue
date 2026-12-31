<script setup lang="ts">
import { RefreshLeft, Search } from '@element-plus/icons-vue'
import { useI18n } from '../../i18n'

const action = defineModel<string>('action', { required: true })
const stage = defineModel<string>('stage', { required: true })
const query = defineModel<string>('query', { required: true })

const emit = defineEmits<{
  reset: []
}>()

const { t, localizeAction, localizeStage } = useI18n()
</script>

<template>
  <el-card shadow="never" class="soc-card">
    <div class="flex flex-wrap items-center gap-2.5">
      <el-select v-model="action" size="small" class="!w-36" :placeholder="t('filterActionLabel')">
        <el-option :label="`${t('filterActionLabel')}: ${t('filterAll')}`" value="all" />
        <el-option :label="localizeAction('tarpit')" value="tarpit" />
        <el-option :label="localizeAction('block')" value="block" />
        <el-option :label="localizeAction('allow')" value="allow" />
        <el-option :label="localizeAction('warn')" value="warn" />
      </el-select>

      <el-select v-model="stage" size="small" class="!w-40" :placeholder="t('filterStageLabel')">
        <el-option :label="`${t('filterStageLabel')}: ${t('filterAll')}`" value="all" />
        <el-option :label="localizeStage('l0_fast')" value="l0" />
        <el-option :label="localizeStage('l1_policy')" value="l1" />
        <el-option :label="localizeStage('l2_anomaly')" value="l2" />
        <el-option :label="localizeStage('dlp')" value="dlp" />
        <el-option :label="localizeStage('mcp')" value="mcp" />
      </el-select>

      <el-input
        v-model="query"
        size="small"
        clearable
        :prefix-icon="Search"
        class="flex-1 min-w-[200px]"
        :placeholder="t('searchEventsPlaceholder')"
      />

      <el-button size="small" :icon="RefreshLeft" @click="emit('reset')">
        {{ t('filterReset') }}
      </el-button>
    </div>
  </el-card>
</template>
