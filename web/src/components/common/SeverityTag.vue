<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from '../../i18n'
import type { SeverityLevel } from '../../utils/security'

const props = defineProps<{
  level: SeverityLevel
  size?: 'small' | 'default'
}>()

const { t } = useI18n()

const label = computed(() => {
  switch (props.level) {
    case 'critical': return t('sevCritical')
    case 'high': return t('sevHigh')
    case 'medium': return t('sevMedium')
    default: return t('sevLow')
  }
})

const styleObj = computed(() => {
  switch (props.level) {
    case 'critical':
      return { color: 'var(--sev-critical)', backgroundColor: 'var(--sev-critical-bg)', borderColor: 'transparent' }
    case 'high':
      return { color: 'var(--sev-high)', backgroundColor: 'var(--sev-high-bg)', borderColor: 'transparent' }
    case 'medium':
      return { color: 'var(--sev-medium)', backgroundColor: 'var(--sev-medium-bg)', borderColor: 'transparent' }
    default:
      return { color: 'var(--sev-low)', backgroundColor: 'var(--sev-low-bg)', borderColor: 'transparent' }
  }
})
</script>

<template>
  <el-tag
    :size="size ?? 'small'"
    effect="plain"
    class="font-medium !px-2"
    :style="styleObj"
  >
    {{ label }}
  </el-tag>
</template>
