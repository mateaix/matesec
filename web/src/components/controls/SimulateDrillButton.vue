<script setup lang="ts">
import { VideoPlay } from '@element-plus/icons-vue'
import { useI18n } from '../../i18n'

defineProps<{
  loading: boolean
}>()

const emit = defineEmits<{
  trigger: []
}>()

const { t } = useI18n()
</script>

<template>
  <el-button
    type="primary"
    :loading="loading"
    :icon="VideoPlay"
    class="toolbar-action-btn"
    @click="emit('trigger')"
  >
    {{ loading ? t('simulating') : t('simulateAttack') }}
  </el-button>
</template>
