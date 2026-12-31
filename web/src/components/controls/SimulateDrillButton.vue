<script setup lang="ts">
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
    size="small"
    :loading="loading"
    @click="emit('trigger')"
  >
    {{ loading ? t('simulating') : t('simulateAttack') }}
  </el-button>
</template>
