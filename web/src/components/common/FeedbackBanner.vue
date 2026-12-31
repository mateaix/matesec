<script setup lang="ts">
import { computed } from 'vue'

const props = defineProps<{
  tone: 'ok' | 'warn' | 'error'
  message: string
}>()

const emit = defineEmits<{
  close: []
}>()

const alertType = computed<'success' | 'warning' | 'error'>(() => {
  if (props.tone === 'error') return 'error'
  if (props.tone === 'warn') return 'warning'
  return 'success'
})
</script>

<template>
  <el-alert
    :title="message"
    :type="alertType"
    show-icon
    closable
    @close="emit('close')"
  />
</template>
