<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import MateSecLogo from '../brand/MateSecLogo.vue'

const props = withDefaults(
  defineProps<{
    src?: string
    name: string
    size?: 'sm' | 'md' | 'lg'
    isMatesec?: boolean
  }>(),
  {
    src: undefined,
    size: 'md',
    isMatesec: false,
  },
)

const failed = ref(false)
watch(
  () => props.src,
  () => {
    failed.value = false
  },
)

const boxClass = computed(() => {
  if (props.size === 'sm') return 'w-7 h-7 rounded-md p-1'
  if (props.size === 'lg') return 'w-10 h-10 rounded-xl p-1.5'
  return 'w-8 h-8 rounded-lg p-1'
})

const markSize = computed(() => {
  if (props.size === 'sm') return 18
  if (props.size === 'lg') return 26
  return 21
})

const monogram = computed(() => {
  const clean = props.name.trim()
  if (!clean) return 'MS'
  return clean.slice(0, 2).toUpperCase()
})
</script>

<template>
  <div
    v-if="isMatesec"
    :class="boxClass"
    class="shrink-0 flex items-center justify-center border"
    style="background: linear-gradient(135deg, #0d182d 0%, #152544 100%); border-color: #294063"
  >
    <MateSecLogo variant="mark" :size="markSize" />
  </div>
  <div
    v-else-if="src && !failed"
    :class="boxClass"
    class="shrink-0 flex items-center justify-center bg-white border overflow-hidden"
    style="border-color: rgba(148, 163, 184, 0.28)"
  >
    <img
      :src="src"
      :alt="name"
      class="w-full h-full object-contain"
      loading="lazy"
      decoding="async"
      @error="failed = true"
    />
  </div>
  <div
    v-else
    :class="boxClass"
    class="shrink-0 flex items-center justify-center border text-[11px] font-semibold tracking-tight"
    style="background-color: var(--bg-subtle); border-color: var(--border-hairline); color: var(--text-secondary)"
  >
    {{ monogram }}
  </div>
</template>
