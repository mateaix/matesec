<script setup lang="ts">
import { computed } from 'vue'
import { useTheme, type ThemePreference } from '../../composables/useTheme'
import { useI18n } from '../../i18n'

const { theme, setTheme } = useTheme()
const { t } = useI18n()

const options = computed<{ value: ThemePreference; label: string }[]>(() => [
  { value: 'light', label: t('themeLight') },
  { value: 'dark', label: t('themeDark') },
  { value: 'system', label: t('themeSystem') },
])

function onChange(val: string | number) {
  setTheme(val as ThemePreference)
}
</script>

<template>
  <el-segmented
    :model-value="theme"
    :options="options"
    size="small"
    :aria-label="t('themeGroupLabel')"
    @change="onChange"
  />
</template>
