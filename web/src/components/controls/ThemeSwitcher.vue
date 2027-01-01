<script setup lang="ts">
import { computed, type Component } from 'vue'
import { ThemeMoonIcon, ThemeSunIcon, ThemeSystemIcon } from '../icons/ThemeIcons'
import { useTheme, type ThemePreference } from '../../composables/useTheme'
import { useI18n } from '../../i18n'

const { theme, setTheme } = useTheme()
const { t } = useI18n()

const options = computed<{ value: ThemePreference; label: string; icon: Component }[]>(() => [
  { value: 'light', label: t('themeLight'), icon: ThemeSunIcon },
  { value: 'dark', label: t('themeDark'), icon: ThemeMoonIcon },
  { value: 'system', label: t('themeSystem'), icon: ThemeSystemIcon },
])

function onChange(val: string | number) {
  setTheme(val as ThemePreference)
}
</script>

<template>
  <el-segmented
    :model-value="theme"
    :options="options"
    class="toolbar-theme-segmented"
    :aria-label="t('themeGroupLabel')"
    @change="onChange"
  >
    <template #default="{ item }">
      <el-tooltip
        :content="item.label"
        placement="bottom"
        :show-after="250"
      >
        <span
          class="inline-flex items-center justify-center w-full h-full"
          :aria-label="item.label"
        >
          <el-icon :size="15">
            <component :is="item.icon" />
          </el-icon>
        </span>
      </el-tooltip>
    </template>
  </el-segmented>
</template>
