<script setup lang="ts">
import { useI18n, type LocaleCode } from '../../i18n'

const { locale, setLocale, localeOptions, t } = useI18n()

function onChange(val: string | number) {
  setLocale(val as LocaleCode)
}
</script>

<template>
  <el-select
    :model-value="locale"
    size="small"
    class="!w-32"
    :aria-label="t('languageLabel')"
    @change="onChange"
  >
    <el-option
      v-for="opt in localeOptions"
      :key="opt.code"
      :label="opt.nativeName"
      :value="opt.code"
    />
  </el-select>
</template>
