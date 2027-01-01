<script setup lang="ts">
import { computed } from 'vue'
import { ArrowDown, Check } from '@element-plus/icons-vue'
import { useI18n, type LocaleCode } from '../../i18n'

const { locale, setLocale, localeOptions, t } = useI18n()

const currentOption = computed(
  () => localeOptions.find((opt) => opt.code === locale.value) ?? localeOptions[0],
)

function onCommand(code: string | number | object) {
  setLocale(String(code) as LocaleCode)
}
</script>

<template>
  <el-dropdown
    trigger="click"
    placement="bottom-end"
    popper-class="soc-locale-popper"
    :show-timeout="0"
    :hide-timeout="0"
    @command="onCommand"
  >
    <button
      type="button"
      class="toolbar-trigger-btn gateway-link inline-flex items-center gap-2 whitespace-nowrap cursor-pointer"
      :aria-label="t('languageLabel')"
    >
      <svg
        class="w-3.5 h-3.5 shrink-0 opacity-80"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        stroke-width="1.85"
        stroke-linecap="round"
        stroke-linejoin="round"
        aria-hidden="true"
      >
        <circle cx="12" cy="12" r="10" />
        <path d="M2 12h20" />
        <path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z" />
      </svg>
      <span>{{ currentOption.nativeName }}</span>
      <el-icon :size="12" class="opacity-65 shrink-0">
        <ArrowDown />
      </el-icon>
    </button>

    <template #dropdown>
      <el-dropdown-menu class="max-h-72 overflow-y-auto min-w-[188px]">
        <el-dropdown-item
          v-for="opt in localeOptions"
          :key="opt.code"
          :command="opt.code"
          class="!py-1.5"
        >
          <div class="flex items-center justify-between gap-4 w-full text-[12.5px]">
            <span
              class="flex items-center gap-1.5"
              :style="opt.code === locale ? { color: 'var(--accent-text)', fontWeight: '600' } : undefined"
            >
              <el-icon v-if="opt.code === locale" :size="13">
                <Check />
              </el-icon>
              <span v-else class="w-[13px] shrink-0" aria-hidden="true" />
              <span>{{ opt.nativeName }}</span>
            </span>
            <span class="text-[11px] font-mono-tech opacity-60">{{ opt.code }}</span>
          </div>
        </el-dropdown-item>
      </el-dropdown-menu>
    </template>
  </el-dropdown>
</template>
