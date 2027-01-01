<script setup lang="ts">
import { Lock, Unlock } from '@element-plus/icons-vue'
import GlobalSearchTrigger from '../controls/GlobalSearchTrigger.vue'
import SimulateDrillButton from '../controls/SimulateDrillButton.vue'
import LocaleSwitcher from '../controls/LocaleSwitcher.vue'
import ThemeSwitcher from '../controls/ThemeSwitcher.vue'
import { useAdminAuth } from '../../composables/useAdminAuth'
import { useI18n } from '../../i18n'

defineProps<{
  simulating: boolean
}>()

const emit = defineEmits<{
  simulate: []
  openSearch: []
}>()

const { t } = useI18n()
const { authRequired, authenticated, openAuthDialog } = useAdminAuth()
</script>

<template>
  <div class="flex items-center gap-1.5">
    <GlobalSearchTrigger @open="emit('openSearch')" />
    <SimulateDrillButton :loading="simulating" @trigger="emit('simulate')" />
    <el-tooltip v-if="authRequired" :content="t('authButtonTip')" placement="bottom">
      <el-button
        size="small"
        circle
        :type="authenticated ? 'success' : 'warning'"
        plain
        :aria-label="t('authButtonTip')"
        @click="openAuthDialog(false)"
      >
        <el-icon :size="14">
          <Unlock v-if="authenticated" />
          <Lock v-else />
        </el-icon>
      </el-button>
    </el-tooltip>
    <span
      class="hidden sm:block h-4 w-px mx-0.5 shrink-0"
      style="background-color: var(--border-hairline)"
      aria-hidden="true"
    />
    <LocaleSwitcher />
    <ThemeSwitcher />
  </div>
</template>
