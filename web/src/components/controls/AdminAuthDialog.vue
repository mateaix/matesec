<script setup lang="ts">
import { ref, watch } from 'vue'
import { Lock, Unlock } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import { useAdminAuth } from '../../composables/useAdminAuth'
import { useI18n } from '../../i18n'

const emit = defineEmits<{
  unlocked: []
}>()

const { t } = useI18n()
const {
  adminToken,
  authenticated,
  authDialogOpen,
  authError,
  setAdminToken,
  clearAdminToken,
  checkAuthStatus,
} = useAdminAuth()

const draft = ref(adminToken.value)
const submitting = ref(false)

watch(authDialogOpen, (open) => {
  if (open) {
    draft.value = adminToken.value
  }
})

async function handleUnlock() {
  submitting.value = true
  try {
    setAdminToken(draft.value)
    await checkAuthStatus()
    if (authenticated.value) {
      authDialogOpen.value = false
      authError.value = false
      ElMessage.success(t('authUnlockedMsg'))
      emit('unlocked')
    } else {
      authError.value = true
      ElMessage.error(t('authInvalidMsg'))
    }
  } finally {
    submitting.value = false
  }
}

function handleClear() {
  draft.value = ''
  clearAdminToken()
}
</script>

<template>
  <el-dialog
    v-model="authDialogOpen"
    width="440px"
    align-center
    :close-on-click-modal="true"
  >
    <template #header>
      <div class="flex items-center gap-2">
        <el-icon :size="18" class="text-[var(--el-color-primary)]">
          <Unlock v-if="authenticated" />
          <Lock v-else />
        </el-icon>
        <span class="font-semibold text-[15px]">{{ t('authTitle') }}</span>
      </div>
    </template>

    <div class="space-y-3">
      <p class="text-[13px] leading-relaxed" style="color: var(--text-secondary)">
        {{ t('authDesc') }}
      </p>

      <el-alert
        v-if="authError"
        type="error"
        :closable="false"
        show-icon
        :title="t('authInvalidMsg')"
      />

      <el-input
        v-model="draft"
        type="password"
        show-password
        clearable
        :placeholder="t('authPlaceholder')"
        @keyup.enter="handleUnlock"
      />
    </div>

    <template #footer>
      <div class="flex items-center justify-between gap-2">
        <el-button
          v-if="adminToken"
          text
          type="danger"
          size="small"
          @click="handleClear"
        >
          {{ t('authClearBtn') }}
        </el-button>
        <span v-else />
        <div class="flex items-center gap-2">
          <el-button size="small" @click="authDialogOpen = false">
            {{ t('cancelBtn') }}
          </el-button>
          <el-button
            type="primary"
            size="small"
            :loading="submitting"
            @click="handleUnlock"
          >
            {{ t('authSubmitBtn') }}
          </el-button>
        </div>
      </div>
    </template>
  </el-dialog>
</template>
