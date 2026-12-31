<script setup lang="ts">
import MateSecLogo from '../../brand/MateSecLogo.vue'
import { useI18n } from '../../../i18n'

const { t } = useI18n()
</script>

<template>
  <div class="h-16 shrink-0 px-5 flex items-center hairline-b box-border">
    <MateSecLogo variant="lockup" :size="32" :subtitle="t('brandSubtitle')" />
  </div>
</template>
