<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import * as echarts from 'echarts'
import SectionPanel from '../common/SectionPanel.vue'
import { useTheme } from '../../composables/useTheme'
import { useI18n } from '../../i18n'
import type { ThreatIntelSummary } from '../../transport/adapter'

const props = defineProps<{
  intel: ThreatIntelSummary
}>()

const { resolvedTheme } = useTheme()
const { locale, t, formatNumber } = useI18n()

const chartEl = ref<HTMLDivElement | null>(null)
let chart: echarts.ECharts | null = null
let rafId: number | null = null

const PALETTE = ['#3b82f6', '#f97316', '#facc15', '#06b6d4', '#a78bfa', '#64748b']

const entries = computed(() => {
  const merged = [
    ...Object.entries(props.intel.byOwaspLlm),
    ...Object.entries(props.intel.byMitreTechnique),
  ]
    .map(([name, count]) => ({ name, count: Number(count) }))
    .filter((x) => x.count > 0)
    .sort((a, b) => b.count - a.count)
    .slice(0, 6)

  const sum = merged.reduce((acc, x) => acc + x.count, 0)
  return merged.map((item, i) => ({
    ...item,
    color: PALETTE[i % PALETTE.length],
    pct: sum > 0 ? Math.round((item.count / sum) * 1000) / 10 : 0,
  }))
})

const totalCount = computed(() => entries.value.reduce((acc, x) => acc + x.count, 0))

function renderChart() {
  if (!chartEl.value) return
  if (!chart) chart = echarts.init(chartEl.value)
  const isDark = resolvedTheme.value === 'dark'
  const textPrimary = isDark ? '#f8fafc' : '#0b1220'
  const textMuted = isDark ? '#94a8c4' : '#5e7087'
  const bgSurface = isDark ? '#0e1729' : '#ffffff'
  const border = isDark ? '#213452' : '#dce2eb'
  const emptyColor = isDark ? '#213452' : '#e2e8f0'

  if (totalCount.value === 0) {
    chart.setOption(
      {
        backgroundColor: 'transparent',
        tooltip: { show: false },
        graphic: {
          type: 'text',
          left: 'center',
          top: 'center',
          style: { text: '0', fill: textMuted, fontSize: 18, fontWeight: 700 },
        },
        series: [
          {
            type: 'pie',
            radius: ['62%', '84%'],
            silent: true,
            label: { show: false },
            animation: false,
            itemStyle: { color: emptyColor },
            data: [{ value: 1 }],
          },
        ],
      },
      true,
    )
    return
  }

  chart.setOption(
    {
      backgroundColor: 'transparent',
      tooltip: {
        trigger: 'item',
        backgroundColor: bgSurface,
        borderColor: border,
        textStyle: { color: textPrimary, fontSize: 12 },
      },
      graphic: {
        type: 'text',
        left: 'center',
        top: 'center',
        style: {
          text: `${formatNumber(totalCount.value)}\n${t('topThreatsUnit')}`,
          textAlign: 'center',
          fill: textPrimary,
          fontSize: 12.5,
          fontWeight: 700,
          lineHeight: 16,
        },
      },
      series: [
        {
          type: 'pie',
          radius: ['62%', '84%'],
          itemStyle: { borderColor: bgSurface, borderWidth: 2, borderRadius: 3 },
          label: { show: false },
          data: entries.value.map((e) => ({
            value: e.count,
            name: e.name,
            itemStyle: { color: e.color },
          })),
        },
      ],
    },
    true,
  )
}

function scheduleResize() {
  if (rafId !== null) cancelAnimationFrame(rafId)
  rafId = requestAnimationFrame(() => {
    chart?.resize()
    rafId = null
  })
}

watch([entries, resolvedTheme, locale], () => nextTick(() => {
  renderChart()
  scheduleResize()
}), { deep: true })

onMounted(() => {
  nextTick(() => {
    renderChart()
    scheduleResize()
  })
  window.addEventListener('resize', scheduleResize)
})

onUnmounted(() => {
  window.removeEventListener('resize', scheduleResize)
  if (rafId !== null) cancelAnimationFrame(rafId)
  chart?.dispose()
  chart = null
})
</script>

<template>
  <SectionPanel :title="t('topThreatsTitle')" padded>
    <div class="flex flex-col items-center gap-3">
      <div ref="chartEl" class="w-32 h-32 shrink-0"></div>
      <div class="w-full min-w-0 space-y-1.5 text-[12px]">
        <div
          v-for="item in entries"
          :key="item.name"
          class="flex items-center justify-between gap-2"
        >
          <span class="flex items-center gap-2 min-w-0" style="color: var(--text-secondary)">
            <span class="w-2 h-2 rounded-full shrink-0" :style="{ backgroundColor: item.color }" />
            <span class="font-mono-tech text-[11px] leading-tight break-words" :title="item.name">{{ item.name }}</span>
          </span>
          <span class="font-semibold tabular-nums shrink-0" style="color: var(--text-primary)">
            {{ item.pct }}%
          </span>
        </div>
        <div v-if="!entries.length" class="text-center py-3" style="color: var(--text-muted)">
          {{ t('chartEmpty') }}
        </div>
      </div>
    </div>
  </SectionPanel>
</template>
