<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import * as echarts from 'echarts'
import SectionPanel from '../common/SectionPanel.vue'
import { useTheme } from '../../composables/useTheme'
import { useI18n } from '../../i18n'
import type { NodeStatus, SecurityEvent } from '../../transport/adapter'

const props = defineProps<{
  status: NodeStatus
  events: SecurityEvent[]
}>()

const { resolvedTheme } = useTheme()
const { locale, t, formatNumber, localizeStage } = useI18n()

const decisionChartEl = ref<HTMLDivElement | null>(null)
const stageChartEl = ref<HTMLDivElement | null>(null)
let decisionChart: echarts.ECharts | null = null
let stageChart: echarts.ECharts | null = null

const totalDecisions = computed(
  () =>
    props.status.allowedTotal +
    props.status.tarpittedTotal +
    props.status.blockedTotal +
    props.status.honeyLootHits,
)

const stageCounts = computed(() => {
  const counts = new Map<string, number>()
  for (const ev of props.events) {
    const label = localizeStage(ev.stage)
    counts.set(label, (counts.get(label) ?? 0) + 1)
  }
  return Array.from(counts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6)
})

function cssVar(name: string): string {
  if (typeof window === 'undefined') return ''
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim()
}

function renderCharts() {
  const textPrimary = cssVar('--text-primary')
  const textMuted = cssVar('--text-muted')
  const bgSurface = cssVar('--bg-surface')
  const borderHairline = cssVar('--border-hairline')
  const cAllow = cssVar('--status-allow')
  const cTarpit = cssVar('--status-tarpit')
  const cBlock = cssVar('--status-block')
  const cHoney = cssVar('--status-honey')
  const cAccent = cssVar('--accent')
  const cEmpty = resolvedTheme.value === 'dark' ? '#1e2c42' : '#e2e8f0'

  if (decisionChartEl.value) {
    if (!decisionChart) decisionChart = echarts.init(decisionChartEl.value)
    const total = totalDecisions.value
    if (total === 0) {
      decisionChart.setOption(
        {
          backgroundColor: 'transparent',
          tooltip: { show: false },
          legend: {
            bottom: 0,
            textStyle: { color: textMuted, fontSize: 11 },
            itemWidth: 10,
            itemHeight: 10,
            data: [t('actionAllow'), t('actionTarpit'), t('actionBlock'), t('actionHoneyLoot')],
          },
          graphic: {
            type: 'text',
            left: 'center',
            top: '37%',
            style: {
              text: `${formatNumber(0)}\n${t('chartEmpty')}`,
              textAlign: 'center',
              fill: textMuted,
              fontSize: 12,
              fontWeight: 500,
              lineHeight: 18,
            },
          },
          series: [
            {
              name: t('chartSeriesName'),
              type: 'pie',
              radius: ['54%', '74%'],
              center: ['50%', '43%'],
              silent: true,
              label: { show: false },
              animation: false,
              itemStyle: { color: cEmpty },
              data: [{ value: 1, name: t('chartEmpty') }],
            },
          ],
        },
        true,
      )
    } else {
      decisionChart.setOption(
        {
          backgroundColor: 'transparent',
          animationDurationUpdate: 220,
          tooltip: {
            show: true,
            trigger: 'item',
            backgroundColor: bgSurface,
            borderColor: borderHairline,
            textStyle: { color: textPrimary, fontSize: 12 },
          },
          legend: {
            bottom: 0,
            textStyle: { color: textMuted, fontSize: 11 },
            itemWidth: 10,
            itemHeight: 10,
          },
          graphic: {
            type: 'text',
            left: 'center',
            top: '39%',
            style: {
              text: formatNumber(total),
              textAlign: 'center',
              fill: textPrimary,
              fontSize: 21,
              fontWeight: 700,
            },
          },
          series: [
            {
              name: t('chartSeriesName'),
              type: 'pie',
              radius: ['54%', '74%'],
              center: ['50%', '43%'],
              itemStyle: {
                borderRadius: 4,
                borderColor: bgSurface,
                borderWidth: 2,
              },
              label: { show: false },
              data: [
                { value: props.status.allowedTotal, name: t('actionAllow'), itemStyle: { color: cAllow } },
                { value: props.status.tarpittedTotal, name: t('actionTarpit'), itemStyle: { color: cTarpit } },
                { value: props.status.blockedTotal, name: t('actionBlock'), itemStyle: { color: cBlock } },
                { value: props.status.honeyLootHits, name: t('actionHoneyLoot'), itemStyle: { color: cHoney } },
              ].filter((d) => d.value > 0),
            },
          ],
        },
        true,
      )
    }
    decisionChart.resize()
  }

  if (stageChartEl.value) {
    if (!stageChart) stageChart = echarts.init(stageChartEl.value)
    const rows = stageCounts.value
    if (rows.length === 0) {
      stageChart.setOption(
        {
          backgroundColor: 'transparent',
          xAxis: { show: false },
          yAxis: { show: false },
          series: [],
          graphic: {
            type: 'text',
            left: 'center',
            top: 'middle',
            style: {
              text: t('chartEmpty'),
              fill: textMuted,
              fontSize: 12,
              fontWeight: 500,
            },
          },
        },
        true,
      )
    } else {
      const reversed = [...rows].reverse()
      stageChart.setOption(
        {
          backgroundColor: 'transparent',
          animationDurationUpdate: 220,
          grid: { top: 10, bottom: 26, left: 8, right: 24, containLabel: true },
          tooltip: {
            trigger: 'axis',
            axisPointer: { type: 'shadow' },
            backgroundColor: bgSurface,
            borderColor: borderHairline,
            textStyle: { color: textPrimary, fontSize: 12 },
          },
          xAxis: {
            type: 'value',
            minInterval: 1,
            axisLabel: { color: textMuted, fontSize: 11 },
            splitLine: { lineStyle: { color: borderHairline } },
          },
          yAxis: {
            type: 'category',
            data: reversed.map((r) => r[0]),
            axisLine: { lineStyle: { color: borderHairline } },
            axisTick: { show: false },
            axisLabel: { color: textPrimary, fontSize: 11.5 },
          },
          series: [
            {
              name: t('chartStageSeriesName'),
              type: 'bar',
              barMaxWidth: 18,
              itemStyle: { color: cAccent, borderRadius: [0, 4, 4, 0] },
              data: reversed.map((r) => r[1]),
            },
          ],
        },
        true,
      )
    }
    stageChart.resize()
  }
}

function handleResize() {
  decisionChart?.resize()
  stageChart?.resize()
}

watch(
  [() => props.status, () => props.events, resolvedTheme, locale],
  () => {
    nextTick(() => renderCharts())
  },
  { deep: true },
)

onMounted(() => {
  nextTick(() => renderCharts())
  window.addEventListener('resize', handleResize)
})

onUnmounted(() => {
  window.removeEventListener('resize', handleResize)
  decisionChart?.dispose()
  decisionChart = null
  stageChart?.dispose()
  stageChart = null
})
</script>

<template>
  <section class="grid grid-cols-1 lg:grid-cols-2 gap-6">
    <SectionPanel :title="t('chartDecisionTitle')" padded>
      <div ref="decisionChartEl" class="h-64 w-full"></div>
    </SectionPanel>

    <SectionPanel :title="t('chartStageTitle')" padded>
      <div ref="stageChartEl" class="h-64 w-full"></div>
    </SectionPanel>
  </section>
</template>
