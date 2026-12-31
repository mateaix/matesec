<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import * as echarts from 'echarts'
import SectionPanel from '../common/SectionPanel.vue'
import { useTheme } from '../../composables/useTheme'
import { useI18n } from '../../i18n'
import { buildTrendSeries } from '../../utils/security'
import type { NodeStatus, SecurityEvent } from '../../transport/adapter'

const props = defineProps<{
  status: NodeStatus
  events: SecurityEvent[]
}>()

const { resolvedTheme } = useTheme()
const { locale, t, formatNumber } = useI18n()

const trendEl = ref<HTMLDivElement | null>(null)
const donutEl = ref<HTMLDivElement | null>(null)
let trendChart: echarts.ECharts | null = null
let donutChart: echarts.ECharts | null = null
let rafId: number | null = null

const totalDecisions = computed(
  () =>
    props.status.allowedTotal +
    props.status.tarpittedTotal +
    props.status.blockedTotal +
    props.status.honeyLootHits,
)

const onlinePct = computed(() => (props.status.agentCount > 0 ? 100 : 0))

const decisionItems = computed(() => [
  { label: t('actionAllow'), value: props.status.allowedTotal, color: 'var(--status-allow)' },
  { label: t('actionTarpit'), value: props.status.tarpittedTotal, color: 'var(--status-tarpit)' },
  { label: t('actionBlock'), value: props.status.blockedTotal, color: 'var(--status-block)' },
  { label: t('actionHoneyLoot'), value: props.status.honeyLootHits, color: 'var(--status-honey)' },
])

function renderCharts() {
  const isDark = resolvedTheme.value === 'dark'
  const textPrimary = isDark ? '#f8fafc' : '#0b1220'
  const textMuted = isDark ? '#94a8c4' : '#5e7087'
  const border = isDark ? '#213452' : '#dce2eb'
  const bgSurface = isDark ? '#0e1729' : '#ffffff'

  if (trendEl.value) {
    if (!trendChart) trendChart = echarts.init(trendEl.value)
    const series = buildTrendSeries(props.events)
    if (!series.labels.length) {
      trendChart.setOption(
        {
          backgroundColor: 'transparent',
          xAxis: { show: false },
          yAxis: { show: false },
          series: [],
          graphic: { type: 'text', left: 'center', top: 'middle', style: { text: t('chartEmpty'), fill: textMuted, fontSize: 12 } },
        },
        true,
      )
    } else {
      trendChart.setOption(
        {
          backgroundColor: 'transparent',
          tooltip: { trigger: 'axis', backgroundColor: bgSurface, borderColor: border, textStyle: { color: textPrimary, fontSize: 12 } },
          legend: { top: 0, right: 0, textStyle: { color: textMuted, fontSize: 11 }, itemWidth: 10, itemHeight: 10 },
          grid: { top: 28, bottom: 22, left: 6, right: 10, containLabel: true },
          xAxis: { type: 'category', data: series.labels, axisLabel: { color: textMuted, fontSize: 10.5 }, axisLine: { lineStyle: { color: border } } },
          yAxis: { type: 'value', minInterval: 1, axisLabel: { color: textMuted, fontSize: 10.5 }, splitLine: { lineStyle: { color: border } } },
          series: [
            {
              name: t('trendIntercepted'),
              type: 'line',
              smooth: true,
              data: series.intercepted,
              lineStyle: { color: '#3b82f6', width: 2 },
              itemStyle: { color: '#3b82f6' },
              areaStyle: { color: 'rgba(59, 130, 246, 0.16)' },
            },
            {
              name: t('trendAllowed'),
              type: 'line',
              smooth: true,
              data: series.allowed,
              lineStyle: { color: '#a78bfa', width: 2 },
              itemStyle: { color: '#a78bfa' },
              areaStyle: { color: 'rgba(167, 139, 250, 0.1)' },
            },
          ],
        },
        true,
      )
    }
    trendChart.resize()
  }

  if (donutEl.value) {
    if (!donutChart) donutChart = echarts.init(donutEl.value)
    const total = totalDecisions.value
    donutChart.setOption(
      {
        backgroundColor: 'transparent',
        tooltip: total ? { trigger: 'item', backgroundColor: bgSurface, borderColor: border, textStyle: { color: textPrimary, fontSize: 12 } } : { show: false },
        graphic: {
          type: 'text',
          left: 'center',
          top: 'center',
          style: { text: formatNumber(total), fill: textPrimary, fontSize: 18, fontWeight: 700 },
        },
        series: [
          {
            type: 'pie',
            radius: ['62%', '84%'],
            label: { show: false },
            silent: total === 0,
            itemStyle: { borderColor: bgSurface, borderWidth: 2 },
            data: total
              ? [
                  { value: props.status.allowedTotal, name: t('actionAllow'), itemStyle: { color: '#10b981' } },
                  { value: props.status.tarpittedTotal, name: t('actionTarpit'), itemStyle: { color: '#f59e0b' } },
                  { value: props.status.blockedTotal, name: t('actionBlock'), itemStyle: { color: '#ef4444' } },
                  { value: props.status.honeyLootHits, name: t('actionHoneyLoot'), itemStyle: { color: '#a78bfa' } },
                ].filter((d) => d.value > 0)
              : [{ value: 1, itemStyle: { color: isDark ? '#1c2c47' : '#e2e8f0' } }],
          },
        ],
      },
      true,
    )
    donutChart.resize()
  }
}

function scheduleResize() {
  if (rafId !== null) cancelAnimationFrame(rafId)
  rafId = requestAnimationFrame(() => {
    trendChart?.resize()
    donutChart?.resize()
    rafId = null
  })
}

watch([() => props.status, () => props.events, resolvedTheme, locale], () => nextTick(() => {
  renderCharts()
  scheduleResize()
}), { deep: true })
onMounted(() => {
  nextTick(() => {
    renderCharts()
    scheduleResize()
  })
  window.addEventListener('resize', scheduleResize)
})
onUnmounted(() => {
  window.removeEventListener('resize', scheduleResize)
  if (rafId !== null) cancelAnimationFrame(rafId)
  trendChart?.dispose()
  donutChart?.dispose()
})
</script>

<template>
  <section class="grid grid-cols-1 lg:grid-cols-3 gap-4">
    <!-- Trend Line Chart -->
    <SectionPanel :title="t('trendTitle')" padded>
      <div ref="trendEl" class="h-44 w-full"></div>
    </SectionPanel>

    <!-- Decision Outcome Donut -->
    <SectionPanel :title="t('disposalTitle')" padded>
      <div class="flex items-center gap-4 h-44">
        <div ref="donutEl" class="w-32 h-32 shrink-0"></div>
        <div class="flex-1 space-y-2 text-[12.5px]">
          <div
            v-for="item in decisionItems"
            :key="item.label"
            class="flex items-center justify-between gap-2"
          >
            <span class="flex items-center gap-2" style="color: var(--text-secondary)">
              <span class="w-2.5 h-2.5 rounded-full" :style="{ backgroundColor: item.color }" />
              <span>{{ item.label }}</span>
            </span>
            <span class="font-semibold tabular-nums" style="color: var(--text-primary)">
              {{ formatNumber(item.value) }}
            </span>
          </div>
        </div>
      </div>
    </SectionPanel>

    <!-- Node & Shield Health -->
    <SectionPanel :title="t('nodeStatusTitle')" padded>
      <div class="space-y-3.5 h-44 flex flex-col justify-center">
        <div>
          <div class="flex items-center justify-between text-[12.5px] mb-1.5">
            <span style="color: var(--text-secondary)">{{ t('nodeOnlineLabel') }}</span>
            <span class="font-semibold tabular-nums" style="color: var(--status-allow)">
              {{ formatNumber(status.agentCount) }} ({{ onlinePct }}%)
            </span>
          </div>
          <el-progress :percentage="onlinePct" :stroke-width="7" :show-text="false" color="var(--status-allow)" />
        </div>

        <div class="grid grid-cols-2 gap-3 pt-2 hairline-t text-[12px]">
          <div>
            <div style="color: var(--text-muted)">{{ t('kpiLatency') }}</div>
            <div class="text-[16px] font-semibold mt-0.5 tabular-nums" style="color: var(--accent-text)">
              {{ formatNumber(status.avgDecisionUs) }}µs
            </div>
          </div>
          <div>
            <div style="color: var(--text-muted)">{{ t('kpiShieldCount') }}</div>
            <div class="text-[16px] font-semibold mt-0.5 tabular-nums" style="color: var(--status-honey)">
              {{ formatNumber(status.dlpRedactionsTotal + status.mcpPoisoningBlocked) }}
            </div>
          </div>
        </div>
      </div>
    </SectionPanel>
  </section>
</template>
