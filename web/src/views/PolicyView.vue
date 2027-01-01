<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import PolicyReloadCard from '../components/policy/PolicyReloadCard.vue'
import ContainmentCard from '../components/policy/ContainmentCard.vue'
import PolicyRulesCard from '../components/policy/PolicyRulesCard.vue'
import AllowlistCard from '../components/policy/AllowlistCard.vue'
import AlertWebhookCard from '../components/policy/AlertWebhookCard.vue'
import JoinTokensCard from '../components/policy/JoinTokensCard.vue'
import AdminAuditCard from '../components/policy/AdminAuditCard.vue'
import DesktopBridgeCard from '../components/policy/DesktopBridgeCard.vue'
import BundleHistoryCard from '../components/policy/BundleHistoryCard.vue'
import FleetNodesCard from '../components/policy/FleetNodesCard.vue'
import { useI18n } from '../i18n'
import type {
  AdminAuditLogItem,
  AgentNodeItem,
  AlertWebhookItem,
  AllowlistItem,
  BundleHistoryItem,
  JoinTokenItem,
  NodeStatus,
  PolicyRuleItem,
  TransportAdapter,
} from '../transport/adapter'

const props = defineProps<{
  adapter: TransportAdapter
  status: NodeStatus
  bundleHistory: BundleHistoryItem[]
  agents: AgentNodeItem[]
}>()

const emit = defineEmits<{
  reload: [path: string]
  broadcast: []
  isolate: [sessionId: string]
  togglePanic: []
  refreshFleet: []
}>()

const { t } = useI18n()

const rules = ref<PolicyRuleItem[]>([])
const allowlist = ref<AllowlistItem[]>([])
const webhookCfg = ref<AlertWebhookItem>({ url: '', enabled: false, min_severity: 4, cooldown_secs: 60 })
const tokens = ref<JoinTokenItem[]>([])
const auditLogs = ref<AdminAuditLogItem[]>([])

async function loadGovernance() {
  try {
    const [r, al, wh, tok, logs] = await Promise.all([
      props.adapter.listPolicyRules(),
      props.adapter.listAllowlist().catch(() => allowlist.value),
      props.adapter.getAlertWebhook().catch(() => webhookCfg.value),
      props.adapter.listJoinTokens(),
      props.adapter.listAdminAuditLogs(50),
    ])
    rules.value = r
    allowlist.value = al
    webhookCfg.value = wh
    tokens.value = tok
    auditLogs.value = logs
  } catch {
    // Offline/local fallback gracefully keeps cards empty.
  }
}

async function handleNodeCommand(
  agentId: string,
  type: 'RELOAD_BUNDLE' | 'PANIC_TOGGLE' | 'SET_MODE',
  extra?: { mode?: string },
) {
  try {
    const payload = type === 'PANIC_TOGGLE'
      ? { enabled: true, mode: 'block_all' }
      : extra
    const res = await props.adapter.sendAgentCommand(agentId, type, payload)
    if (res.ok) ElMessage.success(t('govNodeCmdSentMsg', { agent: agentId, type }))
    await loadGovernance()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleNodeDelete(agentId: string) {
  try {
    await props.adapter.deleteAgent(agentId)
    ElMessage.success(t('govNodeDeletedMsg', { agent: agentId }))
    emit('refreshFleet')
    await loadGovernance()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

function handlePublished() {
  emit('refreshFleet')
  void loadGovernance()
}

onMounted(() => {
  void loadGovernance()
})
</script>

<template>
  <div class="space-y-6">
    <section class="grid grid-cols-1 lg:grid-cols-2 gap-6">
      <PolicyReloadCard
        :status="status"
        @reload="(p) => emit('reload', p)"
        @broadcast="emit('broadcast')"
      />
      <ContainmentCard
        :status="status"
        @isolate="(sid) => emit('isolate', sid)"
        @toggle-panic="emit('togglePanic')"
      />
    </section>

    <PolicyRulesCard
      :rules="rules"
      :adapter="adapter"
      @changed="loadGovernance"
      @published="handlePublished"
    />

    <AllowlistCard
      :entries="allowlist"
      :adapter="adapter"
      @changed="loadGovernance"
    />

    <AlertWebhookCard
      :config="webhookCfg"
      :adapter="adapter"
      @saved="(cfg) => (webhookCfg = cfg)"
    />

    <FleetNodesCard
      :agents="agents"
      @command="handleNodeCommand"
      @remove="handleNodeDelete"
    />

    <JoinTokensCard
      :tokens="tokens"
      :adapter="adapter"
      @changed="loadGovernance"
    />

    <BundleHistoryCard
      :history="bundleHistory"
      :active-etag="status.bundleEtag"
      :adapter="adapter"
      @rolled-back="handlePublished"
    />

    <AdminAuditCard :logs="auditLogs" />

    <DesktopBridgeCard :adapter="adapter" />
  </div>
</template>
