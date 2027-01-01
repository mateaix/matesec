import type { ModelSpecItem, ProviderPresetItem, SecuritySlmItem } from '../transport/adapter'

export interface DualRegionEndpoint {
  cnUrl: string
  intlUrl: string
}

export const DUAL_REGION_ENDPOINTS: Record<string, DualRegionEndpoint> = {
  dashscope: {
    cnUrl: 'https://dashscope.aliyuncs.com/compatible-mode/v1',
    intlUrl: 'https://dashscope-intl.aliyuncs.com/compatible-mode/v1',
  },
  'kimi-cn': {
    cnUrl: 'https://api.moonshot.cn/v1',
    intlUrl: 'https://api.moonshot.ai/v1',
  },
  'zhipu-cn': {
    cnUrl: 'https://open.bigmodel.cn/api/paas/v4',
    intlUrl: 'https://api.z.ai/api/paas/v4',
  },
  'minimax-cn': {
    cnUrl: 'https://api.minimaxi.com/v1',
    intlUrl: 'https://api.minimax.io/v1',
  },
  'siliconflow-cn': {
    cnUrl: 'https://api.siliconflow.cn/v1',
    intlUrl: 'https://api.siliconflow.com/v1',
  },
  'volcengine-cn': {
    cnUrl: 'https://ark.cn-beijing.volces.com/api/v3',
    intlUrl: 'https://ark.ap-southeast.bytepluses.com/api/v3',
  },
}

export function getSlmRegion(slm: SecuritySlmItem): 'cn' | 'global' {
  const vendor = (slm.vendor || '').toLowerCase()
  if (vendor.includes('alibaba') || vendor.includes('qwen') || vendor.includes('baai')) {
    return 'cn'
  }
  return 'global'
}

export interface ProviderSaveOptions {
  probeAfterSave: boolean
  autoSetPrimary: boolean
  autoSetFast: boolean
  keepOfflineFallback: boolean
}

export interface ScenarioPreset {
  id: 'intranet' | 'cn-value' | 'cn-enterprise' | 'multi-model'
  region: 'local' | 'cn' | 'all'
  providerIds: string[]
  accent: 'success' | 'warning' | 'primary' | 'info'
}

export const SCENARIO_PRESETS: ScenarioPreset[] = [
  {
    id: 'intranet',
    region: 'local',
    providerIds: ['ollama', 'vllm', 'lmstudio', 'custom-openai'],
    accent: 'success',
  },
  {
    id: 'cn-value',
    region: 'cn',
    providerIds: ['deepseek', 'siliconflow-cn', 'modelscope', 'xiaomi-mimo'],
    accent: 'warning',
  },
  {
    id: 'cn-enterprise',
    region: 'cn',
    providerIds: ['dashscope', 'volcengine-cn', 'tencent-hunyuan', 'qianfan', 'iflytek-spark', 'baichuan'],
    accent: 'primary',
  },
  {
    id: 'multi-model',
    region: 'all',
    providerIds: ['tencent-token-plan', 'tencent-hai', 'zhipu-cn', 'kimi-cn', 'minimax-cn', 'stepfun', 'openrouter', 'opencode-zen'],
    accent: 'info',
  },
]

const PROVIDER_ZH_DESC: Record<string, string> = {
  'offline-heuristic': '内置离线启发式引擎，零外网、零显卡即可保障毫秒级主动防御。',
  ollama: '个人电脑或内网一键本地运行开源大模型，数据不出域。',
  vllm: '内网 GPU 集群高吞吐部署方案，适合政企安全运营中心并发研判。',
  lmstudio: '桌面端免折腾加载量化模型，适合 macOS / CPU 本地验证。',
  'custom-openai': '兼容 OneAPI、NewAPI、LiteLLM 或企业自建统一 AI 网关。',
  deepseek: '高性价比国产推理标杆，适合告警根因分析与策略生成。',
  dashscope: '阿里云通义千问全系模型与向量检索，国内直连稳定合规。',
  'volcengine-cn': '字节豆包旗舰与托管版 DeepSeek，低延迟高并发适合实时初筛。',
  'zhipu-cn': 'GLM-5 / 4.7 深度思考与 Flash 极速版，兼具向量检索能力。',
  'kimi-cn': '超长上下文擅长关联海量网关审计日志与多轮攻击链路。',
  'minimax-cn': '百万级上下文与强推理能力，适合长日志取证与报告生成。',
  'tencent-hunyuan': '腾讯云混元直连通道，覆盖极速分流、深度推理与向量检索。',
  'tencent-token-plan': '一套套餐通调 DeepSeek V4、Kimi、GLM-5 与混元，省心省成本。',
  'tencent-hai': '腾讯云托管模型算力中心，开箱调用主流开源与商用旗舰。',
  'siliconflow-cn': '国内高速开源推理聚合，自带 DeepSeek R1/V3 与 BGE-M3 向量。',
  modelscope: '魔搭社区 API 推理，提供免费额度，适合开发测试与 PoC 验证。',
  qianfan: '百度智能云千帆企业通道，支持文心 4.5 / X1 推理与中文向量。',
  'iflytek-spark': '讯飞星火官方兼容接口，兼顾政企安全合规与轻量极速筛选。',
  'xiaomi-mimo': '轻量化推理与极速 Flash 模型，适合高频网关实时初筛。',
  stepfun: '阶跃星辰长文本与 R1-V 推理模型，适合复杂攻击链复盘。',
  baichuan: '百川企业级对话与中文语义向量模型，适合知识库检索增强。',
  openai: 'GPT-5、GPT-4.1 与 o4-mini 国际旗舰，适合跨境团队深度研判。',
  anthropic: 'Claude Sonnet / Opus 4 长思考预算，擅长复杂漏洞与代码审计。',
  gemini: '百万级上下文窗口，擅长一次性梳理完整网关抓包与审计日志。',
  groq: 'LPU 超低延迟推理加速，适合毫秒级告警分流与工具护栏校验。',
  xai: 'Grok 3 / Mini 推理模型，标准 OpenAI 协议即填即用。',
  openrouter: '一站式多厂商容灾路由网关，一个密钥灵活切换全球主流模型。',
  'opencode-zen': '精选多模型编码与安全分析网关，直通 Claude 4.6 与 DeepSeek V4。',
}

const PROVIDER_ZH_TW_DESC: Record<string, string> = {
  'offline-heuristic': '內建離線啟發式引擎，免外網免顯卡即可維持毫秒級主動防禦。',
  ollama: '個人電腦或內網一鍵本機執行開源大模型，資料不離域。',
  vllm: '內網 GPU 叢集高吞吐部署方案，適合企業安全營運中心併發研判。',
  lmstudio: '桌面端輕鬆載入量化模型，適合 macOS / CPU 本機驗證。',
  'custom-openai': '相容 OneAPI、NewAPI、LiteLLM 或企業自建統一 AI 閘道。',
  deepseek: '高性價比推理標竿，適合告警根因分析與規則建議產生。',
  dashscope: '阿里雲通義千問全系列模型與向量檢索，連線穩定合規。',
  'volcengine-cn': '豆包旗艦與託管版 DeepSeek，低延遲高併發適合即時初篩。',
  'zhipu-cn': 'GLM-5 / 4.7 深度思考與 Flash 極速版，兼備向量檢索能力。',
  'kimi-cn': '超長上下文擅長關聯大量閘道稽核日誌與多輪攻擊鏈路。',
  'minimax-cn': '百萬級上下文與強推理能力，適合長日誌取證與報告產生。',
  'tencent-hunyuan': '騰訊雲混元直連通道，涵蓋極速分流、深度推理與向量檢索。',
  'tencent-token-plan': '一套方案通調 DeepSeek V4、Kimi、GLM-5 與混元，靈活省成本。',
  'tencent-hai': '騰訊雲託管模型中心，開箱呼叫主流開源與商用旗艦。',
  'siliconflow-cn': '高速開源推理聚合平台，內建 DeepSeek R1/V3 與 BGE-M3 向量。',
  modelscope: '魔搭社群 API 推理，提供免費額度，適合測試與 PoC 驗證。',
  qianfan: '百度智慧雲千帆企業通道，支援文心 4.5 / X1 與中文向量。',
  'iflytek-spark': '訊飛星火官方相容介面，兼顧政企合規與輕量極速篩選。',
  'xiaomi-mimo': '輕量化推理與極速 Flash 模型，適合高頻閘道即時初篩。',
  stepfun: '階躍星辰長文本與 R1-V 推理模型，適合複雜攻擊鏈覆盤。',
  baichuan: '百川企業級對話與中文語意向量模型，適合知識庫檢索增強。',
  openai: 'GPT-5、GPT-4.1 與 o4-mini 國際旗艦，適合跨國團隊深度研判。',
  anthropic: 'Claude Sonnet / Opus 4 長思考預算，擅長複雜漏洞與程式碼稽核。',
  gemini: '百萬級上下文視窗，適合一次梳理完整閘道封包與稽核日誌。',
  groq: 'LPU 超低延遲推理加速，適合毫秒級告警分流與工具護欄校驗。',
  xai: 'Grok 3 / Mini 推理模型，標準 OpenAI 協定即填即用。',
  openrouter: '一站式多廠商容災路由閘道，單一金鑰切換全球主流模型。',
  'opencode-zen': '精選多模型分析閘道，直通 Claude 4.6 與 DeepSeek V4。',
}

export function getLocalizedPresetDescription(preset: ProviderPresetItem, locale: string): string {
  if (locale === 'zh-CN') return PROVIDER_ZH_DESC[preset.id] ?? preset.description
  if (locale === 'zh-TW') return PROVIDER_ZH_TW_DESC[preset.id] ?? PROVIDER_ZH_DESC[preset.id] ?? preset.description
  return preset.description
}

export function pickRecommendedModels(models: ModelSpecItem[]): {
  primary?: ModelSpecItem
  fast?: ModelSpecItem
  embedding?: ModelSpecItem
} {
  const embedding = models.find((m) => m.capabilities?.includes('embedding'))
  const chatModels = models.filter(
    (m) => !(m.capabilities?.length === 1 && m.capabilities[0] === 'embedding') && m.max_output_tokens !== 0,
  )
  const pool = chatModels.length ? chatModels : models
  const primary =
    pool.find((m) => m.supports_reasoning || m.capabilities?.includes('reasoning')) ??
    pool[0]
  const fast =
    pool.find((m) => {
      const id = m.id.toLowerCase()
      return (
        m.capabilities?.includes('fast') ||
        id.includes('flash') ||
        id.includes('turbo') ||
        id.includes('lite') ||
        id.includes('mini') ||
        id.includes('chat')
      )
    }) ?? primary
  return { primary, fast, embedding }
}
