import openaiLogo from './openai.png'
import anthropicLogo from './anthropic.png'
import geminiLogo from './gemini.png'
import deepseekLogo from './deepseek.png'
import dashscopeLogo from './dashscope.png'
import volcesLogo from './volces.svg'
import zhipuLogo from './zhipu.png'
import moonshotLogo from './moonshot.webp'
import minimaxLogo from './minimax.png'
import hunyuanLogo from './hunyuan.svg'
import tencentTokenPlanLogo from './tencent-token-plan.png'
import tencentCodingPlanLogo from './tencent-coding-plan.png'
import siliconLogo from './silicon.png'
import modelscopeLogo from './modelscope.png'
import qianfanLogo from './qianfan.svg'
import iflytekLogo from './iflytek.svg'
import mimoLogo from './mimo.svg'
import stepfunLogo from './stepfun.svg'
import baichuanLogo from './baichuan.svg'
import groqLogo from './groq.png'
import xaiLogo from './xai.svg'
import openrouterLogo from './openrouter.png'
import opencodeLogo from './opencode.svg'
import ollamaLogo from './ollama.png'
import vllmLogo from './vllm.svg'
import lmstudioLogo from './lmstudio.svg'
import customProviderLogo from './custom-provider.svg'

export const PROVIDER_LOGOS: Record<string, string> = {
  // Local / Private / Intranet
  ollama: ollamaLogo,
  vllm: vllmLogo,
  lmstudio: lmstudioLogo,
  'custom-openai': customProviderLogo,
  // Domestic CN (16)
  deepseek: deepseekLogo,
  dashscope: dashscopeLogo,
  'volcengine-cn': volcesLogo,
  'zhipu-cn': zhipuLogo,
  'kimi-cn': moonshotLogo,
  'minimax-cn': minimaxLogo,
  'tencent-hunyuan': hunyuanLogo,
  'tencent-token-plan': tencentTokenPlanLogo,
  'tencent-hai': tencentCodingPlanLogo,
  'siliconflow-cn': siliconLogo,
  modelscope: modelscopeLogo,
  qianfan: qianfanLogo,
  'iflytek-spark': iflytekLogo,
  'xiaomi-mimo': mimoLogo,
  stepfun: stepfunLogo,
  baichuan: baichuanLogo,
  // Global Cloud & Aggregators (7)
  openai: openaiLogo,
  anthropic: anthropicLogo,
  gemini: geminiLogo,
  groq: groqLogo,
  xai: xaiLogo,
  openrouter: openrouterLogo,
  'opencode-zen': opencodeLogo,
}

export function getProviderLogo(idOrPresetId?: string): string | undefined {
  if (!idOrPresetId) return undefined
  if (PROVIDER_LOGOS[idOrPresetId]) return PROVIDER_LOGOS[idOrPresetId]
  const base = idOrPresetId.split('-')[0]
  if (PROVIDER_LOGOS[base]) return PROVIDER_LOGOS[base]
  const aliases: Record<string, string> = {
    aliyun: dashscopeLogo,
    volcengine: volcesLogo,
    zhipu: zhipuLogo,
    kimi: moonshotLogo,
    moonshot: moonshotLogo,
    minimax: minimaxLogo,
    tencent: tencentTokenPlanLogo,
    siliconflow: siliconLogo,
    iflytek: iflytekLogo,
    xiaomi: mimoLogo,
    opencode: opencodeLogo,
    custom: customProviderLogo,
  }
  return aliases[base]
}
