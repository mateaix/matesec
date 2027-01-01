import qianxinLogo from './qianxin.png'
import sangforLogo from './sangfor.png'
import nsfocusLogo from './nsfocus.png'
import venustechLogo from './venustech.png'
import dbappLogo from './dbapp.png'
import huaweiLogo from './huawei.svg'
import aliyunLogo from './aliyun.svg'
import tencentLogo from './tencent.svg'
import safelineLogo from './safeline.svg'
import qihoo360Logo from './qihoo360.svg'
import hillstoneLogo from './hillstone.png'
import topsecLogo from './topsec.png'
import asiainfoLogo from './asiainfo.png'
import crowdstrikeLogo from './crowdstrike.svg'
import paloaltoLogo from './paloalto.svg'
import microsoftLogo from './microsoft.svg'
import splunkLogo from './splunk.svg'
import cloudflareLogo from './cloudflare.svg'
import fortinetLogo from './fortinet.svg'
import wizLogo from './wiz.svg'
import datadogLogo from './datadog.svg'
import elasticLogo from './elastic.svg'
import sentineloneLogo from './sentinelone.png'
import snykLogo from './snyk.svg'
import wazuhLogo from './wazuh.svg'
import falcoLogo from './falco.svg'
import suricataLogo from './suricata.png'
import trivyLogo from './trivy.png'

export const VENDOR_LOGOS: Record<string, string> = {
  // 15 Domestic (CN)
  'qianxin-tianyan': qianxinLogo,
  'qianxin-tianqing': qianxinLogo,
  'sangfor-sip': sangforLogo,
  'sangfor-atrust': sangforLogo,
  'nsfocus-isop': nsfocusLogo,
  'venustech-taihe': venustechLogo,
  'dbapp-ailpha': dbappLogo,
  'huawei-hisec': huaweiLogo,
  'aliyun-sas': aliyunLogo,
  'tencent-soc': tencentLogo,
  'chaitin-safeline': safelineLogo,
  '360-brain': qihoo360Logo,
  'hillstone-xdr': hillstoneLogo,
  'topsec-kunlun': topsecLogo,
  'asiainfo-trustone': asiainfoLogo,
  // 11 Global
  'crowdstrike-falcon': crowdstrikeLogo,
  'paloalto-xsiam': paloaltoLogo,
  'microsoft-sentinel': microsoftLogo,
  'splunk-es': splunkLogo,
  'cloudflare-one': cloudflareLogo,
  'fortinet-fortisiem': fortinetLogo,
  'wiz-cnapp': wizLogo,
  'datadog-siem': datadogLogo,
  'elastic-security': elasticLogo,
  'sentinelone-singularity': sentineloneLogo,
  'snyk-security': snykLogo,
  // 4 Open-Source
  'wazuh-siem': wazuhLogo,
  'falco-runtime': falcoLogo,
  'suricata-zeek': suricataLogo,
  'trivy-nuclei': trivyLogo,
}

export function getVendorLogo(vendorId?: string): string | undefined {
  if (!vendorId) return undefined
  if (VENDOR_LOGOS[vendorId]) return VENDOR_LOGOS[vendorId]
  const base = vendorId.split('-')[0]
  const match = Object.keys(VENDOR_LOGOS).find((k) => k.startsWith(`${base}-`))
  return match ? VENDOR_LOGOS[match] : undefined
}
