//! Global & Domestic (CN) Security Vendor Connectors and Real-Time MCP Server Registry
//! (benchmarked from `octop/infra/connectors/{catalog,custom_mcp,probe,service}.py`).
//!
//! Includes **30 real-world security products** across China (15), Global (11), and
//! Open-Source (4) with OCSF / CEF / LEEF / JSON / MCP payload formatting and SQLite WAL
//! credential-safe persistence.

use crate::models::mask_secret;
use chrono::Utc;
use matesec_core::{MateSecError, Result};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::{Arc, Mutex};

fn is_masked_token(v: &str) -> bool {
    let t = v.trim();
    t.is_empty() || t.contains("••••") || t.starts_with("***")
}

/// Template metadata for one supported security vendor product.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecurityVendorTemplate {
    pub id: String,
    pub vendor: String,
    pub product: String,
    /// `cn` | `global` | `oss`
    pub region: String,
    /// `SIEM` | `XDR` | `EDR` | `WAF` | `ZeroTrust` | `CNAPP` | `NDR` | `DevSecOps`
    pub category: String,
    pub protocols: Vec<String>,
    /// `ocsf` | `cef` | `leef` | `json` | `mcp`
    pub default_format: String,
    pub default_endpoint: String,
    pub auth_type: String,
    pub supports_mcp: bool,
    pub description: String,
}

/// Return all 30 curated Global, Domestic (CN), and Open-Source security products.
pub fn builtin_vendor_catalog() -> Vec<SecurityVendorTemplate> {
    vec![
        // --- 15 Domestic (CN) Security Vendors ---
        vendor("qianxin-tianyan", "奇安信 (QiAnXin)", "天眼威胁监测与分析系统", "cn", "NDR", &["syslog", "webhook", "mcp"], "cef", "https://tianyan.local:8443/api/v1/alerts", "api_key", true, "Real-time NDR/IDS threat alert ingestion and automated IP/session blocking."),
        vendor("qianxin-tianqing", "奇安信 (QiAnXin)", "天擎终端安全管理系统", "cn", "EDR", &["webhook", "rest", "syslog"], "json", "https://tianqing.local/api/v2/events", "bearer", false, "Endpoint telemetry correlation and automated host quarantine actions."),
        vendor("sangfor-sip", "深信服 (Sangfor)", "安全感知平台 SIP / XDR", "cn", "XDR", &["syslog", "webhook", "mcp"], "cef", "https://sip.local/api/open/v1/events", "api_key", true, "Bi-directional XDR correlation uniting gateway AI alerts with intranet NDR/EDR."),
        vendor("sangfor-atrust", "深信服 (Sangfor)", "aTrust 零信任访问控制", "cn", "ZeroTrust", &["webhook", "rest"], "json", "https://atrust.local/api/v1/session/revoke", "bearer", false, "Dynamic session revocation and step-up MFA on high-risk MCP behavior."),
        vendor("nsfocus-isop", "绿盟科技 (NSFOCUS)", "智能安全运营平台 ISOP", "cn", "SIEM", &["syslog", "kafka", "webhook"], "cef", "https://isop.local/api/v1/incidents", "api_key", false, "Unified SOC alert ingestion with MITRE ATT&CK and compliance reporting."),
        vendor("venustech-taihe", "启明星辰 (Venustech)", "泰合安全管理平台 SOC", "cn", "SIEM", &["syslog", "webhook"], "leef", "https://taihe.local/api/v1/alarms", "api_key", false, "Enterprise SOC event forwarding with LEEF/CEF syslog normalization."),
        vendor("dbapp-ailpha", "安恒信息 (DBAppSecurity)", "AiLPHA 大数据态势感知 / 恒脑", "cn", "SIEM", &["webhook", "rest", "mcp"], "json", "https://ailpha.local/api/v1/open/alerts", "bearer", true, "AI-assisted security operations integration with HengNao smart triage."),
        vendor("huawei-hisec", "华为 (Huawei)", "HiSec Insight 安全态势感知", "cn", "XDR", &["syslog", "rest", "webhook"], "ocsf", "https://hisec.local/rest/soc/v1/events", "ak_sk", true, "OCSF-ready enterprise XDR and firewall policy synchronization."),
        vendor("aliyun-sas", "阿里云 (Alibaba Cloud)", "云安全中心 / SLS 日志审计", "cn", "CNAPP", &["rest", "webhook", "mcp"], "json", "https://sas.cn-hangzhou.aliyuncs.com", "ak_sk", true, "Cloud workload alert ingestion, SLS audit streaming, and RAM isolation."),
        vendor("tencent-soc", "腾讯云 (Tencent Cloud)", "御界 / 云安全运营中心 SOC", "cn", "XDR", &["rest", "webhook", "mcp"], "json", "https://csip.tencentcloudapi.com", "ak_sk", true, "Real-time cloud intrusion events and automated edge blocking rules."),
        vendor("chaitin-safeline", "长亭科技 (Chaitin)", "雷池 SafeLine WAF", "cn", "WAF", &["webhook", "rest", "syslog"], "json", "https://safeline.local:9443/api/open/events", "api_key", true, "Sync malicious IP blacklists and web/MCP attack signatures with SafeLine WAF."),
        vendor("360-brain", "三六零 (360)", "360 安全大脑 / NG-SOC", "cn", "SIEM", &["syslog", "webhook"], "cef", "https://ngsoc.local/api/v1/threats", "api_key", false, "Enterprise threat intelligence enrichment and unified incident forwarding."),
        vendor("hillstone-xdr", "山石网科 (Hillstone)", "智源安全运营 / XDR", "cn", "XDR", &["syslog", "rest", "webhook"], "cef", "https://hillstone.local/api/v1/xdr/events", "api_key", false, "Next-gen firewall telemetry sync and automated threat containment."),
        vendor("topsec-kunlun", "天融信 (Topsec)", "昆仑态势感知平台", "cn", "SIEM", &["syslog", "webhook"], "cef", "https://topsec.local/api/v1/alerts", "api_key", false, "Government and enterprise situational awareness alert ingestion."),
        vendor("asiainfo-trustone", "亚信安全 (AsiaInfo)", "TrustOne XDR 统一防御", "cn", "XDR", &["webhook", "rest", "syslog"], "json", "https://trustone.local/api/v1/events", "bearer", false, "Telecom & enterprise unified endpoint/network/cloud threat operations."),

        // --- 11 Global Security Vendors ---
        vendor("crowdstrike-falcon", "CrowdStrike", "Falcon SIEM / Next-Gen EDR", "global", "EDR", &["webhook", "rest", "mcp"], "ocsf", "https://api.crowdstrike.com/alerts/entities/alerts/v2", "oauth2", true, "Stream MateSec OCSF findings into Falcon Next-Gen SIEM and trigger host containment."),
        vendor("paloalto-xsiam", "Palo Alto Networks", "Cortex XSIAM / Prisma AIRS", "global", "XDR", &["webhook", "rest", "mcp"], "ocsf", "https://api.xdr.us.paloaltonetworks.com/public_api/v1/alerts", "api_key", true, "AI runtime security telemetry fusion with Cortex XSIAM autonomous SOC."),
        vendor("microsoft-sentinel", "Microsoft", "Sentinel / Defender XDR", "global", "SIEM", &["rest", "webhook", "mcp"], "ocsf", "https://management.azure.com/subscriptions/demo/providers/Microsoft.OperationalInsights", "oauth2", true, "Ingest MCP/LLM security incidents into Microsoft Sentinel Log Analytics."),
        vendor("splunk-es", "Splunk", "Enterprise Security (HEC)", "global", "SIEM", &["hec", "syslog", "webhook"], "json", "https://splunk.local:8088/services/collector/event", "hec_token", true, "High-throughput HTTP Event Collector streaming for SPL hunting & dashboards."),
        vendor("cloudflare-one", "Cloudflare", "Cloudflare One / AI Gateway", "global", "ZeroTrust", &["rest", "webhook", "mcp"], "json", "https://api.cloudflare.com/client/v4/accounts", "bearer", true, "Edge WAF rules, Zero Trust access policies, and AI Gateway telemetry sync."),
        vendor("fortinet-fortisiem", "Fortinet", "FortiSIEM / FortiGate", "global", "SIEM", &["syslog", "rest", "webhook"], "cef", "https://fortisiem.local/phoenix/rest/events", "api_key", false, "Bidirectional CEF event sync and automated firewall block-list updates."),
        vendor("wiz-cnapp", "Wiz", "Wiz Cloud Security (CNAPP)", "global", "CNAPP", &["webhook", "rest", "mcp"], "ocsf", "https://api.us1.app.wiz.io/graphql", "oauth2", true, "Correlate cloud workload posture and exposed secrets with gateway MCP events."),
        vendor("datadog-siem", "Datadog", "Cloud SIEM & Observability", "global", "SIEM", &["rest", "webhook"], "json", "https://http-intake.logs.datadoghq.com/api/v2/logs", "api_key", true, "Structured JSON log streaming into Datadog Cloud SIEM detection rules."),
        vendor("elastic-security", "Elastic", "Elastic Security (ECS)", "global", "SIEM", &["rest", "webhook", "mcp"], "ocsf", "https://elastic.local:9200/matesec-events/_doc", "api_key", true, "Index normalized OCSF/ECS gateway events for Kibana threat hunting."),
        vendor("sentinelone-singularity", "SentinelOne", "Singularity XDR / Purple AI", "global", "EDR", &["webhook", "rest", "mcp"], "ocsf", "https://usea1.sentinelone.net/web/api/v2.1/threats", "api_key", true, "Feed MCP attack chains into Singularity Data Lake and Purple AI triage."),
        vendor("snyk-security", "Snyk", "Snyk Code / Container / MCP", "global", "DevSecOps", &["webhook", "rest", "mcp"], "json", "https://api.snyk.io/rest/orgs", "bearer", true, "Supply-chain vulnerability context for MCP server dependencies and images."),

        // --- 4 Open-Source Security Platforms ---
        vendor("wazuh-siem", "Wazuh", "Wazuh Open-Source SIEM/XDR", "oss", "SIEM", &["syslog", "rest", "webhook"], "json", "https://wazuh.local:55000/events", "bearer", true, "Open-source SIEM & host intrusion detection receiving real-time MateSec alerts."),
        vendor("falco-runtime", "Falco", "Falco Runtime Security", "oss", "EDR", &["webhook", "grpc", "mcp"], "json", "http://127.0.0.1:8765/events", "none", true, "Correlate Linux syscall anomalies with suspicious MCP tool executions."),
        vendor("suricata-zeek", "Suricata / Zeek", "Suricata IDS & Zeek NDR", "oss", "NDR", &["syslog", "json", "webhook"], "json", "http://127.0.0.1:9201/eve", "none", false, "Ingest EVE JSON network alerts alongside L0-L3 AI gateway findings."),
        vendor("trivy-nuclei", "Aqua / ProjectDiscovery", "Trivy & Nuclei Scanners", "oss", "DevSecOps", &["webhook", "json", "mcp"], "json", "http://127.0.0.1:9500/findings", "none", true, "Verify exposed endpoints and container risks triggered by live probe attempts."),
    ]
}

#[allow(clippy::too_many_arguments)]
fn vendor(
    id: &str,
    vendor: &str,
    product: &str,
    region: &str,
    category: &str,
    protocols: &[&str],
    default_format: &str,
    default_endpoint: &str,
    auth_type: &str,
    supports_mcp: bool,
    description: &str,
) -> SecurityVendorTemplate {
    SecurityVendorTemplate {
        id: id.to_string(),
        vendor: vendor.to_string(),
        product: product.to_string(),
        region: region.to_string(),
        category: category.to_string(),
        protocols: protocols.iter().map(|s| (*s).to_string()).collect(),
        default_format: default_format.to_string(),
        default_endpoint: default_endpoint.to_string(),
        auth_type: auth_type.to_string(),
        supports_mcp,
        description: description.to_string(),
    }
}

/// Configured security vendor connector instance persisted in SQLite WAL.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VendorConnectorConfig {
    pub id: String,
    pub vendor_id: String,
    pub name: String,
    pub vendor: String,
    pub product: String,
    pub region: String,
    pub category: String,
    pub endpoint: String,
    pub format: String,
    #[serde(default)]
    pub api_token: String,
    pub enabled: bool,
    pub auto_dispatch: bool,
    #[serde(default = "default_unknown")]
    pub health_status: String,
    #[serde(default)]
    pub last_latency_ms: u64,
    #[serde(default)]
    pub dispatched_count: u64,
    #[serde(default)]
    pub updated_at_ms: i64,
}

fn default_unknown() -> String {
    "unknown".to_string()
}

impl VendorConnectorConfig {
    pub fn redacted(&self) -> Self {
        let mut out = self.clone();
        out.api_token = mask_secret(&self.api_token);
        out
    }
}

/// Format an alert payload for a target vendor connector (`ocsf` | `cef` | `leef` | `json`).
pub fn format_vendor_payload(
    conn: &VendorConnectorConfig,
    summary: &str,
    severity: u8,
    mitre: &str,
    session_id: &str,
) -> String {
    match conn.format.trim().to_ascii_lowercase().as_str() {
        "cef" => format!(
            "CEF:0|MateSec|AIGateway|1.0|{mitre}|{summary}|{severity}|src_session={session_id} vendor={}",
            conn.vendor_id
        ),
        "leef" => format!(
            "LEEF:2.0|MateSec|AIGateway|1.0|{mitre}|sev={severity}\tmsg={summary}\tsession={session_id}"
        ),
        "ocsf" => serde_json::json!({
            "class_uid": 2004,
            "category_uid": 2,
            "severity_id": severity,
            "message": summary,
            "metadata": { "product": { "name": "MateSec", "vendor_name": "MateSec" }, "target_vendor": conn.vendor_id },
            "actor": { "session_uid": session_id },
            "attacks": [{ "technique": { "uid": mitre } }]
        })
        .to_string(),
        _ => serde_json::json!({
            "source": "matesec-gateway",
            "target_vendor": conn.vendor_id,
            "product": conn.product,
            "severity": severity,
            "mitre": mitre,
            "session_id": session_id,
            "summary": summary
        })
        .to_string(),
    }
}

/// Real-time MCP server binding guarded by a selected Security SLM.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpServerBinding {
    pub id: String,
    pub name: String,
    /// `streamable_http` | `sse` | `stdio`
    pub transport: String,
    pub endpoint: String,
    pub bound_slm_id: String,
    /// `block` | `tarpit` | `sanitize` | `monitor`
    pub defense_action: String,
    pub guard_tool_poisoning: bool,
    pub guard_rug_pull: bool,
    pub enabled: bool,
    #[serde(default)]
    pub tools: Vec<String>,
    #[serde(default = "default_unknown")]
    pub health_status: String,
    #[serde(default)]
    pub last_latency_ms: u64,
    #[serde(default)]
    pub inspected_count: u64,
    #[serde(default)]
    pub blocked_count: u64,
    #[serde(default)]
    pub updated_at_ms: i64,
}

impl McpServerBinding {
    pub fn default_local() -> Self {
        Self {
            id: "matesec-local-mcp".to_string(),
            name: "MateSec Local Gateway MCP".to_string(),
            transport: "streamable_http".to_string(),
            endpoint: "http://127.0.0.1:9443/api/v1/mcp/inspect".to_string(),
            bound_slm_id: "qwen3guard-stream-0.6b".to_string(),
            defense_action: "tarpit".to_string(),
            guard_tool_poisoning: true,
            guard_rug_pull: true,
            enabled: true,
            tools: vec![
                "threat_hunt".to_string(),
                "ioc_extract".to_string(),
                "posture_audit".to_string(),
                "isolate_session".to_string(),
            ],
            health_status: "healthy".to_string(),
            last_latency_ms: 0,
            inspected_count: 0,
            blocked_count: 0,
            updated_at_ms: Utc::now().timestamp_millis(),
        }
    }
}

/// SQLite WAL persistence for vendor connectors and real-time MCP server bindings.
#[derive(Clone)]
pub struct EcosystemStore {
    conn: Arc<Mutex<Connection>>,
}

impl EcosystemStore {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)
            .map_err(|e| MateSecError::Storage(format!("failed opening ecosystem db: {e}")))?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()
            .map_err(|e| MateSecError::Storage(format!("failed opening ecosystem memory db: {e}")))?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS vendor_connectors (
                 id TEXT PRIMARY KEY,
                 payload_json TEXT NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS mcp_servers (
                 id TEXT PRIMARY KEY,
                 payload_json TEXT NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );",
        )
        .map_err(|e| MateSecError::Storage(format!("ecosystem schema failed: {e}")))?;

        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        if store.get_mcp_server("matesec-local-mcp")?.is_none() {
            store.upsert_mcp_server(&McpServerBinding::default_local())?;
        }
        Ok(store)
    }

    fn lock_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn list_vendors(&self) -> Result<Vec<VendorConnectorConfig>> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare("SELECT payload_json FROM vendor_connectors ORDER BY id ASC")
            .map_err(|e| MateSecError::Storage(format!("failed listing vendors: {e}")))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| MateSecError::Storage(format!("failed mapping vendors: {e}")))?;
        let mut out = Vec::new();
        for raw in rows.flatten() {
            if let Ok(item) = serde_json::from_str::<VendorConnectorConfig>(&raw) {
                out.push(item);
            }
        }
        Ok(out)
    }

    pub fn get_vendor(&self, id: &str) -> Result<Option<VendorConnectorConfig>> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare("SELECT payload_json FROM vendor_connectors WHERE id = ?1")
            .map_err(|e| MateSecError::Storage(format!("failed preparing get_vendor: {e}")))?;
        let mut rows = stmt
            .query(params![id.trim()])
            .map_err(|e| MateSecError::Storage(format!("failed querying vendor: {e}")))?;
        if let Some(row) = rows
            .next()
            .map_err(|e| MateSecError::Storage(format!("failed reading vendor row: {e}")))?
        {
            let raw: String = row
                .get(0)
                .map_err(|e| MateSecError::Storage(format!("invalid vendor row: {e}")))?;
            let item = serde_json::from_str::<VendorConnectorConfig>(&raw)
                .map_err(|e| MateSecError::Storage(format!("invalid vendor json: {e}")))?;
            Ok(Some(item))
        } else {
            Ok(None)
        }
    }

    pub fn upsert_vendor(&self, incoming: &VendorConnectorConfig) -> Result<VendorConnectorConfig> {
        let id = incoming.id.trim();
        if id.is_empty() {
            return Err(MateSecError::Config("vendor connector id cannot be empty".to_string()));
        }
        let mut cfg = incoming.clone();
        cfg.id = id.to_string();
        cfg.updated_at_ms = Utc::now().timestamp_millis();
        if let Some(existing) = self.get_vendor(id)? {
            if is_masked_token(&cfg.api_token) {
                cfg.api_token = existing.api_token;
            }
        }
        let json = serde_json::to_string(&cfg)
            .map_err(|e| MateSecError::Storage(format!("failed serializing vendor: {e}")))?;
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO vendor_connectors (id, payload_json, updated_at_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET
               payload_json = excluded.payload_json,
               updated_at_ms = excluded.updated_at_ms",
            params![cfg.id, json, cfg.updated_at_ms],
        )
        .map_err(|e| MateSecError::Storage(format!("failed saving vendor: {e}")))?;
        Ok(cfg)
    }

    pub fn delete_vendor(&self, id: &str) -> Result<bool> {
        let conn = self.lock_conn();
        let affected = conn
            .execute("DELETE FROM vendor_connectors WHERE id = ?1", params![id.trim()])
            .map_err(|e| MateSecError::Storage(format!("failed deleting vendor: {e}")))?;
        Ok(affected > 0)
    }

    pub fn list_mcp_servers(&self) -> Result<Vec<McpServerBinding>> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare("SELECT payload_json FROM mcp_servers ORDER BY id ASC")
            .map_err(|e| MateSecError::Storage(format!("failed listing mcp servers: {e}")))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| MateSecError::Storage(format!("failed mapping mcp servers: {e}")))?;
        let mut out = Vec::new();
        for raw in rows.flatten() {
            if let Ok(item) = serde_json::from_str::<McpServerBinding>(&raw) {
                out.push(item);
            }
        }
        Ok(out)
    }

    pub fn get_mcp_server(&self, id: &str) -> Result<Option<McpServerBinding>> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare("SELECT payload_json FROM mcp_servers WHERE id = ?1")
            .map_err(|e| MateSecError::Storage(format!("failed preparing get_mcp_server: {e}")))?;
        let mut rows = stmt
            .query(params![id.trim()])
            .map_err(|e| MateSecError::Storage(format!("failed querying mcp server: {e}")))?;
        if let Some(row) = rows
            .next()
            .map_err(|e| MateSecError::Storage(format!("failed reading mcp server row: {e}")))?
        {
            let raw: String = row
                .get(0)
                .map_err(|e| MateSecError::Storage(format!("invalid mcp server row: {e}")))?;
            let item = serde_json::from_str::<McpServerBinding>(&raw)
                .map_err(|e| MateSecError::Storage(format!("invalid mcp server json: {e}")))?;
            Ok(Some(item))
        } else {
            Ok(None)
        }
    }

    pub fn upsert_mcp_server(&self, incoming: &McpServerBinding) -> Result<McpServerBinding> {
        let id = incoming.id.trim();
        if id.is_empty() {
            return Err(MateSecError::Config("mcp server id cannot be empty".to_string()));
        }
        let mut cfg = incoming.clone();
        cfg.id = id.to_string();
        cfg.updated_at_ms = Utc::now().timestamp_millis();
        let json = serde_json::to_string(&cfg)
            .map_err(|e| MateSecError::Storage(format!("failed serializing mcp server: {e}")))?;
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO mcp_servers (id, payload_json, updated_at_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET
               payload_json = excluded.payload_json,
               updated_at_ms = excluded.updated_at_ms",
            params![cfg.id, json, cfg.updated_at_ms],
        )
        .map_err(|e| MateSecError::Storage(format!("failed saving mcp server: {e}")))?;
        Ok(cfg)
    }

    pub fn delete_mcp_server(&self, id: &str) -> Result<bool> {
        if id.trim() == "matesec-local-mcp" {
            return Err(MateSecError::Config(
                "cannot delete built-in matesec-local-mcp server".to_string(),
            ));
        }
        let conn = self.lock_conn();
        let affected = conn
            .execute("DELETE FROM mcp_servers WHERE id = ?1", params![id.trim()])
            .map_err(|e| MateSecError::Storage(format!("failed deleting mcp server: {e}")))?;
        Ok(affected > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendor_catalog_covers_30_cn_global_oss_products() {
        let cat = builtin_vendor_catalog();
        assert_eq!(cat.len(), 30);
        assert_eq!(cat.iter().filter(|v| v.region == "cn").count(), 15);
        assert_eq!(cat.iter().filter(|v| v.region == "global").count(), 11);
        assert_eq!(cat.iter().filter(|v| v.region == "oss").count(), 4);
    }

    #[test]
    fn formats_cef_leef_ocsf_and_preserves_masked_token() {
        let store = EcosystemStore::open_in_memory().expect("open ecosystem store");
        let saved = store
            .upsert_vendor(&VendorConnectorConfig {
                id: "qianxin-prod".to_string(),
                vendor_id: "qianxin-tianyan".to_string(),
                name: "Tianyan Prod".to_string(),
                vendor: "奇安信".to_string(),
                product: "天眼".to_string(),
                region: "cn".to_string(),
                category: "NDR".to_string(),
                endpoint: "https://tianyan.local/api".to_string(),
                format: "cef".to_string(),
                api_token: "qx-secret-token-9988".to_string(),
                enabled: true,
                auto_dispatch: true,
                health_status: "healthy".to_string(),
                last_latency_ms: 12,
                dispatched_count: 0,
                updated_at_ms: 0,
            })
            .expect("upsert vendor");

        assert_eq!(saved.redacted().api_token, "qx-s••••9988");
        let cef = format_vendor_payload(&saved, "Prompt injection blocked", 5, "T1059", "sess-1");
        assert!(cef.starts_with("CEF:0|MateSec|AIGateway|1.0|T1059|"));

        let mut leef_cfg = saved.clone();
        leef_cfg.format = "leef".to_string();
        assert!(format_vendor_payload(&leef_cfg, "Alert", 4, "T1078", "sess-2").starts_with("LEEF:2.0|"));

        let mut ocsf_cfg = saved.clone();
        ocsf_cfg.format = "ocsf".to_string();
        assert!(format_vendor_payload(&ocsf_cfg, "Alert", 5, "T1041", "sess-3").contains("\"class_uid\":2004"));

        let mut upd = saved.redacted();
        upd.name = "Tianyan Renamed".to_string();
        let after = store.upsert_vendor(&upd).expect("update masked");
        assert_eq!(after.api_token, "qx-secret-token-9988");
        assert!(store.delete_vendor("qianxin-prod").expect("delete"));

        assert_eq!(store.list_mcp_servers().expect("list mcp").len(), 1);
    }
}
