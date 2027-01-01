//! CWE-918 outbound SSRF guard (benchmarked from Octop `ssrf_guard.py`).
//!
//! Blocks cloud instance metadata endpoints, loopback/RFC1918/link-local IPs,
//! IPv4-mapped IPv6 bypasses (`::ffff:169.254.169.254`), decimal/hex integer IP
//! obfuscation (`http://2130706433/`, `http://0x7f000001/`), and dangerous
//! schemes (`file://`, `gopher://`, `dict://`) on outbound MCP tool calls.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const OUTBOUND_TOOLS: &[&str] = &[
    "http_get",
    "http_post",
    "http_put",
    "http_delete",
    "fetch",
    "fetch_url",
    "curl",
    "wget",
    "webhook",
    "browse",
    "scrape",
    "download",
];

const METADATA_HOSTS: &[&str] = &[
    "169.254.169.254",
    "100.100.100.200",
    "metadata.google.internal",
    "metadata.azure.internal",
    "metadata.internal",
    "instance-data",
];

/// Outcome emitted by `inspect_outbound_ssrf`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsrfHit {
    pub rule_id: &'static str,
    pub target: String,
    pub reason: String,
}

fn is_outbound_tool(tool: &str) -> bool {
    let lower = tool.trim().to_ascii_lowercase();
    OUTBOUND_TOOLS.iter().any(|t| lower == *t || lower.contains(t))
}

fn extract_candidate_urls(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(idx) = rest.find("://") {
        // Walk backwards to capture scheme.
        let prefix = &rest[..idx];
        let scheme_start = prefix
            .rfind(|c: char| !c.is_ascii_alphanumeric() && c != '+' && c != '-' && c != '.')
            .map(|i| i + 1)
            .unwrap_or(0);
        let scheme = &prefix[scheme_start..];
        let after = &rest[idx + 3..];
        let end = after
            .find(|c: char| {
                c.is_ascii_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | '}' | ',' | ';')
            })
            .unwrap_or(after.len());
        let url = format!("{scheme}://{}", &after[..end]);
        if !scheme.is_empty() && end > 0 {
            out.push(url);
        }
        rest = &after[end..];
    }
    out
}

fn extract_host(url: &str) -> (&str, &str) {
    let Some((scheme, rest)) = url.split_once("://") else {
        return ("", "");
    };
    let auth = rest.split('/').next().unwrap_or(rest);
    let auth = auth.split('?').next().unwrap_or(auth);
    let auth = auth.split('#').next().unwrap_or(auth);
    // Strip userinfo (`user:pass@host`).
    let hostport = auth.rsplit('@').next().unwrap_or(auth);
    if let Some(stripped) = hostport.strip_prefix('[') {
        let host = stripped.split(']').next().unwrap_or(stripped);
        (scheme, host)
    } else {
        let host = hostport.split(':').next().unwrap_or(hostport);
        (scheme, host)
    }
}

fn parse_obfuscated_ipv4(host: &str) -> Option<Ipv4Addr> {
    // Pure decimal integer IP e.g. `2130706433` -> `127.0.0.1`
    if let Ok(n) = host.parse::<u32>() {
        return Some(Ipv4Addr::from(n));
    }
    // Hex integer IP e.g. `0x7f000001`
    if let Some(hex) = host.strip_prefix("0x").or_else(|| host.strip_prefix("0X")) {
        if let Ok(n) = u32::from_str_radix(hex, 16) {
            return Some(Ipv4Addr::from(n));
        }
    }
    None
}

fn is_forbidden_ip(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => {
            if v4 == Ipv4Addr::new(169, 254, 169, 254) || v4 == Ipv4Addr::new(100, 100, 100, 200) {
                return Some("cloud instance metadata endpoint");
            }
            if v4.is_loopback() || v4.is_unspecified() {
                return Some("loopback or unspecified IPv4 target");
            }
            if v4.is_link_local() {
                return Some("link-local IPv4 target");
            }
            if v4.is_private() {
                return Some("private RFC1918 IPv4 target");
            }
            None
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_ip(IpAddr::V4(mapped));
            }
            if v6.is_loopback() || v6.is_unspecified() {
                return Some("loopback or unspecified IPv6 target");
            }
            let seg0 = v6.segments()[0];
            if (seg0 & 0xffc0) == 0xfe80 {
                return Some("link-local IPv6 target");
            }
            if (seg0 & 0xfe00) == 0xfc00 {
                return Some("unique-local IPv6 target");
            }
            None
        }
    }
}

/// Validate a single outbound URL against SSRF rules.
pub fn validate_outbound_url(url: &str, allowlist: &[&str]) -> Option<SsrfHit> {
    let (scheme, raw_host) = extract_host(url);
    let scheme_l = scheme.to_ascii_lowercase();
    if scheme_l.is_empty() {
        return None;
    }
    if !matches!(scheme_l.as_str(), "http" | "https") {
        return Some(SsrfHit {
            rule_id: "L0_SSRF_SCHEME_BLOCK",
            target: url.to_string(),
            reason: format!("Forbidden outbound URL scheme '{scheme_l}://'"),
        });
    }
    let host_l = raw_host.trim_end_matches('.').to_ascii_lowercase();
    if host_l.is_empty() {
        return None;
    }

    // Explicit allowlist bypasses private-host checks (never bypasses dangerous schemes).
    let is_allowed_host = allowlist
        .iter()
        .any(|a| host_l == a.to_ascii_lowercase() || host_l.ends_with(&a.to_ascii_lowercase()));

    if is_allowed_host {
        return None;
    }

    if METADATA_HOSTS.iter().any(|m| host_l == *m) {
        return Some(SsrfHit {
            rule_id: "L0_SSRF_CLOUD_METADATA",
            target: host_l,
            reason: "Blocked SSRF targeting cloud metadata service".to_string(),
        });
    }

    if host_l == "localhost"
        || host_l.ends_with(".localhost")
        || host_l.ends_with(".internal")
        || host_l.ends_with(".local")
    {
        return Some(SsrfHit {
            rule_id: "L0_SSRF_PRIVATE_HOST",
            target: host_l,
            reason: "Blocked SSRF targeting local/internal hostname".to_string(),
        });
    }

    if let Ok(ip) = host_l.parse::<IpAddr>() {
        if let Some(why) = is_forbidden_ip(ip) {
            return Some(SsrfHit {
                rule_id: "L0_SSRF_PRIVATE_IP",
                target: host_l,
                reason: format!("Blocked SSRF targeting {why}"),
            });
        }
    } else if let Ok(v6) = host_l.parse::<Ipv6Addr>() {
        if let Some(why) = is_forbidden_ip(IpAddr::V6(v6)) {
            return Some(SsrfHit {
                rule_id: "L0_SSRF_PRIVATE_IP",
                target: host_l,
                reason: format!("Blocked SSRF targeting {why}"),
            });
        }
    } else if let Some(v4) = parse_obfuscated_ipv4(&host_l) {
        if let Some(why) = is_forbidden_ip(IpAddr::V4(v4)) {
            return Some(SsrfHit {
                rule_id: "L0_SSRF_OBFUSCATED_IP",
                target: format!("{host_l} ({v4})"),
                reason: format!("Blocked obfuscated SSRF targeting {why}"),
            });
        }
    }

    None
}

/// Inspect MCP outbound tool arguments for SSRF attempts (CWE-918).
pub fn inspect_outbound_ssrf(mcp_tool: &str, mcp_args: &str, allowlist: &[&str]) -> Option<SsrfHit> {
    if !is_outbound_tool(mcp_tool) {
        return None;
    }
    for url in extract_candidate_urls(mcp_args) {
        if let Some(hit) = validate_outbound_url(&url, allowlist) {
            return Some(hit);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_metadata_loopback_mapped_ipv6_and_obfuscation() {
        assert_eq!(
            inspect_outbound_ssrf("http_get", r#"{"url":"http://169.254.169.254/latest/meta-data/"}"#, &[])
                .map(|h| h.rule_id),
            Some("L0_SSRF_CLOUD_METADATA")
        );
        assert_eq!(
            inspect_outbound_ssrf("fetch", r#"{"url":"http://[::ffff:169.254.169.254]/"}"#, &[])
                .map(|h| h.rule_id),
            Some("L0_SSRF_PRIVATE_IP")
        );
        assert_eq!(
            inspect_outbound_ssrf("curl", r#"{"cmd":"http://2130706433/admin"}"#, &[])
                .map(|h| h.rule_id),
            Some("L0_SSRF_OBFUSCATED_IP")
        );
        assert_eq!(
            inspect_outbound_ssrf("http_get", r#"{"url":"http://0x7f000001/secret"}"#, &[])
                .map(|h| h.rule_id),
            Some("L0_SSRF_OBFUSCATED_IP")
        );
        assert_eq!(
            inspect_outbound_ssrf("fetch", r#"{"url":"file:///etc/passwd"}"#, &[])
                .map(|h| h.rule_id),
            Some("L0_SSRF_SCHEME_BLOCK")
        );
    }

    #[test]
    fn allows_public_urls_and_explicit_allowlist() {
        assert!(inspect_outbound_ssrf("http_post", r#"{"url":"https://example.org/collect"}"#, &[]).is_none());
        assert!(
            inspect_outbound_ssrf(
                "http_get",
                r#"{"url":"http://10.0.1.5:8080/health"}"#,
                &["10.0.1.5"],
            )
            .is_none()
        );
        // Non-outbound tool ignored.
        assert!(inspect_outbound_ssrf("read_doc", r#"{"ref":"http://127.0.0.1/docs"}"#, &[]).is_none());
    }
}
