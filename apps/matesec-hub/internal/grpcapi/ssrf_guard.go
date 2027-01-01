package grpcapi

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
)

var blockedMetadataHosts = map[string]struct{}{
	"169.254.169.254":          {},
	"100.100.100.200":          {},
	"metadata.google.internal": {},
	"metadata.azure.internal":  {},
	"metadata.internal":        {},
}

// validateOutboundProbeURL enforces CWE-918 SSRF protection for provider probes and model discovery.
// Blocks cloud metadata endpoints, link-local ranges, and non-HTTP schemes while preserving
// localhost/LAN access for local Ollama, vLLM, and LM Studio runtimes.
func validateOutboundProbeURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("empty endpoint URL")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid endpoint URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("blocked SSRF scheme '%s://'", scheme)
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return fmt.Errorf("empty hostname in URL")
	}

	if allowlisted(host) {
		return nil
	}
	if _, blocked := blockedMetadataHosts[host]; blocked {
		return fmt.Errorf("blocked SSRF to cloud metadata host '%s'", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			if ip4.Equal(net.IPv4(169, 254, 169, 254)) || ip4.Equal(net.IPv4(100, 100, 100, 200)) {
				return fmt.Errorf("blocked SSRF to cloud metadata IP '%s'", ip.String())
			}
			if ip4.IsLinkLocalUnicast() || ip4.IsLinkLocalMulticast() || ip4.IsUnspecified() {
				return fmt.Errorf("blocked SSRF to link-local/unspecified IP '%s'", ip.String())
			}
		} else if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return fmt.Errorf("blocked SSRF to link-local IPv6 '%s'", ip.String())
		}
	}
	return nil
}

func allowlisted(host string) bool {
	raw := os.Getenv("MATESEC_SSRF_ALLOWLIST")
	if raw == "" {
		return false
	}
	for _, entry := range strings.Split(raw, ",") {
		e := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(entry)), ".")
		if e == "" {
			continue
		}
		if host == e || (strings.HasPrefix(e, ".") && strings.HasSuffix(host, e)) {
			return true
		}
	}
	return false
}
