package grpcapi

import "testing"

func TestValidateOutboundProbeURL(t *testing.T) {
	blocked := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://100.100.100.200/latest/meta-data/",
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://[::ffff:169.254.169.254]/",
		"file:///etc/passwd",
		"gopher://127.0.0.1:6379/_INFO",
		"http://169.254.10.20/",
	}
	for _, u := range blocked {
		if err := validateOutboundProbeURL(u); err == nil {
			t.Fatalf("expected SSRF block for %q, got nil", u)
		}
	}

	allowed := []string{
		"http://127.0.0.1:11434/v1",
		"http://localhost:8000/v1",
		"https://api.deepseek.com/v1",
		"https://api.openai.com/v1",
	}
	for _, u := range allowed {
		if err := validateOutboundProbeURL(u); err != nil {
			t.Fatalf("expected allowed URL %q, got err=%v", u, err)
		}
	}
}
