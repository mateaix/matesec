package siem

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// WebhookConfig stores the single-channel real-time alert webhook settings.
type WebhookConfig struct {
	URL          string `json:"url"`
	Enabled      bool   `json:"enabled"`
	MinSeverity  int    `json:"min_severity"`
	CooldownSecs int    `json:"cooldown_secs"`
}

// WebhookAlert describes a high-signal event dispatched to Feishu/DingTalk/WeCom/Slack/JSON webhooks.
type WebhookAlert struct {
	DedupKey  string
	AgentID   string
	Action    string
	Stage     string
	Severity  int
	Summary   string
	Timestamp time.Time
}

// WebhookNotifier sends asynchronous deduplicated JSON alerts with zero external queue dependencies.
type WebhookNotifier struct {
	mu      sync.Mutex
	cfg     WebhookConfig
	client  *http.Client
	lastHit map[string]time.Time
}

func NewWebhookNotifier(cfg WebhookConfig) *WebhookNotifier {
	if cfg.MinSeverity <= 0 {
		cfg.MinSeverity = 4
	}
	if cfg.CooldownSecs <= 0 {
		cfg.CooldownSecs = 60
	}
	return &WebhookNotifier{
		cfg: cfg,
		client: &http.Client{
			Timeout: 5 * time.Second,
		},
		lastHit: make(map[string]time.Time),
	}
}

func (w *WebhookNotifier) Config() WebhookConfig {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.cfg
}

func (w *WebhookNotifier) SetConfig(cfg WebhookConfig) {
	cfg.URL = strings.TrimSpace(cfg.URL)
	if cfg.MinSeverity <= 0 {
		cfg.MinSeverity = 4
	}
	if cfg.MinSeverity > 5 {
		cfg.MinSeverity = 5
	}
	if cfg.CooldownSecs < 0 {
		cfg.CooldownSecs = 0
	}
	w.mu.Lock()
	w.cfg = cfg
	w.mu.Unlock()
}

// Notify asynchronously sends an alert when enabled, severity meets threshold, and cooldown has elapsed.
func (w *WebhookNotifier) Notify(alert WebhookAlert) {
	w.mu.Lock()
	cfg := w.cfg
	if !cfg.Enabled || cfg.URL == "" || alert.Severity < cfg.MinSeverity {
		w.mu.Unlock()
		return
	}
	key := alert.DedupKey
	if key == "" {
		key = fmt.Sprintf("%s:%s:%d", alert.AgentID, alert.Action, alert.Severity)
	}
	now := time.Now()
	if cfg.CooldownSecs > 0 {
		if prev, ok := w.lastHit[key]; ok && now.Sub(prev) < time.Duration(cfg.CooldownSecs)*time.Second {
			w.mu.Unlock()
			return
		}
	}
	w.lastHit[key] = now
	if len(w.lastHit) > 512 {
		cutoff := now.Add(-time.Duration(cfg.CooldownSecs*2+60) * time.Second)
		for k, ts := range w.lastHit {
			if ts.Before(cutoff) {
				delete(w.lastHit, k)
			}
		}
	}
	w.mu.Unlock()

	if alert.Timestamp.IsZero() {
		alert.Timestamp = now
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = w.postAlert(ctx, cfg.URL, alert)
	}()
}

// SendTest synchronously posts a synthetic test alert to validate connectivity.
func (w *WebhookNotifier) SendTest(ctx context.Context) error {
	cfg := w.Config()
	if strings.TrimSpace(cfg.URL) == "" {
		return fmt.Errorf("webhook url is empty")
	}
	return w.postAlert(ctx, cfg.URL, WebhookAlert{
		DedupKey:  "test",
		AgentID:   "hub-local-01",
		Action:    "test",
		Stage:     "hub_alert_test",
		Severity:  4,
		Summary:   "MateSec alert webhook connectivity check succeeded.",
		Timestamp: time.Now(),
	})
}

func (w *WebhookNotifier) postAlert(ctx context.Context, url string, alert WebhookAlert) error {
	text := fmt.Sprintf("[MateSec][Sev %d] %s | agent=%s action=%s stage=%s",
		alert.Severity, alert.Summary, alert.AgentID, alert.Action, alert.Stage)
	// Universal envelope compatible with Feishu, DingTalk, WeCom, Slack, and generic webhooks.
	payload := map[string]any{
		"msg_type": "text",
		"content":  map[string]string{"text": text},
		"text":     text,
		"matesec": map[string]any{
			"agent_id":  alert.AgentID,
			"action":    alert.Action,
			"stage":     alert.Stage,
			"severity":  alert.Severity,
			"summary":   alert.Summary,
			"timestamp": alert.Timestamp.UTC().Format(time.RFC3339),
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := w.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}
