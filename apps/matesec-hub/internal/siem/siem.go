// Package siem emits OCSF JSON Lines and RFC 5424 Syslog records for external
// SIEM / SOC ingestion.
package siem

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Emitter struct {
	mu      sync.Mutex
	logFile *os.File
}

func NewEmitter(ocsfLogPath string) (*Emitter, error) {
	if ocsfLogPath == "" {
		return &Emitter{}, nil
	}
	if err := os.MkdirAll(filepath.Dir(ocsfLogPath), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(ocsfLogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	return &Emitter{logFile: f}, nil
}

func (e *Emitter) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.logFile != nil {
		return e.logFile.Close()
	}
	return nil
}

// EmitOCSF appends a single OCSF JSON event line (and returns an RFC 5424 Syslog line).
func (e *Emitter) EmitOCSF(agentID, action, stage string, severity int, raw json.RawMessage) (string, error) {
	ts := time.Now().UTC().Format(time.RFC3339)
	pri := 134 // local0.info
	if severity >= 4 {
		pri = 132 // local0.warning
	}
	syslogLine := fmt.Sprintf("<%d>1 %s %s matesec-hub - - - action=%s stage=%s severity=%d %s",
		pri, ts, agentID, action, stage, severity, string(raw))

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.logFile != nil {
		if _, err := e.logFile.Write(append(raw, '\n')); err != nil {
			return syslogLine, err
		}
	}
	return syslogLine, nil
}
