package harness

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/matesec/matesec-hub/internal/store"
)

const (
	StateRunning = "running"
	StatePaused  = "paused"
	StateStopped = "stopped"

	defaultWorkers = 4
	maxWorkers     = 16
	queueCapacity  = 64
	eventRingSize  = 60
)

// ErrRuntimePaused is returned when a synchronous run is submitted while scheduling is paused.
var ErrRuntimePaused = errors.New("harness runtime is paused")

// ErrQueueFull is returned when the bounded worker queue cannot accept more jobs.
var ErrQueueFull = errors.New("harness runtime queue is full")

// ErrBurstShed is returned when a single session exceeds the 1s burst ceiling.
var ErrBurstShed = errors.New("session burst rate exceeded")

const burstLimitPerSec = 8

// RuntimeEvent is pushed to SSE subscribers and stored in the recent event ring buffer.
type RuntimeEvent struct {
	EventID     string         `json:"event_id"`
	Type        string         `json:"type"` // state_changed | run_queued | stage_done | checkpoint_created | approval_waiting | approval_resolved | run_resumed | run_completed | run_cancelled | checkpoint_reverted | circuit_changed | patrol_tick
	RunID       string         `json:"run_id,omitempty"`
	Title       string         `json:"title"`
	Detail      string         `json:"detail"`
	Severity    string         `json:"severity"` // info | success | warning | critical
	TimestampMs int64          `json:"timestamp_ms"`
	Data        map[string]any `json:"data,omitempty"`
}

// ActiveRunHandle tracks an in-flight run executing on a managed worker goroutine.
type ActiveRunHandle struct {
	RunID       string `json:"run_id"`
	ScenarioID  string `json:"scenario_id"`
	SessionID   string `json:"session_id"`
	Stage       string `json:"stage"`
	StartedAtMs int64  `json:"started_at_ms"`
}

// ManagerSnapshot captures the live health and concurrency state of the Go Harness Manager.
type ManagerSnapshot struct {
	State           string            `json:"state"`
	UptimeSec       int64             `json:"uptime_sec"`
	WorkerCount     int               `json:"worker_count"`
	ActiveCount     int               `json:"active_count"`
	QueueDepth      int               `json:"queue_depth"`
	TotalDispatched int64             `json:"total_dispatched"`
	TotalCompleted  int64             `json:"total_completed"`
	TotalCancelled  int64             `json:"total_cancelled"`
	SSESubscribers  int               `json:"sse_subscribers"`
	ActiveHandles   []ActiveRunHandle `json:"active_handles"`
	RecentEvents    []RuntimeEvent    `json:"recent_events"`
}

// RespondInput represents a rapid-response execution request submitted to the worker pool.
type RespondInput struct {
	ScenarioID string `json:"scenario_id"`
	SessionID  string `json:"session_id"`
	SourceIP   string `json:"source_ip"`
	ToolName   string `json:"tool_name"`
	Payload    string `json:"payload"`
	HitlMode   string `json:"hitl_mode"` // ask | smart | allow_tools | allow_all
	TargetHost string `json:"target_host"`
}

// EvaluationResult decouples internal/harness from internal/grpcapi MCP fusion logic.
type EvaluationResult struct {
	RiskScore          int
	Action             string
	HarnessOutcome     string
	Explanation        string
	AssignedExpertID   string
	AssignedExpertName string
}

// Callbacks connects the managed runtime to HubServer capabilities without circular imports.
type Callbacks struct {
	Evaluate       func(toolName, payload, sessionID string) EvaluationResult
	ResolveRoute   func() (route string, failover bool, reason string)
	EnqueueCommand func(agentID, cmdType string, payload map[string]any)
	SetPanic       func(enabled bool, mode string)
}

type workItem struct {
	runID  string
	req    RespondInput
	ctx    context.Context
	cancel context.CancelFunc
	result chan workResult
}

type workResult struct {
	record store.HarnessRunRecord
	err    error
}

type activeEntry struct {
	handle ActiveRunHandle
	cancel context.CancelFunc
}

// Manager is the process-wide supervisor owning worker goroutines, live event bus,
// run cancellation, HITL resume orchestration, and the 24x7 defense patrol loop.
type Manager struct {
	store *store.Store
	cb    Callbacks

	mu             sync.RWMutex
	state          string
	startedAt      time.Time
	workerTarget   int
	activeWorkers  int
	rootCtx        context.Context
	rootCancel     context.CancelFunc
	doneCh         chan struct{}
	activeRuns     map[string]*activeEntry
	subscribers    map[int]chan RuntimeEvent
	nextSubID      int
	eventRing      []RuntimeEvent
	eventSeq       atomic.Int64
	runSeq         atomic.Int64
	totalDispatch   atomic.Int64
	totalComplete   atomic.Int64
	totalCancelled  atomic.Int64
	panicRecoveries atomic.Int64
	burstShedCount  atomic.Int64
	latencyHist     latencyHistogram
	burstMu         sync.Mutex
	sessionBursts   map[string][]int64

	jobCh     chan *workItem
	scaleDown chan struct{}
	wg        sync.WaitGroup
}

// NewManager creates an unstarted Harness Manager bound to the SQLite store and Hub callbacks.
func NewManager(st *store.Store, cb Callbacks) *Manager {
	if cb.Evaluate == nil {
		cb.Evaluate = func(toolName, payload, sessionID string) EvaluationResult {
			return EvaluationResult{RiskScore: 10, Action: "allow", HarnessOutcome: "allowed", Explanation: "default"}
		}
	}
	if cb.ResolveRoute == nil {
		cb.ResolveRoute = func() (string, bool, string) {
			return store.OfflineProviderID + "/" + store.OfflineModelID, false, "offline default"
		}
	}
	if cb.EnqueueCommand == nil {
		cb.EnqueueCommand = func(string, string, map[string]any) {}
	}
	if cb.SetPanic == nil {
		cb.SetPanic = func(bool, string) {}
	}
	return &Manager{
		store:        st,
		cb:           cb,
		state:        StateStopped,
		workerTarget: defaultWorkers,
		activeRuns:   make(map[string]*activeEntry),
		subscribers:  make(map[int]chan RuntimeEvent),
		eventRing:    make([]RuntimeEvent, 0, eventRingSize),
		sessionBursts: make(map[string][]int64),
		jobCh:        make(chan *workItem, queueCapacity),
		scaleDown:    make(chan struct{}, maxWorkers),
		doneCh:       make(chan struct{}),
	}
}

// Start boots the managed worker pool and the 24x7 patrol loop. Idempotent.
func (m *Manager) Start(parent context.Context) {
	m.mu.Lock()
	if m.state == StateRunning || m.state == StatePaused {
		m.mu.Unlock()
		return
	}
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	m.rootCtx = ctx
	m.rootCancel = cancel
	m.doneCh = make(chan struct{})
	m.startedAt = time.Now()
	m.state = StateRunning
	target := m.workerTarget
	if target < 1 {
		target = defaultWorkers
		m.workerTarget = target
	}
	m.mu.Unlock()

	for i := 0; i < target; i++ {
		m.spawnWorker()
	}
	m.wg.Add(1)
	go m.patrolLoop(ctx)

	m.publish(RuntimeEvent{
		Type:     "state_changed",
		Title:    "Runtime started",
		Detail:   fmt.Sprintf("Managed Harness Runtime booted with %d worker(s)", target),
		Severity: "success",
		Data:     map[string]any{"state": StateRunning, "worker_count": target},
	})
}

// Stop gracefully drains workers and terminates background loops.
func (m *Manager) Stop(ctx context.Context) {
	m.mu.Lock()
	if m.state == StateStopped {
		m.mu.Unlock()
		return
	}
	m.state = StateStopped
	cancel := m.rootCancel
	done := m.doneCh
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	waitCh := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(waitCh)
	}()
	select {
	case <-waitCh:
	case <-ctx.Done():
	}
	select {
	case <-done:
	default:
		close(done)
	}
}

// Done returns a channel closed when the manager stops.
func (m *Manager) Done() <-chan struct{} {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.doneCh
}

// Pause halts new run dispatching while keeping SSE and patrol visibility alive.
func (m *Manager) Pause() {
	m.mu.Lock()
	if m.state != StateRunning {
		m.mu.Unlock()
		return
	}
	m.state = StatePaused
	m.mu.Unlock()
	m.publish(RuntimeEvent{
		Type:     "state_changed",
		Title:    "Runtime paused",
		Detail:   "New run dispatching paused by operator",
		Severity: "warning",
		Data:     map[string]any{"state": StatePaused},
	})
}

// Resume restores run dispatching on the managed worker pool.
func (m *Manager) Resume() {
	m.mu.Lock()
	if m.state != StatePaused {
		m.mu.Unlock()
		return
	}
	m.state = StateRunning
	m.mu.Unlock()
	m.publish(RuntimeEvent{
		Type:     "state_changed",
		Title:    "Runtime resumed",
		Detail:   "Managed worker pool accepting runs again",
		Severity: "success",
		Data:     map[string]any{"state": StateRunning},
	})
}

// ScaleWorkers dynamically resizes the live worker goroutine pool between 1 and 16.
func (m *Manager) ScaleWorkers(n int) int {
	if n < 1 {
		n = 1
	}
	if n > maxWorkers {
		n = maxWorkers
	}
	m.mu.Lock()
	prev := m.workerTarget
	m.workerTarget = n
	running := m.state != StateStopped
	m.mu.Unlock()

	if running {
		if n > prev {
			for i := 0; i < n-prev; i++ {
				m.spawnWorker()
			}
		} else if n < prev {
			for i := 0; i < prev-n; i++ {
				select {
				case m.scaleDown <- struct{}{}:
				default:
				}
			}
		}
	}
	m.publish(RuntimeEvent{
		Type:     "state_changed",
		Title:    "Worker pool scaled",
		Detail:   fmt.Sprintf("Worker concurrency adjusted %d -> %d", prev, n),
		Severity: "info",
		Data:     map[string]any{"worker_count": n},
	})
	return n
}

func (m *Manager) spawnWorker() {
	m.mu.Lock()
	ctx := m.rootCtx
	m.activeWorkers++
	m.mu.Unlock()

	m.wg.Add(1)
	go func() {
		defer func() {
			m.mu.Lock()
			m.activeWorkers--
			m.mu.Unlock()
			m.wg.Done()
		}()
		for {
			select {
			case <-ctx.Done():
				return
			case <-m.scaleDown:
				return
			case item := <-m.jobCh:
				rec, err := m.executeItem(item)
				if item.result != nil {
					item.result <- workResult{record: rec, err: err}
				}
			}
		}
	}()
}

// Subscribe registers a live SSE event listener with a bounded buffer and returns an unsubscribe func.
func (m *Manager) Subscribe() (<-chan RuntimeEvent, func()) {
	ch := make(chan RuntimeEvent, 32)
	m.mu.Lock()
	id := m.nextSubID
	m.nextSubID++
	m.subscribers[id] = ch
	m.mu.Unlock()

	unsub := func() {
		m.mu.Lock()
		if existing, ok := m.subscribers[id]; ok {
			delete(m.subscribers, id)
			close(existing)
		}
		m.mu.Unlock()
	}
	return ch, unsub
}

func (m *Manager) publish(ev RuntimeEvent) {
	if ev.TimestampMs == 0 {
		ev.TimestampMs = time.Now().UnixMilli()
	}
	if ev.EventID == "" {
		ev.EventID = fmt.Sprintf("evt-%d-%d", ev.TimestampMs, m.eventSeq.Add(1))
	}
	if ev.Severity == "" {
		ev.Severity = "info"
	}

	m.mu.Lock()
	if len(m.eventRing) >= eventRingSize {
		copy(m.eventRing, m.eventRing[1:])
		m.eventRing[len(m.eventRing)-1] = ev
	} else {
		m.eventRing = append(m.eventRing, ev)
	}
	subs := make([]chan RuntimeEvent, 0, len(m.subscribers))
	for _, ch := range m.subscribers {
		subs = append(subs, ch)
	}
	m.mu.Unlock()

	for _, ch := range subs {
		select {
		case ch <- ev:
		default:
			// Drop oldest-tolerant: slow SSE client never blocks the defense data plane.
		}
	}
}

// Snapshot returns the current live state, active runs, and recent event history.
func (m *Manager) Snapshot() ManagerSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var uptime int64
	if !m.startedAt.IsZero() && m.state != StateStopped {
		uptime = int64(time.Since(m.startedAt).Seconds())
	}
	handles := make([]ActiveRunHandle, 0, len(m.activeRuns))
	for _, e := range m.activeRuns {
		handles = append(handles, e.handle)
	}
	events := make([]RuntimeEvent, len(m.eventRing))
	for i := range m.eventRing {
		events[len(m.eventRing)-1-i] = m.eventRing[i]
	}
	return ManagerSnapshot{
		State:           m.state,
		UptimeSec:       uptime,
		WorkerCount:     m.workerTarget,
		ActiveCount:     len(m.activeRuns),
		QueueDepth:      len(m.jobCh),
		TotalDispatched: m.totalDispatch.Load(),
		TotalCompleted:  m.totalComplete.Load(),
		TotalCancelled:  m.totalCancelled.Load(),
		SSESubscribers:  len(m.subscribers),
		ActiveHandles:   handles,
		RecentEvents:    events,
	}
}

func normalizeInput(req RespondInput) RespondInput {
	if strings.TrimSpace(req.SessionID) == "" {
		req.SessionID = fmt.Sprintf("sess-live-%d", time.Now().Unix()%1000)
	}
	if strings.TrimSpace(req.ScenarioID) == "" {
		req.ScenarioID = "custom-response"
	}
	if strings.TrimSpace(req.ToolName) == "" {
		req.ToolName = "read_file"
	}
	if strings.TrimSpace(req.TargetHost) == "" {
		req.TargetHost = "gateway-edge-01"
	}
	if strings.TrimSpace(req.HitlMode) == "" {
		req.HitlMode = "smart"
	}
	return req
}

func (m *Manager) prepareWorkItem(ctx context.Context, req RespondInput, syncResult bool) (*workItem, error) {
	m.mu.RLock()
	st := m.state
	rootCtx := m.rootCtx
	m.mu.RUnlock()
	if st == StateStopped {
		m.Start(context.Background())
		m.mu.RLock()
		rootCtx = m.rootCtx
		st = m.state
		m.mu.RUnlock()
	}
	if st == StatePaused {
		return nil, ErrRuntimePaused
	}
	req = normalizeInput(req)
	if !m.allowSessionBurst(req.SessionID) {
		m.burstShedCount.Add(1)
		m.publish(RuntimeEvent{
			Type:     "burst_shed",
			Title:    "Session burst shed",
			Detail:   fmt.Sprintf("session=%s exceeded %d req/s", req.SessionID, burstLimitPerSec),
			Severity: "warning",
		})
		return nil, ErrBurstShed
	}
	runID := fmt.Sprintf("run-%d-%d", time.Now().UnixMilli(), m.runSeq.Add(1))
	baseCtx := rootCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	if ctx != nil {
		var cancel context.CancelFunc
		baseCtx, cancel = context.WithCancel(baseCtx)
		go func() {
			select {
			case <-ctx.Done():
				cancel()
			case <-baseCtx.Done():
			}
		}()
		item := &workItem{runID: runID, req: req, ctx: baseCtx, cancel: cancel}
		if syncResult {
			item.result = make(chan workResult, 1)
		}
		return item, nil
	}
	itemCtx, cancel := context.WithCancel(baseCtx)
	item := &workItem{runID: runID, req: req, ctx: itemCtx, cancel: cancel}
	if syncResult {
		item.result = make(chan workResult, 1)
	}
	return item, nil
}

// SubmitSync dispatches a run onto the managed worker pool and waits for its 5-stage result.
func (m *Manager) SubmitSync(ctx context.Context, req RespondInput) (store.HarnessRunRecord, error) {
	item, err := m.prepareWorkItem(ctx, req, true)
	if err != nil {
		return store.HarnessRunRecord{}, err
	}
	m.totalDispatch.Add(1)
	m.publish(RuntimeEvent{
		Type:     "run_queued",
		RunID:    item.runID,
		Title:    fmt.Sprintf("Queued %s", item.req.ScenarioID),
		Detail:   fmt.Sprintf("session=%s tool=%s", item.req.SessionID, item.req.ToolName),
		Severity: "info",
	})
	select {
	case m.jobCh <- item:
	default:
		item.cancel()
		return store.HarnessRunRecord{}, ErrQueueFull
	}
	select {
	case res := <-item.result:
		return res.record, res.err
	case <-ctx.Done():
		item.cancel()
		return store.HarnessRunRecord{}, ctx.Err()
	}
}

// SubmitAsync queues a run onto the worker pool and returns its run_id immediately.
func (m *Manager) SubmitAsync(req RespondInput) (string, error) {
	item, err := m.prepareWorkItem(nil, req, false)
	if err != nil {
		return "", err
	}
	m.totalDispatch.Add(1)
	m.publish(RuntimeEvent{
		Type:     "run_queued",
		RunID:    item.runID,
		Title:    fmt.Sprintf("Queued async %s", item.req.ScenarioID),
		Detail:   fmt.Sprintf("session=%s tool=%s", item.req.SessionID, item.req.ToolName),
		Severity: "info",
	})
	select {
	case m.jobCh <- item:
		return item.runID, nil
	default:
		item.cancel()
		return "", ErrQueueFull
	}
}

func (m *Manager) setActiveStage(runID, stage string) {
	m.mu.Lock()
	if e, ok := m.activeRuns[runID]; ok {
		e.handle.Stage = stage
	}
	m.mu.Unlock()
}

func (m *Manager) executeItem(item *workItem) (rec store.HarnessRunRecord, err error) {
	started := time.Now()
	now := started.UnixMilli()
	req := item.req
	runID := item.runID

	m.mu.Lock()
	m.activeRuns[runID] = &activeEntry{
		handle: ActiveRunHandle{
			RunID:       runID,
			ScenarioID:  req.ScenarioID,
			SessionID:   req.SessionID,
			Stage:       "reflex_slm_triage",
			StartedAtMs: now,
		},
		cancel: item.cancel,
	}
	m.mu.Unlock()
	defer func() {
		if r := recover(); r != nil {
			m.panicRecoveries.Add(1)
			err = fmt.Errorf("worker panic recovered: %v", r)
			m.publish(RuntimeEvent{
				Type:     "worker_panic_recovered",
				RunID:    runID,
				Title:    "Worker panic recovered",
				Detail:   fmt.Sprintf("session=%s err=%v", req.SessionID, r),
				Severity: "critical",
			})
		}
		m.latencyHist.Observe(time.Since(started).Microseconds())
		item.cancel()
		m.mu.Lock()
		delete(m.activeRuns, runID)
		m.mu.Unlock()
	}()

	stages := make([]store.RunStageRecord, 0, 5)
	cpIDs := make([]string, 0, 2)
	apprIDs := make([]string, 0, 1)

	// Stage 1: Reflex SLM Triage
	s1 := time.Now()
	fusion := m.cb.Evaluate(req.ToolName, req.Payload, req.SessionID)
	st1Status := "pass"
	if fusion.RiskScore >= 55 {
		st1Status = "warn"
	}
	stages = append(stages, store.RunStageRecord{
		Stage:     "reflex_slm_triage",
		Status:    st1Status,
		Detail:    fmt.Sprintf("risk=%d/100 action=%s expert=%s", fusion.RiskScore, fusion.Action, fusion.AssignedExpertName),
		LatencyUs: time.Since(s1).Microseconds(),
	})

	// Check cancellation between stages.
	if item.ctx.Err() != nil {
		return m.finishCancelled(runID, now, req, fusion.RiskScore, stages, cpIDs, apprIDs, started), nil
	}

	// Stage 2: Host Dispatch Guard & Failover Route Selection
	m.setActiveStage(runID, "host_dispatch_guard")
	s2 := time.Now()
	route, failover, routeReason := m.cb.ResolveRoute()
	st2Status := "pass"
	if fusion.HarnessOutcome == "blocked" {
		st2Status = "block"
	} else if failover {
		st2Status = "warn"
	}
	stages = append(stages, store.RunStageRecord{
		Stage:     "host_dispatch_guard",
		Status:    st2Status,
		Detail:    fmt.Sprintf("host=%s guard=%s route=%s (%s)", req.TargetHost, fusion.HarnessOutcome, route, routeReason),
		LatencyUs: time.Since(s2).Microseconds(),
	})

	// Stage 3: Reflex Containment (COMMAND_TYPE_ISOLATE_SESSION + Reversible Checkpoint)
	m.setActiveStage(runID, "reflex_containment")
	s3 := time.Now()
	reflexAction := "allow"
	runStatus := "allowed"
	if fusion.RiskScore >= 55 || fusion.HarnessOutcome == "blocked" {
		if fusion.Action == "tarpit" {
			reflexAction = "tarpit_divert"
		} else {
			reflexAction = "isolate_session"
		}
		runStatus = "contained"
		m.cb.EnqueueCommand("*", "COMMAND_TYPE_ISOLATE_SESSION", map[string]any{
			"session_id": req.SessionID,
			"reason":     fusion.Explanation,
			"run_id":     runID,
		})
		cpID := fmt.Sprintf("cp-%d-%d", now, m.eventSeq.Add(1))
		_ = m.store.SaveActionCheckpoint(store.ActionCheckpointRecord{
			CheckpointID:    cpID,
			RunID:           runID,
			ActionKind:      "isolate_session",
			Target:          req.SessionID,
			BeforeStateJSON: fmt.Sprintf(`{"session_id":%q,"isolated":false}`, req.SessionID),
			AfterStateJSON:  fmt.Sprintf(`{"session_id":%q,"isolated":true,"mode":%q}`, req.SessionID, reflexAction),
			Reversible:      true,
			Reverted:        false,
			CreatedAtMs:     now,
		})
		cpIDs = append(cpIDs, cpID)
		stages = append(stages, store.RunStageRecord{
			Stage:     "reflex_containment",
			Status:    "executed",
			Detail:    fmt.Sprintf("Queued %s on session '%s' (checkpoint=%s)", reflexAction, req.SessionID, cpID),
			LatencyUs: time.Since(s3).Microseconds(),
		})
		m.publish(RuntimeEvent{
			Type:     "checkpoint_created",
			RunID:    runID,
			Title:    "Reversible checkpoint created",
			Detail:   fmt.Sprintf("%s on %s (%s)", reflexAction, req.SessionID, cpID),
			Severity: "warning",
		})
	} else {
		stages = append(stages, store.RunStageRecord{
			Stage:     "reflex_containment",
			Status:    "pass",
			Detail:    "Risk below containment threshold; request allowed.",
			LatencyUs: time.Since(s3).Microseconds(),
		})
	}

	// Stage 4: HITL Escalation Gate (fleet_panic_block)
	m.setActiveStage(runID, "hitl_escalation_gate")
	s4 := time.Now()
	if fusion.RiskScore >= 80 {
		if strings.EqualFold(req.HitlMode, "allow_all") {
			m.cb.SetPanic(true, "block_all")
			cpPanic := fmt.Sprintf("cp-%d-%d", now, m.eventSeq.Add(1))
			_ = m.store.SaveActionCheckpoint(store.ActionCheckpointRecord{
				CheckpointID:    cpPanic,
				RunID:           runID,
				ActionKind:      "fleet_panic_block",
				Target:          "fleet-global",
				BeforeStateJSON: `{"panic_enabled":false}`,
				AfterStateJSON:  `{"panic_enabled":true,"mode":"block_all"}`,
				Reversible:      true,
				CreatedAtMs:     now,
			})
			cpIDs = append(cpIDs, cpPanic)
			runStatus = "completed"
			stages = append(stages, store.RunStageRecord{
				Stage:     "hitl_escalation_gate",
				Status:    "executed",
				Detail:    fmt.Sprintf("allow_all bypassed pause -> executed fleet_panic_block (checkpoint=%s)", cpPanic),
				LatencyUs: time.Since(s4).Microseconds(),
			})
		} else {
			apprID := fmt.Sprintf("appr-%d-%d", now, m.eventSeq.Add(1))
			_ = m.store.SavePendingApproval(store.PendingApprovalRecord{
				ApprovalID:  apprID,
				RunID:       runID,
				ActionKind:  "fleet_panic_block",
				Target:      req.SessionID,
				RiskScore:   fusion.RiskScore,
				Reason:      fmt.Sprintf("Critical threat (%d/100) requires approval before fleet panic block.", fusion.RiskScore),
				Status:      "pending",
				CreatedAtMs: now,
			})
			apprIDs = append(apprIDs, apprID)
			runStatus = "awaiting_approval"
			stages = append(stages, store.RunStageRecord{
				Stage:     "hitl_escalation_gate",
				Status:    "paused",
				Detail:    fmt.Sprintf("Paused fleet_panic_block under hitl_mode=%s (approval=%s)", req.HitlMode, apprID),
				LatencyUs: time.Since(s4).Microseconds(),
			})
			m.publish(RuntimeEvent{
				Type:     "approval_waiting",
				RunID:    runID,
				Title:    "Awaiting HITL approval",
				Detail:   fmt.Sprintf("fleet_panic_block paused for %s (%s)", req.SessionID, apprID),
				Severity: "warning",
			})
		}
	} else {
		stages = append(stages, store.RunStageRecord{
			Stage:     "hitl_escalation_gate",
			Status:    "pass",
			Detail:    fmt.Sprintf("No fleet escalation required (mode=%s)", req.HitlMode),
			LatencyUs: time.Since(s4).Microseconds(),
		})
	}

	// Stage 5: Connected Security Vendor SIEM Fan-out
	m.setActiveStage(runID, "vendor_siem_fanout")
	s5 := time.Now()
	dispatches := 0
	if fusion.RiskScore >= 55 {
		vendors, _ := m.store.ListVendorConnectors()
		for _, v := range vendors {
			if v.Enabled {
				v.DispatchedCount++
				_, _ = m.store.UpsertVendorConnector(v)
				dispatches++
			}
		}
	}
	st5Status := "pass"
	if dispatches > 0 {
		st5Status = "executed"
	}
	stages = append(stages, store.RunStageRecord{
		Stage:     "vendor_siem_fanout",
		Status:    st5Status,
		Detail:    fmt.Sprintf("Dispatched alerts to %d connected security vendor(s).", dispatches),
		LatencyUs: time.Since(s5).Microseconds(),
	})

	rec = store.HarnessRunRecord{
		RunID:            runID,
		CreatedAtMs:      now,
		ScenarioID:       req.ScenarioID,
		SessionID:        req.SessionID,
		RiskScore:        fusion.RiskScore,
		ReflexAction:     reflexAction,
		Status:           runStatus,
		TotalDurationUs:  time.Since(started).Microseconds(),
		RoutedModel:      route,
		FailoverUsed:     failover,
		AssignedExpertID: fusion.AssignedExpertID,
		Stages:           stages,
		CheckpointIDs:    cpIDs,
		ApprovalIDs:      apprIDs,
		VendorDispatches: dispatches,
	}
	_ = m.store.SaveHarnessRun(rec)
	m.totalComplete.Add(1)

	sev := "success"
	if runStatus == "awaiting_approval" {
		sev = "warning"
	} else if fusion.RiskScore >= 80 {
		sev = "critical"
	}
	m.publish(RuntimeEvent{
		Type:     "run_completed",
		RunID:    runID,
		Title:    fmt.Sprintf("Run %s (%s)", runStatus, req.ScenarioID),
		Detail:   fmt.Sprintf("risk=%d/100 latency=%dµs route=%s", fusion.RiskScore, rec.TotalDurationUs, route),
		Severity: sev,
	})
	return rec, nil
}

func (m *Manager) finishCancelled(
	runID string,
	now int64,
	req RespondInput,
	risk int,
	stages []store.RunStageRecord,
	cpIDs, apprIDs []string,
	started time.Time,
) store.HarnessRunRecord {
	rec := store.HarnessRunRecord{
		RunID:           runID,
		CreatedAtMs:     now,
		ScenarioID:      req.ScenarioID,
		SessionID:       req.SessionID,
		RiskScore:       risk,
		ReflexAction:    "cancelled",
		Status:          "cancelled",
		TotalDurationUs: time.Since(started).Microseconds(),
		Stages:          stages,
		CheckpointIDs:   cpIDs,
		ApprovalIDs:     apprIDs,
	}
	_ = m.store.SaveHarnessRun(rec)
	m.totalCancelled.Add(1)
	m.publish(RuntimeEvent{
		Type:     "run_cancelled",
		RunID:    runID,
		Title:    "Run cancelled",
		Detail:   fmt.Sprintf("Cancelled %s on %s", req.ScenarioID, req.SessionID),
		Severity: "warning",
	})
	return rec
}

// CancelRun cancels an active worker run or marks an awaiting_approval run as cancelled.
func (m *Manager) CancelRun(runID string) (*store.HarnessRunRecord, error) {
	m.mu.RLock()
	entry, active := m.activeRuns[runID]
	m.mu.RUnlock()
	if active && entry.cancel != nil {
		entry.cancel()
	}

	rec, err := m.store.GetHarnessRun(runID)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		if active {
			return nil, nil
		}
		return nil, nil
	}
	rec.Status = "cancelled"
	for i := range rec.Stages {
		if rec.Stages[i].Stage == "hitl_escalation_gate" && rec.Stages[i].Status == "paused" {
			rec.Stages[i].Status = "warn"
			rec.Stages[i].Detail += " -> cancelled by operator"
		}
	}
	for _, apprID := range rec.ApprovalIDs {
		_, _ = m.store.ResolvePendingApproval(apprID, false, "operator-cancel")
	}
	if err := m.store.SaveHarnessRun(*rec); err != nil {
		return nil, err
	}
	m.totalCancelled.Add(1)
	m.publish(RuntimeEvent{
		Type:     "run_cancelled",
		RunID:    rec.RunID,
		Title:    "Run cancelled",
		Detail:   fmt.Sprintf("Cancelled %s (%s)", rec.ScenarioID, rec.SessionID),
		Severity: "warning",
	})
	return rec, nil
}

// ResumeAfterApproval resolves a pending HITL approval and updates the parent HarnessRunRecord.
func (m *Manager) ResumeAfterApproval(approvalID string, approve bool, decidedBy string) (*store.PendingApprovalRecord, *store.ActionCheckpointRecord, *store.HarnessRunRecord, error) {
	if strings.TrimSpace(decidedBy) == "" {
		decidedBy = "soc-operator"
	}
	appr, err := m.store.ResolvePendingApproval(approvalID, approve, decidedBy)
	if err != nil || appr == nil {
		return appr, nil, nil, err
	}

	var cp *store.ActionCheckpointRecord
	if approve {
		if appr.ActionKind == "fleet_panic_block" {
			m.cb.SetPanic(true, "block_all")
		} else {
			m.cb.EnqueueCommand("*", "COMMAND_TYPE_ISOLATE_SESSION", map[string]any{
				"session_id":  appr.Target,
				"approval_id": appr.ApprovalID,
			})
		}
		now := time.Now().UnixMilli()
		rec := store.ActionCheckpointRecord{
			CheckpointID:    fmt.Sprintf("cp-%d-appr", now),
			RunID:           appr.RunID,
			ActionKind:      appr.ActionKind,
			Target:          appr.Target,
			BeforeStateJSON: `{"panic_enabled":false}`,
			AfterStateJSON:  `{"panic_enabled":true,"mode":"block_all"}`,
			Reversible:      true,
			CreatedAtMs:     now,
		}
		_ = m.store.SaveActionCheckpoint(rec)
		cp = &rec
	}

	// Update original paused HarnessRunRecord so operators see the live transition.
	run, _ := m.store.GetHarnessRun(appr.RunID)
	if run != nil {
		if approve {
			run.Status = "completed"
			if cp != nil {
				run.CheckpointIDs = append(run.CheckpointIDs, cp.CheckpointID)
			}
		} else {
			run.Status = "contained"
		}
		for i := range run.Stages {
			if run.Stages[i].Stage == "hitl_escalation_gate" {
				if approve {
					run.Stages[i].Status = "executed"
					run.Stages[i].Detail += fmt.Sprintf(" -> approved by %s", decidedBy)
				} else {
					run.Stages[i].Status = "pass"
					run.Stages[i].Detail += fmt.Sprintf(" -> rejected by %s", decidedBy)
				}
			}
		}
		_ = m.store.SaveHarnessRun(*run)
	}

	m.publish(RuntimeEvent{
		Type:     "approval_resolved",
		RunID:    appr.RunID,
		Title:    fmt.Sprintf("Approval %s", appr.Status),
		Detail:   fmt.Sprintf("%s %s by %s", appr.ActionKind, appr.Status, decidedBy),
		Severity: ternarySeverity(approve, "success", "info"),
	})
	if run != nil {
		m.publish(RuntimeEvent{
			Type:     "run_resumed",
			RunID:    run.RunID,
			Title:    fmt.Sprintf("Run resumed -> %s", run.Status),
			Detail:   fmt.Sprintf("session=%s", run.SessionID),
			Severity: "success",
		})
	}
	return appr, cp, run, nil
}

// RollbackCheckpoint marks a checkpoint reverted and dispatches the compensating action.
func (m *Manager) RollbackCheckpoint(cpID string) (*store.ActionCheckpointRecord, error) {
	cp, err := m.store.MarkCheckpointReverted(cpID)
	if err != nil || cp == nil {
		return cp, err
	}
	if cp.ActionKind == "fleet_panic_block" {
		m.cb.SetPanic(false, "active")
	} else {
		m.cb.EnqueueCommand("*", "COMMAND_TYPE_RESET_SESSION", map[string]any{
			"session_id":    cp.Target,
			"checkpoint_id": cp.CheckpointID,
		})
	}
	m.publish(RuntimeEvent{
		Type:     "checkpoint_reverted",
		RunID:    cp.RunID,
		Title:    "Checkpoint rolled back",
		Detail:   fmt.Sprintf("Reverted %s on %s (%s)", cp.ActionKind, cp.Target, cp.CheckpointID),
		Severity: "info",
	})
	return cp, nil
}

// TripCircuit opens a provider circuit breaker and broadcasts failover status.
func (m *Manager) TripCircuit(providerID string, statusCode int, reason string) (store.ProviderCircuitRecord, string, bool, error) {
	if strings.TrimSpace(providerID) == "" {
		if pool, err := m.store.GetActiveModelPool(); err == nil && pool.Primary.ProviderID != "" {
			providerID = pool.Primary.ProviderID
		} else {
			providerID = "primary-cloud"
		}
	}
	if statusCode == 0 {
		statusCode = 401
	}
	if strings.TrimSpace(reason) == "" {
		reason = fmt.Sprintf("HTTP %d upstream error", statusCode)
	}
	now := time.Now().UnixMilli()
	rec := store.ProviderCircuitRecord{
		ProviderID:          providerID,
		State:               "open",
		ConsecutiveFailures: 1,
		LastError:           reason,
		LastStatusCode:      statusCode,
		TrippedAtMs:         now,
		CooldownUntilMs:     now + 120_000,
	}
	if err := m.store.UpsertProviderCircuit(rec); err != nil {
		return rec, "", false, err
	}
	route, failover, _ := m.cb.ResolveRoute()
	m.publish(RuntimeEvent{
		Type:     "circuit_changed",
		Title:    fmt.Sprintf("Circuit opened (%s)", providerID),
		Detail:   fmt.Sprintf("%s -> routed to %s", reason, route),
		Severity: "warning",
	})
	return rec, route, failover, nil
}

// ResetCircuit clears one or all open circuits and broadcasts recovery.
func (m *Manager) ResetCircuit(providerID string) (string, bool) {
	if strings.TrimSpace(providerID) != "" {
		_ = m.store.ResetProviderCircuit(providerID)
	} else {
		circuits, _ := m.store.ListProviderCircuits()
		for _, c := range circuits {
			_ = m.store.ResetProviderCircuit(c.ProviderID)
		}
	}
	route, failover, _ := m.cb.ResolveRoute()
	m.publish(RuntimeEvent{
		Type:     "circuit_changed",
		Title:    "Circuit restored",
		Detail:   fmt.Sprintf("Active model route restored to %s", route),
		Severity: "success",
	})
	return route, failover
}

func (m *Manager) patrolLoop(ctx context.Context) {
	defer m.wg.Done()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.runDuePatrols(ctx)
		}
	}
}

func (m *Manager) runDuePatrols(ctx context.Context) {
	jobs, err := m.store.ListPatrolJobs()
	if err != nil {
		return
	}
	now := time.Now().UnixMilli()
	for _, job := range jobs {
		if ctx.Err() != nil {
			return
		}
		if !job.Enabled || job.NextRunMs > now {
			continue
		}
		_, _ = m.executePatrol(job)
	}
}

// TriggerPatrolNow executes one patrol job immediately regardless of its next scheduled time.
func (m *Manager) TriggerPatrolNow(jobID string) (*store.PatrolJobRecord, error) {
	job, err := m.store.GetPatrolJob(jobID)
	if err != nil || job == nil {
		return nil, err
	}
	return m.executePatrol(*job)
}

func (m *Manager) executePatrol(job store.PatrolJobRecord) (*store.PatrolJobRecord, error) {
	now := time.Now().UnixMilli()
	status := "ok"
	summary := "Sweep completed cleanly"

	switch job.Kind {
	case "circuit_recovery":
		circuits, _ := m.store.ListProviderCircuits()
		recovered := 0
		openCount := 0
		for _, c := range circuits {
			if c.State == "open" {
				if c.CooldownUntilMs > 0 && now >= c.CooldownUntilMs {
					_ = m.store.ResetProviderCircuit(c.ProviderID)
					recovered++
					m.publish(RuntimeEvent{
						Type:     "circuit_changed",
						Title:    fmt.Sprintf("Auto-recovered %s", c.ProviderID),
						Detail:   "Patrol restored expired open circuit breaker",
						Severity: "success",
					})
				} else {
					openCount++
				}
			}
		}
		if recovered > 0 {
			summary = fmt.Sprintf("Auto-recovered %d expired circuit(s); %d still cooling", recovered, openCount)
		} else if openCount > 0 {
			status = "warn"
			summary = fmt.Sprintf("%d circuit(s) currently open in cooldown", openCount)
		} else {
			summary = "All model provider circuits healthy"
		}

	case "killchain_sweep":
		kcSum, _ := m.store.GetKillChainSummary()
		if kcSum.ActiveKillChains > kcSum.IsolatedSessions {
			status = "warn"
			summary = fmt.Sprintf("%d active kill-chain(s) across %d session(s); %d isolated", kcSum.ActiveKillChains, kcSum.TrackedSessions, kcSum.IsolatedSessions)
		} else {
			summary = fmt.Sprintf("Scanned %d session(s); %d isolated", kcSum.TrackedSessions, kcSum.IsolatedSessions)
		}

	case "stale_approvals":
		pending, _ := m.store.ListPendingApprovals(true)
		aging := 0
		for _, p := range pending {
			if now-p.CreatedAtMs > 300_000 {
				aging++
			}
		}
		if aging > 0 {
			status = "warn"
			summary = fmt.Sprintf("%d pending approval(s) exceeding 5m SLA (%d total)", aging, len(pending))
		} else {
			summary = fmt.Sprintf("%d pending approval(s); all within SLA", len(pending))
		}

	case "agent_heartbeat":
		agents, _ := m.store.ListAgents()
		fresh := 0
		for _, a := range agents {
			if now-a.LastHeartbeatMs <= 120_000 {
				fresh++
			}
		}
		summary = fmt.Sprintf("%d/%d edge agent(s) reporting fresh heartbeats", fresh, len(agents))

	case "storage_slim":
		res, err := m.store.SlimAndPrune(50_000, 2_000, 5_000)
		if err != nil {
			status = "error"
			summary = err.Error()
		} else {
			summary = fmt.Sprintf("Pruned %d row(s); DB=%dB WAL=%dB", res.TotalPruned, res.HealthAfter.DBBytes, res.HealthAfter.WALBytes)
		}
	}

	nextRun := now + int64(job.IntervalSec)*1000
	updated, err := m.store.UpdatePatrolJobRun(job.ID, status, summary, now, nextRun)
	m.publish(RuntimeEvent{
		Type:     "patrol_tick",
		Title:    job.Name,
		Detail:   summary,
		Severity: ternarySeverity(status == "warn", "warning", "info"),
		Data:     map[string]any{"job_id": job.ID, "status": status},
	})
	return updated, err
}

// TriggerStorageSlim immediately prunes stale rows, truncates SQLite WAL, and notifies SSE subscribers.
func (m *Manager) TriggerStorageSlim() (store.SlimResult, error) {
	res, err := m.store.SlimAndPrune(50_000, 2_000, 5_000)
	if err != nil {
		return res, err
	}
	now := time.Now().UnixMilli()
	_, _ = m.store.UpdatePatrolJobRun(
		"patrol-storage-slim",
		"ok",
		fmt.Sprintf("Pruned %d row(s); DB=%dB WAL=%dB", res.TotalPruned, res.HealthAfter.DBBytes, res.HealthAfter.WALBytes),
		now,
		now+300_000,
	)
	m.publish(RuntimeEvent{
		Type:     "patrol_tick",
		Title:    "Storage slim completed",
		Detail:   fmt.Sprintf("Pruned %d row(s); WAL truncated (%dB)", res.TotalPruned, res.HealthAfter.WALBytes),
		Severity: "success",
		Data:     map[string]any{"pruned": res.TotalPruned},
	})
	return res, nil
}

func (m *Manager) allowSessionBurst(sessionID string) bool {
	now := time.Now().UnixMilli()
	cutoff := now - 1000
	m.burstMu.Lock()
	defer m.burstMu.Unlock()
	if len(m.sessionBursts) > 512 {
		for k, ts := range m.sessionBursts {
			if len(ts) == 0 || ts[len(ts)-1] < cutoff {
				delete(m.sessionBursts, k)
			}
		}
	}
	prev := m.sessionBursts[sessionID]
	kept := prev[:0]
	for _, t := range prev {
		if t >= cutoff {
			kept = append(kept, t)
		}
	}
	if len(kept) >= burstLimitPerSec {
		m.sessionBursts[sessionID] = kept
		return false
	}
	m.sessionBursts[sessionID] = append(kept, now)
	return true
}

// HealthSnapshot returns lock-free latency percentiles, Go runtime memory, resilience counters, and storage health.
func (m *Manager) HealthSnapshot() RuntimeHealth {
	p50, p95, p99, maxUs, total := m.latencyHist.Percentiles()
	goroutines, heapMB, numGC := captureGoMem()
	return RuntimeHealth{
		P50Us:           p50,
		P95Us:           p95,
		P99Us:           p99,
		MaxUs:           maxUs,
		TotalSamples:    total,
		Goroutines:      goroutines,
		HeapAllocMB:     heapMB,
		NumGC:           numGC,
		PanicRecoveries: m.panicRecoveries.Load(),
		BurstShedCount:  m.burstShedCount.Load(),
		Storage:         m.store.GetStorageHealth(),
	}
}

func ternarySeverity(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}
