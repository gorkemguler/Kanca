package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/gorkemguler/kanca/internal/history"
	"github.com/gorkemguler/kanca/internal/intruder"
)

// IntruderConfig is the frontend-facing attack description.
type IntruderConfig struct {
	Type   string `json:"type"`
	Scheme string `json:"scheme"`
	Host   string `json:"host"`
	// Template is the request as text (see rawtext) with the positions marked.
	Template string `json:"template"`
	Marker   string `json:"marker"`
	// Payloads is the literal, pre-expanded form (kept for compatibility).
	Payloads [][]string `json:"payloads"`
	// Specs, when non-empty, is expanded (numeric ranges + processors) into
	// the payload sets and takes precedence over Payloads.
	Specs     []intruder.PayloadSpec `json:"specs,omitempty"`
	GrepMatch string                 `json:"grepMatch"`
	// ExtractGrep harvests the first match (or capture group) per response.
	ExtractGrep string `json:"extractGrep"`
	Threads     int    `json:"threads"`
	// DelayMs waits this long between dispatches (WAF/rate-limit courtesy).
	DelayMs int `json:"delayMs"`
	// KeepLength leaves Content-Length alone instead of matching it to the
	// body with the payloads in it.
	KeepLength bool `json:"keepLength"`
}

// resolvePayloads expands Specs when present, otherwise returns the literal
// Payloads unchanged.
func (cfg IntruderConfig) resolvePayloads() [][]string {
	if len(cfg.Specs) == 0 {
		return cfg.Payloads
	}
	out := make([][]string, 0, len(cfg.Specs))
	for _, s := range cfg.Specs {
		out = append(out, s.Generate())
	}
	return out
}

// IntruderPreview reports how many requests a config would issue and how many
// positions the template defines, for confirmation before launching.
type IntruderPreview struct {
	Positions int `json:"positions"`
	Requests  int `json:"requests"`
	// Capped is true when the combination space exceeded
	// intruder.MaxPlannedRequests and the tail was dropped.
	Capped bool `json:"capped"`
}

// IntruderResults is emitted as "intruder:results", several at a time.
type IntruderResults struct {
	Run     int64             `json:"run"`
	Results []intruder.Result `json:"results"`
}

// IntruderDone is emitted as "intruder:done" after the last results of a run.
type IntruderDone struct {
	Run     int64 `json:"run"`
	Sent    int   `json:"sent"`
	Stopped bool  `json:"stopped"`
}

// attackRun is the latest attack. It stays after it ends, for its exchanges.
type attackRun struct {
	id      int64
	attack  *intruder.Attack
	cancel  context.CancelFunc
	flows   *history.Store
	flowIDs map[int]int64 // by result index; guarded by App.attackMu
}

// maxAttackBytes is how much traffic of an attack is kept to look at.
const maxAttackBytes = 256 << 20

// PreviewIntruder validates a config and returns its size without running.
func (a *App) PreviewIntruder(cfg IntruderConfig) (*IntruderPreview, error) {
	att, tmpl, err := a.buildAttack(cfg)
	if err != nil {
		return nil, err
	}
	return &IntruderPreview{Positions: tmpl.Positions(), Requests: att.Count(), Capped: att.Truncated()}, nil
}

// StartIntruder launches an attack, stopping any earlier one. run is a number of
// the caller's choice that its events carry.
func (a *App) StartIntruder(run int64, cfg IntruderConfig) error {
	att, _, err := a.buildAttack(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &attackRun{id: run, attack: att, cancel: cancel, flows: history.New(0), flowIDs: map[int]int64{}}
	r.flows.LimitBytes(maxAttackBytes)

	a.attackMu.Lock()
	if a.run != nil {
		a.run.cancel()
	}
	a.run = r
	a.attackMu.Unlock()

	go func() {
		defer cancel() // release the context once the run drains
		results := &batcher[intruder.Result]{gap: 100 * time.Millisecond, out: func(res []intruder.Result) {
			a.emit("intruder:results", IntruderResults{Run: run, Results: res})
		}}
		sent := 0
		for res := range att.Run(ctx) {
			sent++
			r.flows.Add(res.Flow)
			a.attackMu.Lock()
			r.flowIDs[res.Index] = res.Flow.ID
			a.attackMu.Unlock()
			results.add(res)
		}
		results.flush()
		a.emit("intruder:done", IntruderDone{Run: run, Sent: sent, Stopped: ctx.Err() != nil})
	}()
	return nil
}

// PauseIntruder freezes (true) or resumes (false) dispatching on the running
// attack. In-flight requests still finish.
func (a *App) PauseIntruder(paused bool) {
	if r := a.latestRun(); r != nil {
		r.attack.SetPaused(paused)
	}
}

// StopIntruder cancels a running attack.
func (a *App) StopIntruder() {
	if r := a.latestRun(); r != nil {
		r.cancel()
	}
}

func (a *App) latestRun() *attackRun {
	a.attackMu.Lock()
	defer a.attackMu.Unlock()
	return a.run
}

// IntruderExchange returns the exchange behind a result of the latest attack.
func (a *App) IntruderExchange(run int64, index int) (*FlowView, error) {
	r := a.latestRun()
	if r == nil || r.id != run {
		return nil, errors.New("the traffic of this attack isn't kept any more")
	}
	a.attackMu.Lock()
	id, ok := r.flowIDs[index]
	a.attackMu.Unlock()
	if !ok {
		return nil, fmt.Errorf("the attack has no result %d", index)
	}
	f, ok := r.flows.Get(id)
	if !ok {
		return nil, fmt.Errorf("only the latest %d MB of an attack's traffic is kept", maxAttackBytes>>20)
	}
	return a.toFlowView(f), nil
}

func (a *App) buildAttack(cfg IntruderConfig) (*intruder.Attack, *intruder.Template, error) {
	raw, err := a.text.Decode(cfg.Template)
	if err != nil {
		return nil, nil, err
	}
	tmpl, err := intruder.Parse(raw, cfg.Marker)
	if err != nil {
		return nil, nil, err
	}
	att, err := intruder.NewAttack(tmpl, intruder.Config{
		Type:             intruder.AttackType(cfg.Type),
		Scheme:           cfg.Scheme,
		Host:             cfg.Host,
		Payloads:         cfg.resolvePayloads(),
		Concurrency:      cfg.Threads,
		GrepMatch:        cfg.GrepMatch,
		ExtractGrep:      cfg.ExtractGrep,
		DelayMs:          cfg.DelayMs,
		KeepLength:       cfg.KeepLength,
		InsecureUpstream: true,
	})
	if err != nil {
		return nil, nil, err
	}
	return att, tmpl, nil
}
