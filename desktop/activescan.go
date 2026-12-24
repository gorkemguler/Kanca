package main

import (
	"context"
	"fmt"

	"github.com/gorkemguler/kanca/internal/activescan"
	"github.com/gorkemguler/kanca/internal/scanner"
)

// GetFindings returns all scanner findings.
func (a *App) GetFindings() []scanner.Finding { return a.scanner.Findings() }

// SetFindingStatus moves findings through the triage workflow
// (new/confirmed/resolved/false-positive).
func (a *App) SetFindingStatus(ids []int64, status string) error {
	if !a.scanner.SetStatus(ids, scanner.Status(status)) {
		return fmt.Errorf("the findings are gone, or %q isn't a status", status)
	}
	return nil
}

// ClearFindings discards recorded findings.
func (a *App) ClearFindings() { a.scanner.Clear() }

// findingAdder records findings for as long as the session they belong to is
// open: a scan of what was there before a project was opened may still end
// afterwards.
func (a *App) findingAdder() func(scanner.Finding) bool {
	session := a.session.Load()
	return func(f scanner.Finding) bool {
		return a.session.Load() == session && a.scanner.Add(f)
	}
}

// activeScanHandle identifies one run of a single-flow scan.
type activeScanHandle struct{ cancel context.CancelFunc }

// ActiveScanDone is emitted as "activescan:done" when a single-flow scan ends.
type ActiveScanDone struct {
	FlowID  int64  `json:"flowId"`
	Message string `json:"message"`
}

// ActiveScan runs a bounded set of probes against a single captured request and
// merges any findings into the Findings list. Only targets may be scanned.
// When aggressive is true it additionally runs
// boolean/time-based SQLi and time-based command-injection probes, which make the
// target do observable work; plus adds the checks ported from ActiveScan++.
// Probing runs in the background; results arrive as scanner:finding events, then
// activescan:done.
func (a *App) ActiveScan(flowID int64, aggressive, plus bool) error {
	f, err := a.flow(flowID)
	if err != nil {
		return err
	}
	if err := a.checkTarget(f.Host); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &activeScanHandle{cancel: cancel}
	add := a.findingAdder()
	a.activeScanMu.Lock()
	if prev := a.activeScanCancel[flowID]; prev != nil {
		prev.cancel()
	}
	if a.activeScanCancel == nil {
		a.activeScanCancel = map[int64]*activeScanHandle{}
	}
	a.activeScanCancel[flowID] = h
	a.activeScanMu.Unlock()
	go func() {
		defer func() {
			a.activeScanMu.Lock()
			if a.activeScanCancel[flowID] == h {
				delete(a.activeScanCancel, flowID)
			}
			a.activeScanMu.Unlock()
			cancel()
		}()
		findings, err := activescan.Run(ctx, activescan.Config{
			Scheme: f.Scheme, Host: f.Host, Raw: f.Request.Raw,
			InsecureUpstream: true, Aggressive: aggressive, Plus: plus,
		})
		for _, fnd := range findings {
			fnd.FlowID = flowID
			add(fnd)
		}
		done := ActiveScanDone{FlowID: flowID}
		if ctx.Err() != nil {
			done.Message = "stopped"
		} else if err != nil {
			done.Message = err.Error()
		}
		a.emit("activescan:done", done)
	}()
	return nil
}

// StopActiveScan cancels a running single-flow scan.
func (a *App) StopActiveScan(flowID int64) {
	a.activeScanMu.Lock()
	defer a.activeScanMu.Unlock()
	if h := a.activeScanCancel[flowID]; h != nil {
		h.cancel()
		delete(a.activeScanCancel, flowID)
	}
}
