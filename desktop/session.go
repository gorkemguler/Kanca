package main

import (
	"context"
	"fmt"
	"math"
	"os"
	"syscall"

	"github.com/gorkemguler/kanca/internal/har"
	"github.com/gorkemguler/kanca/internal/project"
	"github.com/gorkemguler/kanca/internal/proxy"
	"github.com/gorkemguler/kanca/internal/repeater"
	"github.com/gorkemguler/kanca/internal/safefile"
	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

// SessionInfo tells the UI how much would be lost with the session.
type SessionInfo struct {
	Requests int `json:"requests"`
	// Unsaved counts the requests captured since the session was last saved.
	Unsaved int64 `json:"unsaved"`
}

// GetSession describes the current session.
func (a *App) GetSession() SessionInfo {
	return SessionInfo{Requests: a.store.Len(), Unsaved: a.unsaved.Load()}
}

// ExportHAR asks for a location and writes the captured history there as a HAR
// 1.2 archive. It returns the path, "" if the dialog was cancelled.
func (a *App) ExportHAR() (string, error) {
	path, err := wruntime.SaveFileDialog(a.ctx, wruntime.SaveDialogOptions{
		Title:           "Export HAR",
		DefaultFilename: "kanca-export.har",
		Filters:         []wruntime.FileFilter{{DisplayName: "HAR archive (*.har)", Pattern: "*.har"}},
	})
	if err != nil || path == "" {
		return "", err
	}
	data, err := har.Marshal(a.store.Snapshot(), appVersion)
	if err != nil {
		return "", err
	}
	return path, safefile.Write(path, data)
}

// SaveProject asks for a location and writes the session to a project file
// there. It returns the path, "" if the dialog was cancelled.
func (a *App) SaveProject() (string, error) {
	path, err := wruntime.SaveFileDialog(a.ctx, wruntime.SaveDialogOptions{
		Title:           "Save Kanca project",
		DefaultFilename: "session.kanca.json",
		Filters:         []wruntime.FileFilter{{DisplayName: "Kanca project (*.json)", Pattern: "*.json"}},
	})
	if err != nil || path == "" {
		return "", err
	}
	return path, a.saveProjectTo(path)
}

func (a *App) saveProjectTo(path string) error {
	// What is captured while saving may not be in the file.
	unsaved := a.unsaved.Load()
	flows := a.store.Snapshot()
	dtos := make([]project.FlowDTO, 0, len(flows))
	for _, f := range flows {
		dtos = append(dtos, project.FromFlow(f))
	}
	var tabs []project.RepeaterTab
	for _, t := range a.rep.Tabs() {
		tabs = append(tabs, project.RepeaterTab{Name: t.Name, Scheme: t.Scheme, Host: t.Host, Raw: t.Raw})
	}
	sc := a.GetScope()
	err := project.Save(path, project.File{
		Version:    appVersion,
		Flows:      dtos,
		Rules:      a.rules.List(),
		Findings:   a.scanner.Findings(),
		ScopeOn:    sc.Enabled,
		ScopeHosts: sc.Hosts,
		Repeater:   tabs,
		WebSockets: a.ws.save(),
	})
	if err == nil {
		a.unsaved.Add(-unsaved)
	}
	return err
}

// LoadProject asks for a project file and replaces the current session with its
// contents. It returns the path, "" if the dialog was cancelled.
func (a *App) LoadProject() (string, error) {
	path, err := wruntime.OpenFileDialog(a.ctx, wruntime.OpenDialogOptions{
		Title:   "Open Kanca project",
		Filters: []wruntime.FileFilter{{DisplayName: "Kanca project (*.json)", Pattern: "*.json"}},
	})
	if err != nil || path == "" {
		return "", err
	}
	return path, a.loadProjectFrom(path)
}

func (a *App) loadProjectFrom(path string) error {
	f, err := project.Load(path)
	if err != nil {
		return err
	}
	// The last thing that can fail comes first, so a file that can't be used
	// leaves the session as it was.
	if err := a.rules.Replace(f.Rules); err != nil {
		return fmt.Errorf("load project rules: %w", err)
	}
	a.stopScans()
	a.session.Add(1)

	flows := f.FlowList()
	ids := renumber(flows)
	a.store.Load(flows)
	findings := f.Findings
	for i := range findings {
		findings[i].FlowID = ids[findings[i].FlowID]
	}
	a.scanner.Restore(findings)
	if findings == nil {
		for _, fl := range flows {
			a.scanner.Queue(fl)
		}
	}
	tabs := make([]repeater.Tab, 0, len(f.Repeater))
	for _, t := range f.Repeater {
		tabs = append(tabs, repeater.Tab{Name: t.Name, Scheme: t.Scheme, Host: t.Host, Raw: t.Raw})
	}
	a.rep.Restore(tabs)
	for i, s := range f.WebSockets {
		id, ok := ids[s.ID]
		if !ok { // its handshake isn't among the flows
			id = 1 + proxy.ReserveFlowIDs(1, 1)
		}
		f.WebSockets[i].ID = id
	}
	a.ws.restore(f.WebSockets)
	a.unsaved.Store(0)
	a.SetScope(ScopeConfig{Enabled: f.ScopeOn, Hosts: f.ScopeHosts})
	a.emit("project:loaded", nil)
	a.emit("history:reset", nil)
	return nil
}

// stopScans ends everything that sends requests on behalf of the session.
func (a *App) stopScans() {
	a.StopSiteScan()
	a.StopSpider()
	a.StopIntruder()
	a.activeScanMu.Lock()
	defer a.activeScanMu.Unlock()
	for id, h := range a.activeScanCancel {
		h.cancel()
		delete(a.activeScanCancel, id)
	}
}

// renumber gives flows read from a file IDs that no other flow has or will get,
// their own ones if possible. It returns the new ID for each old one.
func renumber(flows []*proxy.Flow) map[int64]int64 {
	ids := make(map[int64]int64, len(flows))
	if len(flows) == 0 {
		return ids
	}
	first, last := int64(math.MaxInt64), int64(0)
	for _, f := range flows {
		ids[f.ID] = f.ID
		first, last = min(first, f.ID), max(last, f.ID)
	}
	if len(ids) < len(flows) || first < 1 || last > 1<<40 {
		// Not numbered the way Kanca does it.
		first, last = 1, int64(len(flows))
		clear(ids)
		for i, f := range flows {
			ids[f.ID] = int64(i) + 1
			f.ID = int64(i) + 1
		}
	}
	if shift := proxy.ReserveFlowIDs(first, last); shift != 0 {
		for _, f := range flows {
			f.ID += shift
		}
		for old := range ids {
			ids[old] += shift
		}
	}
	return ids
}

// ImportHAR asks for a HAR file and adds its entries to the history. It returns
// how many there were, 0 if the dialog was cancelled.
func (a *App) ImportHAR() (int, error) {
	path, err := wruntime.OpenFileDialog(a.ctx, wruntime.OpenDialogOptions{
		Title:   "Import HAR",
		Filters: []wruntime.FileFilter{{DisplayName: "HAR archive (*.har, *.json)", Pattern: "*.har;*.json"}},
	})
	if err != nil || path == "" {
		return 0, err
	}
	return a.importHARFrom(path)
}

func (a *App) importHARFrom(path string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	flows, err := har.Unmarshal(data)
	if err != nil {
		return 0, err
	}
	renumber(flows)
	a.store.Append(flows)
	for _, f := range flows {
		a.scanner.Queue(f)
	}
	a.emit("history:reset", nil)
	return len(flows), nil
}

// beforeClose keeps the app from quitting with unsaved traffic until the user
// has decided about it. On some platforms it runs on the thread that dialogs
// need, so it doesn't wait for the answer but quits again once it is there.
func (a *App) beforeClose(context.Context) (prevent bool) {
	if a.quitting.Load() || a.unsaved.Load() == 0 {
		return false
	}
	if a.askingToQuit.CompareAndSwap(false, true) {
		go func() {
			defer a.askingToQuit.Store(false)
			if a.mayQuit() {
				a.quitting.Store(true)
				wruntime.Quit(a.ctx)
			}
		}()
	}
	return true
}

func (a *App) mayQuit() bool {
	const save, discard, cancel = "Save…", "Quit Without Saving", "Cancel"
	// Only macOS shows these buttons; elsewhere they are Yes and No.
	answer, err := wruntime.MessageDialog(a.ctx, wruntime.MessageDialogOptions{
		Type:          wruntime.QuestionDialog,
		Title:         "Save this session?",
		Message:       a.unsavedText() + " been saved to a project and will be lost when Kanca quits. Save the session first?",
		Buttons:       []string{save, discard, cancel},
		DefaultButton: save,
		CancelButton:  cancel,
	})
	switch {
	case err != nil: // quitting has to be possible even if asking isn't
		return true
	case answer == discard || answer == "No":
		return true
	case answer != save && answer != "Yes":
		return false
	}
	path, err := a.SaveProject()
	if err != nil {
		_, _ = wruntime.MessageDialog(a.ctx, wruntime.MessageDialogOptions{
			Type: wruntime.ErrorDialog, Title: "The session wasn't saved", Message: err.Error(),
		})
		return false
	}
	return path != ""
}

func (a *App) unsavedText() string {
	if n := a.unsaved.Load(); n != 1 {
		return fmt.Sprintf("%d captured requests haven't", n)
	}
	return "One captured request hasn't"
}

// followSignals makes a signal end Kanca although the window asks about
// unsaved traffic first: SIGTERM at once, since nobody may be there to answer,
// and Ctrl+C when it is pressed again.
func (a *App) followSignals(signals <-chan os.Signal, end func()) {
	asked := false
	for s := range signals {
		if asked || s == syscall.SIGTERM {
			end()
			return
		}
		asked = true
		if a.unsaved.Load() > 0 {
			fmt.Fprintf(os.Stderr, "%s been saved. Answer in the window, or press Ctrl+C again to quit without saving.\n", a.unsavedText())
		}
	}
}
