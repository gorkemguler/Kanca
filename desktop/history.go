package main

import (
	"fmt"

	"github.com/gorkemguler/kanca/internal/history"
	"github.com/gorkemguler/kanca/internal/proxy"
	"github.com/gorkemguler/kanca/internal/sitemap"
)

// HistoryFilter says which requests the History tab shows.
type HistoryFilter struct {
	Text         string   `json:"text"`
	SearchBodies bool     `json:"searchBodies"`
	Methods      []string `json:"methods"`
	HideStatus   []int    `json:"hideStatus"`
	OnlyTargets  bool     `json:"onlyTargets"`
}

// HistoryPage has the requests that match a filter, newest first.
type HistoryPage struct {
	Entries []history.Entry `json:"entries"`
	// Total counts all captured requests, whether they match or not.
	Total int `json:"total"`
	// Evicted counts those dropped to make room for newer ones.
	Evicted int `json:"evicted"`
}

// HistoryChange is emitted as "history:changed", with the IDs of the requests
// that are new or have changed, and of those dropped to make room.
type HistoryChange struct {
	Changed []int64 `json:"changed"`
	Dropped []int64 `json:"dropped"`
}

// flowEvent is one ID on its way into a HistoryChange.
type flowEvent struct {
	id      int64
	dropped bool
}

func (a *App) emitHistory(events []flowEvent) {
	c := HistoryChange{Changed: []int64{}, Dropped: []int64{}}
	for _, e := range events {
		if e.dropped {
			c.Dropped = append(c.Dropped, e.id)
		} else {
			c.Changed = append(c.Changed, e.id)
		}
	}
	a.emit("history:changed", c)
}

func (a *App) historyFilter(f HistoryFilter) history.Filter {
	out := history.Filter{Text: f.Text, Methods: f.Methods, SearchBodies: f.SearchBodies, HideStatus: map[int]bool{}}
	for _, s := range f.HideStatus {
		out.HideStatus[s] = true
	}
	if f.OnlyTargets {
		if out.Scope = a.targetMatcher(); out.Scope == nil {
			out.Scope = func(string) bool { return false }
		}
	}
	return out
}

func (a *App) historyPage(entries []history.Entry) HistoryPage {
	return HistoryPage{Entries: entries, Total: a.store.Len(), Evicted: a.store.Evicted()}
}

// ListHistory returns all requests that match f.
func (a *App) ListHistory(f HistoryFilter) HistoryPage {
	return a.historyPage(a.store.List(a.historyFilter(f)))
}

// HistoryEntries returns those among ids that match f, so that a list can be
// kept up to date without fetching all of it again.
func (a *App) HistoryEntries(ids []int64, f HistoryFilter) HistoryPage {
	return a.historyPage(a.store.Entries(ids, a.historyFilter(f)))
}

// ClearHistory discards all captured flows. Everything that shows them hears
// about it as "history:reset", as it does when a project is opened or a HAR file
// is imported.
func (a *App) ClearHistory() {
	a.store.Clear()
	a.unsaved.Store(0)
	a.emit("history:reset", nil)
}

// AnnotateFlow sets a flow's user comment and highlight colour (empty clears).
func (a *App) AnnotateFlow(id int64, comment, highlight string) error {
	if !a.store.Annotate(id, comment, highlight) {
		return fmt.Errorf("request #%d isn't in the history any more", id)
	}
	a.emitHistory([]flowEvent{{id: id}})
	return nil
}

// GetFlow returns the full detail (raw request/response) for a flow id.
func (a *App) GetFlow(id int64) (*FlowView, error) {
	f, err := a.flow(id)
	if err != nil {
		return nil, err
	}
	return a.toFlowView(f), nil
}

func (a *App) flow(id int64) (*proxy.Flow, error) {
	f, ok := a.store.Get(id)
	if !ok {
		return nil, fmt.Errorf("request #%d isn't in the history any more", id)
	}
	return f, nil
}

// GetSiteMap returns the captured traffic arranged as a per-host path tree.
func (a *App) GetSiteMap() []*sitemap.Node {
	return sitemap.Build(a.store.Snapshot())
}
