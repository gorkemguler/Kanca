package history

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gorkemguler/kanca/internal/proxy"
)

func TestOldFlowsMakeRoomWhenMemoryRunsOut(t *testing.T) {
	s := New(0)
	s.LimitBytes(100_000)
	big := func(id int64) *proxy.Flow {
		raw := []byte("HTTP/1.1 200 OK\r\n\r\n" + strings.Repeat("x", 30_000))
		return &proxy.Flow{ID: id, Host: "a", Path: "/", Response: proxy.Message{Raw: raw, Body: raw[len(raw)-30_000:]}}
	}
	for id := int64(1); id <= 10; id++ {
		s.Add(big(id))
	}
	if s.Len() != 3 || s.Evicted() != 7 {
		t.Fatalf("%d flows retained and %d dropped, want 3 and 7", s.Len(), s.Evicted())
	}
	if _, ok := s.Get(10); !ok {
		t.Fatal("the newest flow is gone")
	}
	// Replacing a flow, as a running transaction does, isn't counted twice.
	for i := 0; i < 20; i++ {
		s.Add(big(10))
	}
	if s.Len() != 3 {
		t.Fatalf("%d flows retained after updating one", s.Len())
	}
	// A single flow over the limit is still kept.
	s.LimitBytes(1000)
	if _, ok := s.Get(10); !ok || s.Len() != 1 {
		t.Fatalf("%d flows retained", s.Len())
	}
	s.Clear()
	if s.Evicted() != 0 || s.Len() != 0 {
		t.Fatal("Clear should start over")
	}
}

// The user can comment on a request that is still running; its completion must
// not undo that. Readers that hold the earlier flow don't see it change.
func TestAnnotationsSurviveUpdates(t *testing.T) {
	s := New(0)
	s.Add(&proxy.Flow{ID: 1, Host: "a", Path: "/", InProgress: true})
	before, _ := s.Get(1)
	s.Annotate(1, "watch this", "red")
	if before.Comment != "" {
		t.Fatal("a flow that was handed out changed")
	}
	if es := s.List(Filter{}); !es[0].InProgress {
		t.Fatal("the entry should say that the request is still running")
	}
	s.Add(&proxy.Flow{ID: 1, Host: "a", Path: "/", StatusCode: 200})
	f, _ := s.Get(1)
	if f.Comment != "watch this" || f.Highlight != "red" || f.StatusCode != 200 || f.InProgress {
		t.Fatalf("after completion: %+v", f)
	}
}

func TestLoadReplacesEverythingQuietly(t *testing.T) {
	s := New(0)
	s.Add(mkFlow(7, "GET", "old", "/", 200))
	s.Subscribe(func(int64) { t.Error("Load isn't new traffic") })
	s.Load([]*proxy.Flow{mkFlow(1, "GET", "a", "/", 200), mkFlow(2, "GET", "b", "/", 200)})
	if es := s.List(Filter{}); len(es) != 2 || es[0].Host != "b" {
		t.Fatalf("entries = %+v", es)
	}
	if es := s.Entries([]int64{2, 7, 1}, Filter{Text: "a"}); len(es) != 1 || es[0].ID != 1 {
		t.Fatalf("Entries = %+v", es)
	}
}

func TestContainsFold(t *testing.T) {
	for _, c := range []struct {
		body, needle string
		want         bool
	}{
		{"Hello World", "world", true}, {"Hello World", "hello", true}, {"HELLO", "hello", true},
		{"aAaAab", "aab", true}, {"abc", "abcd", false}, {"", "a", false}, {"x", "", true},
		{"key=ABC-123", "abc-123", true}, {"@@@[", "`", false}, {"İstanbul ŞİFRE", "şifre", true},
		{"Şifre: GİZLİ", "şifre", true}, {"xxxxPASSWORD", "password", true}, {"p PA PASSWOR", "password", false},
	} {
		if got := containsFold([]byte(c.body), c.needle); got != c.want {
			t.Errorf("containsFold(%q, %q) = %v", c.body, c.needle, got)
		}
	}
}

// A search through the bodies of a long session must not keep new traffic
// waiting.
func TestSearchDoesNotBlockCapturing(t *testing.T) {
	s := New(0)
	body := []byte(strings.Repeat("some page content ", 20_000))
	for id := int64(1); id <= 400; id++ {
		f := mkFlow(id, "GET", "a", fmt.Sprintf("/%d", id), 200)
		f.Response.Body = body
		s.Add(f)
	}
	search := func() { s.List(Filter{Text: "not there", SearchBodies: true}) }
	start := time.Now()
	search()
	// Far less than a search takes, but no less than a busy computer needs.
	limit := max(time.Since(start)/2, 50*time.Millisecond)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 5; i++ {
			search()
		}
	}()
	var worst time.Duration
	for id := int64(1000); ; id++ {
		start := time.Now()
		s.Add(mkFlow(id, "GET", "a", "/new", 200))
		worst = max(worst, time.Since(start))
		select {
		case <-done:
			if worst > limit {
				t.Fatalf("recording a request took up to %v during a search, want at most %v", worst, limit)
			}
			return
		case <-time.After(time.Millisecond):
		}
	}
}

func TestAppendKeepsWhatIsThere(t *testing.T) {
	s := New(4)
	s.Subscribe(func(int64) { t.Error("subscribers aren't notified of appended flows") })
	s.Load([]*proxy.Flow{{ID: 1}, {ID: 2}})
	s.Append([]*proxy.Flow{{ID: 3}, {ID: 4}, {ID: 5}})
	var ids []int64
	for _, f := range s.Snapshot() {
		ids = append(ids, f.ID)
	}
	if fmt.Sprint(ids) != "[2 3 4 5]" || s.Evicted() != 1 {
		t.Fatalf("flows %v, %d evicted", ids, s.Evicted())
	}
}

func TestTextFindsNotes(t *testing.T) {
	s := New(0)
	s.Load([]*proxy.Flow{{ID: 1, Path: "/a", Comment: "Check for IDOR"}, {ID: 2, Path: "/b"}})
	if got := s.List(Filter{Text: "idor"}); len(got) != 1 || got[0].ID != 1 {
		t.Fatalf("got %+v", got)
	}
}

func TestEvictedFlowsAreReported(t *testing.T) {
	s := New(3)
	var dropped []int64
	s.OnEvict(func(ids []int64) { dropped = append(dropped, ids...) })
	for id := range int64(5) {
		s.Add(&proxy.Flow{ID: id + 1})
	}
	if fmt.Sprint(dropped) != "[1 2]" {
		t.Fatalf("dropped %v", dropped)
	}
}
