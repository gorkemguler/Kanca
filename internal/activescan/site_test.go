package activescan

import (
	"fmt"
	"testing"

	"github.com/gorkemguler/kanca/internal/proxy"
)

func flowOf(method, host, target, extra string) *proxy.Flow {
	raw := method + " " + target + " HTTP/1.1\r\nHost: " + host + "\r\n" + extra + "\r\n"
	return &proxy.Flow{Method: method, Scheme: "https", Host: host + ":443", StatusCode: 200, Request: proxy.Message{Raw: []byte(raw)}}
}

func TestPlanSitePicksParameterisedRequestsOncePerShape(t *testing.T) {
	const host = "shop.example"
	form := "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 15\r\n\r\nemail=a%40b.com"
	flows := []*proxy.Flow{
		flowOf("GET", host, "/search?q=socks", ""),
		flowOf("GET", host, "/search?q=hats", ""), // same shape as the first, but later
		flowOf("GET", host, "/search?q=hats&page=2", ""),
		flowOf("GET", host, "/about", ""),                 // nothing to inject into
		flowOf("GET", host, "/app.js?v=20250624", ""),     // cache buster on a static file
		flowOf("POST", host, "/api/contact", ""),          // state-changing; body set below
		flowOf("DELETE", host, "/api/item?id=3", ""),      // only with IncludeDelete
		flowOf("GET", "other.example", "/search?q=x", ""), // another host
	}
	flows[5].Request.Raw = []byte("POST /api/contact HTTP/1.1\r\nHost: " + host + "\r\n" + form)
	failed := flowOf("GET", host, "/broken?id=1", "")
	failed.Error, failed.StatusCode = "connection refused", 0
	flows = append(flows, failed)

	plan := PlanSite(flows, func(a string) bool { return a == host+":443" }, SiteOptions{})
	if len(plan.Safe) != 2 || plan.Safe[0] != flows[1] || plan.Safe[1] != flows[2] {
		t.Fatalf("safe = %d requests, want /search?q and /search?q&page once each", len(plan.Safe))
	}
	if len(plan.Unsafe) != 1 || plan.Unsafe[0] != flows[5] {
		t.Fatalf("unsafe = %d requests, want only the contact form", len(plan.Unsafe))
	}

	// The same path on another host is a separate request to probe.
	both := PlanSite(flows, func(string) bool { return true }, SiteOptions{})
	if len(both.Safe) != 3 {
		t.Fatalf("across hosts, safe = %d requests, want 3", len(both.Safe))
	}
}

// The latest capture has the freshest cookies. What the assistant sent may
// carry a payload or other headers, so it counts only if there is nothing else.
func TestPlanSiteTakesTheLatestCapture(t *testing.T) {
	const host = "shop.example"
	byAI := func(f *proxy.Flow) *proxy.Flow { f.Highlight = proxy.ByAI; return f }
	flows := []*proxy.Flow{
		flowOf("GET", host, "/search?q=a", "Cookie: sid=old\r\n"),
		byAI(flowOf("GET", host, "/only-ai?id=1", "")),
		flowOf("GET", host, "/search?q=b", "Cookie: sid=new\r\n"),
		byAI(flowOf("GET", host, "/search?q=%3Cscript%3E", "")),
		byAI(flowOf("GET", host, "/only-ai?id=2", "")),
	}
	plan := PlanSite(flows, func(string) bool { return true }, SiteOptions{})
	if len(plan.Safe) != 2 || plan.Safe[0] != flows[2] || plan.Safe[1] != flows[4] {
		t.Fatalf("planned %v", plan.Safe)
	}
}

func TestPlanSiteNeedsOnlyAFewOfALot(t *testing.T) {
	const host = "shop.example"
	var flows []*proxy.Flow
	for id := range 40 {
		flows = append(flows,
			flowOf("GET", host, fmt.Sprintf("/orders/%d?tab=items", id), ""),
			flowOf("GET", host, fmt.Sprintf("/orders/%d?tab=notes", id), ""), // the same request
			flowOf("GET", host, fmt.Sprintf("/orders/%d/print?size=a4", id), ""))
	}
	flows = append(flows, flowOf("GET", host, "/orders/all?tab=items", ""))
	plan := PlanSite(flows, func(string) bool { return true }, SiteOptions{})
	if len(plan.Safe) != 7 || plan.Alike != 2*37 {
		t.Fatalf("%d planned, %d left out; want 3 orders, 3 prints and the list, 74 left out", len(plan.Safe), plan.Alike)
	}
}

func TestPlanSiteDeleteOptIn(t *testing.T) {
	const host = "shop.example"
	flows := []*proxy.Flow{
		flowOf("DELETE", host, "/api/item?id=3", ""),
	}
	off := PlanSite(flows, func(string) bool { return true }, SiteOptions{})
	if len(off.Safe)+len(off.Unsafe) != 0 {
		t.Fatalf("DELETE planned without opt-in: %+v", off)
	}
	on := PlanSite(flows, func(string) bool { return true }, SiteOptions{IncludeDelete: true})
	if len(on.Unsafe) != 1 {
		t.Fatalf("DELETE not planned with opt-in: %+v", on)
	}
	if len(on.Safe) != 0 {
		t.Fatalf("DELETE planned as safe: %+v", on)
	}
}

func TestPlanSiteSkipPoints(t *testing.T) {
	const host = "shop.example"
	form := "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 15\r\n\r\nemail=a%40b.com"
	flows := []*proxy.Flow{
		flowOf("GET", host, "/search?q=socks", ""),
	}
	flows = append(flows, &proxy.Flow{Method: "POST", Scheme: "https", Host: host + ":443", StatusCode: 200,
		Request: proxy.Message{Raw: []byte("POST /api/contact HTTP/1.1\r\nHost: " + host + "\r\n" + form)}})
	skipQ := PlanSite(flows, func(string) bool { return true }, SiteOptions{SkipQuery: true})
	if len(skipQ.Safe) != 0 {
		t.Fatalf("query point planned despite SkipQuery: %+v", skipQ)
	}
	skipB := PlanSite(flows, func(string) bool { return true }, SiteOptions{SkipBody: true})
	if len(skipB.Safe) != 1 || len(skipB.Unsafe) != 0 {
		t.Fatalf("body skip wrong: safe=%d unsafe=%d", len(skipB.Safe), len(skipB.Unsafe))
	}
}

// A GET that deletes something isn't safe to repeat for every payload, and one
// that logs out would leave the rest of the scan without a session.
func TestPlanSiteTellsActionsFromPages(t *testing.T) {
	const host = "shop.example"
	flows := []*proxy.Flow{
		flowOf("GET", host, "/posts?id=1", ""),
		flowOf("GET", host, "/posts/delete?id=1", ""),
		flowOf("GET", host, "/admin?action=remove&id=1", ""),
		flowOf("GET", host, "/logout?next=%2F", ""),
		flowOf("POST", host, "/logout?all=1", ""),
	}
	ws := flowOf("GET", host, "/ws?room=1", "")
	ws.StatusCode = 101
	plan := PlanSite(append(flows, ws), func(string) bool { return true }, SiteOptions{})
	if len(plan.Safe) != 1 || plan.Safe[0] != flows[0] {
		t.Errorf("safe = %d requests, want only the page", len(plan.Safe))
	}
	if len(plan.Unsafe) != 2 || plan.Unsafe[0] != flows[1] || plan.Unsafe[1] != flows[2] {
		t.Errorf("unsafe = %d requests, want the two that delete", len(plan.Unsafe))
	}
}
