package activescan

import (
	"net/http"
	"path"
	"sort"
	"strings"

	"github.com/gorkemguler/kanca/internal/action"
	"github.com/gorkemguler/kanca/internal/proxy"
	"github.com/gorkemguler/kanca/internal/shape"
)

// SitePlan is what a site scan would probe on one host: the captured requests
// that have parameters to inject into (with Plus, any request), the latest one
// per method, path and parameter set, without static files. Requests that log
// out are left out, as every probe after them would run without the session.
type SitePlan struct {
	// Safe holds GET and HEAD requests, which only read.
	Safe []*proxy.Flow
	// Unsafe holds requests that change state (POST, PUT, PATCH, links such as
	// /posts/1/delete and, when opted in, DELETE). Probing one repeats its
	// action for every payload (e.g. sends a contact form again), so callers
	// include them only when asked.
	Unsafe []*proxy.Flow
	// Alike counts the requests left out because shape.Max others differ from
	// them only in an ID in the path, such as /orders/17 and /orders/18.
	Alike int
}

// SiteOptions tunes PlanSite.
type SiteOptions struct {
	// IncludeDelete plans DELETE requests (as unsafe). Off by default: a
	// probe never deletes anything unless the operator explicitly asks.
	IncludeDelete bool
	// SkipQuery/SkipBody/SkipJSON drop those insertion points from planning.
	SkipQuery bool
	SkipBody  bool
	SkipJSON  bool
	// Plus also plans requests without parameters, for the request- and
	// host-level Plus checks.
	Plus bool
}

// staticExt are file types whose parameters are cache busters, not input.
var staticExt = map[string]bool{
	".css": true, ".js": true, ".mjs": true, ".map": true, ".png": true, ".jpg": true,
	".jpeg": true, ".gif": true, ".svg": true, ".ico": true, ".webp": true, ".avif": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".mp4": true, ".webm": true, ".mp3": true, ".pdf": true,
}

// PlanSite picks the requests worth probing among flows whose authority
// (host:port, as flows record it) include accepts, in the order they were first
// captured in. Of a request captured more than once it takes the latest, whose
// cookies are the freshest, but not one the AI assistant sent if there is
// another: it may hold a payload already.
func PlanSite(flows []*proxy.Flow, include func(authority string) bool, opts SiteOptions) SitePlan {
	type place struct {
		list *[]*proxy.Flow // nil for a request that was left out
		at   int
	}
	var plan SitePlan
	planned := map[string]place{}
	shapes := map[string]int{}
	for _, f := range flows {
		if !include(f.Host) || f.Error != "" || f.StatusCode == 0 || f.StatusCode == http.StatusSwitchingProtocols {
			continue
		}
		method := strings.ToUpper(f.Method)
		if method == http.MethodOptions || method == http.MethodConnect || method == http.MethodTrace {
			continue
		}
		if method == http.MethodDelete && !opts.IncludeDelete {
			continue
		}
		req, err := proxy.ParseRawRequest(f.Request.Raw, f.Scheme, f.Host)
		if err != nil || staticExt[strings.ToLower(path.Ext(req.URL.Path))] || action.EndsSession(req.URL) {
			continue
		}
		points := filterPoints(collectPoints(req, readBody(req), 50), opts.SkipQuery, opts.SkipBody, opts.SkipJSON)
		if len(points) == 0 && !opts.Plus {
			continue
		}
		names := make([]string, 0, len(points))
		for _, p := range points {
			names = append(names, p.where+":"+p.label)
		}
		sort.Strings(names)
		key := func(path string) string {
			return strings.ToLower(f.Host) + " " + method + " " + path + " " + strings.Join(names, ",")
		}
		exact, like := key(req.URL.Path), key(shape.Path(req.URL.Path))
		if p, ok := planned[exact]; ok {
			if p.list != nil && (f.Highlight != proxy.ByAI || (*p.list)[p.at].Highlight == proxy.ByAI) {
				(*p.list)[p.at] = f
			}
			continue
		}
		if shapes[like] >= shape.Max {
			planned[exact] = place{}
			plan.Alike++
			continue
		}
		shapes[like]++
		list := &plan.Unsafe
		if (method == http.MethodGet || method == http.MethodHead) && !action.Changes(req.URL) {
			list = &plan.Safe
		}
		planned[exact] = place{list, len(*list)}
		*list = append(*list, f)
	}
	return plan
}
