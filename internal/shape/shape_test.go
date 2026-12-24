package shape

import "testing"

func TestPath(t *testing.T) {
	for path, want := range map[string]string{
		"/":                           "/",
		"/about":                      "/about",
		"/orders/17":                  "/orders/*",
		"/orders/17/lines/4":          "/orders/*/lines/*",
		"/questions/17-red-socks":     "/questions/*",
		"/news/17.html":               "/news/*",
		"/docs/1.0.2/install":         "/docs/*/install",
		"/api/v1/users":               "/api/v1/users",
		"/top-10":                     "/top-10",
		"/facade/cafe":                "/facade/cafe",
		"/u/507f1f77bcf86cd799439011": "/u/*",
		"/f/3F2504E0-4F89-11D3-9A0C-0305E82C3301/edit": "/f/*/edit",
	} {
		if got := Path(path); got != want {
			t.Errorf("Path(%q) = %q, want %q", path, got, want)
		}
	}
}
