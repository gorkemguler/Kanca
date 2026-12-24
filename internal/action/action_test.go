package action

import (
	"net/url"
	"testing"
)

func TestLinks(t *testing.T) {
	const (
		shows   = ""
		changes = "changes something"
		leaves  = "ends the session"
	)
	for link, want := range map[string]string{
		// Plain pages, among them ones whose words look like commands.
		"/":                                 shows,
		"/posts/1":                          shows,
		"/posts/1/edit":                     shows,
		"/blog/how-to-delete-your-account":  shows,
		"/blog/clear-skin-tips":             shows,
		"/products/clear-glass":             shows,
		"/archive/2024":                     shows,
		"/block/12345":                      shows,
		"/casa-del-mar":                     shows,
		"/catalog/outlet":                   shows,
		"/blog-offers":                      shows,
		"/deleted":                          shows,
		"/reset-password":                   shows,
		"/search?q=delete":                  shows,
		"/login?next=/logout":               shows,
		"/list?page=2&sort=name":            shows,
		"/wp-login.php":                     shows,
		"/authorize?client_id=a&nonce=xyz":  shows,
		"/news?id=3&title=remove":           shows,
		"/docs/log/output":                  shows,
		"/signage":                          shows,
		"/posts/1/delete":                   changes,
		"/admin?action=remove&id=3":         changes,
		"/cart/empty":                       changes,
		"/account/deactivate":               changes,
		"/deletePost.php?id=4":              changes,
		"/user/remove_item/7":               changes,
		"/index.php?r=post/delete&id=3":     changes,
		"/items?delete=3":                   changes,
		"/2fa/disable":                      changes,
		"/close-account":                    changes,
		"/orders/9/cancel":                  changes,
		"/cache/clear":                      changes,
		"/wp-admin/x.php?a=1&_wpnonce=ab12": changes,
		"/do?csrf_token=abc":                changes,
		"/urun/sil/5":                       changes,
		"/yorum_sil?id=5":                   changes,
		"/%C3%BCye/kald%C4%B1r/5":           changes,
		"/sepet/bo%C5%9Falt":                changes,
		"/logout":                           leaves,
		"/log-out":                          leaves,
		"/users/sign_out":                   leaves,
		"/Account/LogOff":                   leaves,
		"/logout.php?x=1":                   leaves,
		"/index.php?route=account/logout":   leaves,
		"/?do=logout":                       leaves,
		"/connect/endsession":               leaves,
		"/%C3%A7%C4%B1k%C4%B1%C5%9F":        leaves,
		"/guvenli-cikis":                    leaves,
	} {
		u, err := url.Parse("https://a.test" + link)
		if err != nil {
			t.Fatal(err)
		}
		got := shows
		switch {
		case EndsSession(u):
			got = leaves
		case Changes(u):
			got = changes
		}
		if got != want {
			t.Errorf("%s: %q, want %q", link, got, want)
		}
	}
}
