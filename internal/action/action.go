// Package action tells links that only show something from links that do
// something: delete a record, empty a cart, end the session. A crawler or
// scanner that follows one with the user's cookies has the same effect as the
// user clicking it, so they leave those alone.
//
// It goes by the words in the URL, in a few languages, and can be wrong both
// ways. It leans towards caution: a page that isn't visited costs less than
// data that is gone.
package action

import (
	"net/url"
	"strings"
	"unicode"
)

func set(words string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(words) {
		m[w] = true
	}
	return m
}

var (
	// destroys are verbs that hardly mean anything else in a URL.
	destroys = set(`delete remove destroy purge erase wipe truncate revoke deactivate
		uninstall unsubscribe unregister unlink terminate discard
		sil kaldir loschen loeschen entfernen eliminar borrar excluir supprimer elimina`)
	// changes are verbs that are also ordinary words (/clear-skin-tips), so they
	// count only by themselves or next to one of objects.
	changes = set(`clear empty reset cancel close disable enable drop del kill ban suspend
		approve reject publish unpublish trash flush restart reboot shutdown
		temizle bosalt iptal kapat onayla reddet stornieren leeren cancelar vaciar annuler vider`)
	objects = set(`all cart basket cache account accounts order orders subscription membership
		log logs history data db database user users session sessions queue table tables
		post posts item items comment comments sepet hesap siparis uyelik`)
	// leaves end a session. Those of two words are matched next to each other.
	leaves  = set(`logout logoff signout signoff endsession cikis abmelden ausloggen deconnexion`)
	leaves2 = map[[2]string]bool{
		{"log", "out"}: true, {"log", "off"}: true, {"sign", "out"}: true, {"sign", "off"}: true,
		{"end", "session"}: true, {"cerrar", "sesion"}: true, {"oturumu", "kapat"}: true,
	}
	// texts are parameters that hold what somebody typed or where to go next,
	// not what to do.
	texts = set(`q query s search keyword keywords term text title name message comment
		next redirect return returnurl returnto continue url uri ref from back goto`)
)

// maxWords is how many words a path segment may have to be read as a command.
// A longer one is a headline: /blog/how-to-delete-your-account.
const maxWords = 3

// EndsSession reports whether following u looks like it logs the user out.
func EndsSession(u *url.URL) bool {
	return anyPart(u, func(words []string) bool {
		for i, w := range words {
			if leaves[w] || i > 0 && leaves2[[2]string{words[i-1], w}] {
				return true
			}
		}
		return false
	})
}

// Changes reports whether following u looks like it changes or deletes
// something.
func Changes(u *url.URL) bool {
	q := u.Query()
	for name := range q {
		for _, w := range words(name) {
			// A link that carries a token against forged requests is one that the
			// application itself takes for an action. In OpenID Connect a nonce is
			// something else.
			if strings.HasSuffix(w, "csrf") || strings.HasSuffix(w, "xsrf") || w == "authenticity" ||
				strings.HasSuffix(w, "nonce") && !q.Has("client_id") {
				return true
			}
		}
	}
	return anyPart(u, func(words []string) bool {
		object := false
		for _, w := range words {
			object = object || objects[w]
		}
		for _, w := range words {
			if destroys[w] || changes[w] && (len(words) == 1 || object) {
				return true
			}
		}
		return false
	})
}

// anyPart calls is with the words of each part of u that may name an action:
// the segments of the path, and the names and values of the parameters.
func anyPart(u *url.URL, is func(words []string) bool) bool {
	check := func(path string) bool {
		for _, segment := range strings.Split(path, "/") {
			if ws := words(segment); len(ws) > 0 && len(ws) <= maxWords && is(ws) {
				return true
			}
		}
		return false
	}
	if check(u.Path) {
		return true
	}
	for name, values := range u.Query() {
		if texts[strings.ReplaceAll(fold(name), "_", "")] {
			continue
		}
		if check(name) {
			return true
		}
		for _, v := range values {
			if !strings.ContainsAny(v, " \t\r\n") && check(v) {
				return true
			}
		}
	}
	return false
}

// extensions are file name endings that say how a page is made, not what it
// does.
var extensions = set(`php asp aspx ashx jsp jspx do action cgi pl py rb html htm json xml`)

// words splits a path segment or parameter into lower-case words, at anything
// that isn't a letter and where camelCase begins a new one: "deletePost.php"
// becomes delete, post. Numbers and a file extension are left out.
func words(s string) []string {
	var out []string
	start := -1
	end := func(i int) {
		if start >= 0 {
			out = append(out, fold(s[start:i]))
			start = -1
		}
	}
	lower := false
	for i, r := range s {
		if !unicode.IsLetter(r) {
			end(i)
			lower = false
			continue
		}
		if lower && unicode.IsUpper(r) {
			end(i)
		}
		if start < 0 {
			start = i
		}
		lower = unicode.IsLower(r)
	}
	end(len(s))
	if n := len(out); n > 1 && extensions[out[n-1]] && strings.Contains(s, ".") {
		out = out[:n-1]
	}
	return out
}

var accents = strings.NewReplacer("ç", "c", "ğ", "g", "ı", "i", "ö", "o", "ş", "s", "ü", "u",
	"á", "a", "à", "a", "â", "a", "ä", "a", "é", "e", "è", "e", "ê", "e", "í", "i", "ñ", "n", "ó", "o", "ô", "o")

func fold(s string) string { return accents.Replace(strings.ToLower(s)) }
