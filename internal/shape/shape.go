// Package shape tells which URLs are likely answered by the same code: /orders/17
// and /orders/18 show two records on one page. A crawl or scan learns little
// from the hundredth of them, so it visits only a few.
package shape

import (
	"regexp"
	"strings"
)

// Max is how many URLs of one shape are worth visiting.
const Max = 3

// id matches a path segment that names a record: a number, alone or in front of
// a title or file extension (17, 17-red-socks, 17.html), a UUID, or a long
// hexadecimal key.
var id = regexp.MustCompile(`(?i)^(\d+([-_.].*)?|[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{16,})$`)

// Path returns the shape of a URL path: the path with a * for every ID in it.
func Path(path string) string {
	segments := strings.Split(path, "/")
	for i, s := range segments {
		if id.MatchString(s) {
			segments[i] = "*"
		}
	}
	return strings.Join(segments, "/")
}
