package jsanalysis

import (
	"strings"
	"testing"
)

// reboundAt runs rebound on the nth whole-word occurrence (0-based) of name in src.
func reboundAt(t *testing.T, src, name string, nth int) bool {
	t.Helper()
	clean := []rune(stripJS(src))
	for at, seen := 0, 0; at < len(clean); {
		if !isIdentStart(clean[at]) || at > 0 && isIdentPart(clean[at-1]) {
			at++
			continue
		}
		word, next := readWord(clean, at)
		if word == name {
			if seen == nth {
				return rebound(clean, newBracketIndex(clean), at, next)
			}
			seen++
		}
		at = next
	}
	t.Fatalf("occurrence %d of %q not found in %q", nth, name, src)
	return false
}

// TestRebound: a name inside a computed member access (dst[k] = src[k]) is read, never
// rebound, while a name that is an entry of an array or object pattern, or the head of a
// for-in or for-of, is. Each row reads the nth occurrence of name in src.
func TestRebound(t *testing.T) {
	cases := []struct {
		src  string
		name string
		nth  int
		want bool
	}{
		// Computed member access: the key is read.
		{"a[k] = 1", "k", 0, false},
		{"a.b[k] = 1", "k", 0, false},
		{"f()[k] = 1", "k", 0, false},
		{"a[i][k] = 1", "k", 0, false},
		{"this[k] = o[k]", "k", 0, false},
		{"this[k] = o[k]", "k", 1, false},
		{"for (var k in s) d[k] = s[k]", "k", 1, false},
		{"for (var k in s) d[k] = s[k]", "k", 2, false},
		{"a?.[k] = 1", "k", 0, false},
		{"a\n[k] = 1", "k", 0, false},
		{"o.default[k] = 1", "k", 0, false},
		{"o?.new[k] = 1", "k", 0, false},
		{"if (c) a[k] = 1", "k", 0, false},
		{"f(c) [k] = 1", "k", 0, false},
		{"x = a[k]", "k", 0, false},

		// Patterns and for heads: the name is rebound.
		{"for (var k in s) d[k] = s[k]", "k", 0, true},
		{"[k] = arr", "k", 0, true},
		{"({k} = o)", "k", 0, true},
		{"for ([k] of xs) {}", "k", 0, true},
		{"[a, k] = pair", "k", 0, true},
		{"x = [k] = arr", "k", 0, true},
		{"function f() { return [k] = arr; }", "k", 0, true},
		{"function* g() { yield [k] = arr; }", "k", 0, true},
		{"throw [k] = arr", "k", 0, true},
		{"typeof ([k] = arr)", "k", 0, true},
		{"[a[k], k2] = pair", "k2", 0, true},
		{"[...[k]] = arr", "k", 0, true},
		{"if (c) [k] = arr", "k", 0, true},
		{"while (c) [a, k] = pair", "k", 0, true},
		{"for (;;) [k] = arr", "k", 0, true},
		{"with (o) [k] = arr", "k", 0, true},
		{"for await (x of y) [k] = arr", "k", 0, true},
		{"x = 1; return\n[k] = arr", "k", 0, true},

		// A computed key inside an object pattern stays reported (#484, unchanged).
		{"{ [k]: f } = o", "k", 0, true},
	}
	for _, tc := range cases {
		if got := reboundAt(t, tc.src, tc.name, tc.nth); got != tc.want {
			t.Errorf("rebound(%q, %s #%d) = %v, want %v", tc.src, tc.name, tc.nth, got, tc.want)
		}
	}
}

// TestRebound_KeywordBeforeBracket: a [ after a keyword that can precede an expression or a
// binding opens an array literal or pattern, never a member access; the same [ after an
// identifier that merely starts with the keyword does.
func TestRebound_KeywordBeforeBracket(t *testing.T) {
	for _, kw := range strings.Fields("return yield await typeof void delete throw case in of new else do instanceof var let const default extends break continue debugger") {
		if !reboundAt(t, kw+" [k] = arr", "k", 0) {
			t.Errorf("rebound(%q) = false, want true", kw+" [k] = arr")
		}
		if reboundAt(t, kw+"x [k] = arr", "k", 0) {
			t.Errorf("rebound(%q) = true, want false", kw+"x [k] = arr")
		}
	}
}
