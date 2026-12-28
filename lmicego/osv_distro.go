package main

// The version orders of the distributions whose packages lmice deps
// matches: dpkg's (Debian, Ubuntu) and apk's (Alpine). A distribution's
// advisory names the first of its own builds that is fixed (Debian's
// 1.1.0-2+deb13u1, Ubuntu's 1.1.0-2ubuntu0.1, Alpine's 1.2.1-r0), so the
// installed build is compared in that distribution's own order.

import "strings"

// compareDpkg orders two Debian versions as dpkg does
// ([epoch:]upstream[-revision]): the epoch as a number, then the upstream
// version and the revision each by dpkg's verrevcmp, where ~ sorts before
// everything, even the end (1.0~rc1 < 1.0), and letters before other
// characters.
func compareDpkg(a, b string) int {
	ea, ua, ra := splitDpkg(a)
	eb, ub, rb := splitDpkg(b)
	if c := compareInt(ea, eb); c != 0 {
		return c
	}
	if c := verrevcmp(ua, ub); c != 0 {
		return c
	}
	return verrevcmp(ra, rb)
}

// splitDpkg is a version's epoch (0 when none), upstream version and
// revision (after the last -, "" when none).
func splitDpkg(v string) (int, string, string) {
	epoch := 0
	if i := strings.IndexByte(v, ':'); i > 0 {
		n, ok := 0, true
		for _, c := range v[:i] {
			if c < '0' || c > '9' {
				ok = false
				break
			}
			n = n*10 + int(c-'0')
		}
		if ok {
			epoch, v = n, v[i+1:]
		}
	}
	upstream, revision := v, ""
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		upstream, revision = v[:i], v[i+1:]
	}
	return epoch, upstream, revision
}

// dpkgOrder is a character's weight in a version's non-digit part: ~
// lowest, then the end of the part, letters, then everything else.
func dpkgOrder(s string, i int) int {
	if i >= len(s) {
		return 0
	}
	c := s[i]
	switch {
	case c >= '0' && c <= '9':
		return 0
	case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z':
		return int(c)
	case c == '~':
		return -1
	}
	return int(c) + 256
}

func isDigit(s string, i int) bool { return i < len(s) && s[i] >= '0' && s[i] <= '9' }

// verrevcmp is dpkg's: alternately a non-digit part, compared character
// by character by dpkgOrder, and a digit part, compared as a number.
func verrevcmp(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for (i < len(a) && !isDigit(a, i)) || (j < len(b) && !isDigit(b, j)) {
			ac, bc := dpkgOrder(a, i), dpkgOrder(b, j)
			if ac != bc {
				return compareInt(ac, bc)
			}
			i++
			j++
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		first := 0
		for isDigit(a, i) && isDigit(b, j) {
			if first == 0 {
				first = compareInt(int(a[i]), int(b[j]))
			}
			i++
			j++
		}
		if isDigit(a, i) {
			return 1
		}
		if isDigit(b, j) {
			return -1
		}
		if first != 0 {
			return first
		}
	}
	return 0
}

// apk's version tokens, in the order apk-tools compares their kinds.
const (
	apkInvalid = iota - 1
	apkDigitOrZero
	apkDigit
	apkLetter
	apkSuffix
	apkSuffixNo
	apkRevisionNo
	apkEnd
)

// apkVersion walks a version as apk-tools' version.c does.
type apkVersion struct {
	s    string
	i    int
	kind int
}

// next moves past a separator to the kind of the next token.
func (v *apkVersion) next() {
	kind := apkInvalid
	switch {
	case v.i >= len(v.s):
		kind = apkEnd
	case (v.kind == apkDigit || v.kind == apkDigitOrZero) && v.s[v.i] >= 'a' && v.s[v.i] <= 'z':
		kind = apkLetter
	case v.kind == apkLetter && isDigit(v.s, v.i):
		kind = apkDigit
	case v.kind == apkSuffix && isDigit(v.s, v.i):
		kind = apkSuffixNo
	default:
		switch v.s[v.i] {
		case '.':
			kind = apkDigitOrZero
		case '_':
			kind = apkSuffix
		case '-':
			if v.i+1 < len(v.s) && v.s[v.i+1] == 'r' {
				kind = apkRevisionNo
				v.i++
			}
		}
		v.i++
	}
	v.kind = kind
}

var (
	apkPreSuffixes  = []string{"alpha", "beta", "pre", "rc"}
	apkPostSuffixes = []string{"cvs", "svn", "git", "hg", "p"}
)

// token reads the token of the current kind and its value, then moves on.
func (v *apkVersion) token() int {
	if v.i >= len(v.s) {
		v.kind = apkEnd
		return 0
	}
	value, n, kind := 0, 0, apkInvalid
	rest := v.s[v.i:]
	switch v.kind {
	case apkDigitOrZero, apkDigit, apkSuffixNo, apkRevisionNo:
		if v.kind == apkDigitOrZero && rest[0] == '0' {
			// Leading zeros: 1.01 sorts below 1.1.
			for n < len(rest) && rest[n] == '0' {
				n++
			}
			value, kind = -n, apkDigit
			break
		}
		for n < len(rest) && isDigit(rest, n) {
			value = value*10 + int(rest[n]-'0')
			n++
		}
	case apkLetter:
		value, n = int(rest[0]), 1
	case apkSuffix:
		found := false
		for k, suffix := range apkPreSuffixes {
			if len(rest) >= len(suffix) && rest[:len(suffix)] == suffix {
				value, n, found = k-len(apkPreSuffixes), len(suffix), true
				break
			}
		}
		if !found {
			for k, suffix := range apkPostSuffixes {
				if len(rest) >= len(suffix) && rest[:len(suffix)] == suffix {
					value, n, found = k, len(suffix), true
					break
				}
			}
		}
		if !found {
			v.kind = apkInvalid
			return -1
		}
	default:
		v.kind = apkInvalid
		return -1
	}
	v.i += n
	switch {
	case v.i >= len(v.s):
		v.kind = apkEnd
	case kind != apkInvalid:
		v.kind = kind
	default:
		v.next()
	}
	return value
}

// compareApk orders two Alpine versions as apk does: numbers separated by
// dots, a letter, suffixes (_alpha, _beta, _pre, _rc before the release;
// _cvs, _svn, _git, _hg, _p after it), then -rN.
func compareApk(a, b string) int {
	x := &apkVersion{s: a, kind: apkDigit}
	y := &apkVersion{s: b, kind: apkDigit}
	xv, yv := 0, 0
	for x.kind == y.kind && x.kind != apkEnd && x.kind != apkInvalid && xv == yv {
		xv, yv = x.token(), y.token()
	}
	if xv != yv {
		return compareInt(xv, yv)
	}
	if x.kind == y.kind {
		return 0
	}
	// The same so far: the longer one is higher, unless what it has more
	// of is a pre-release suffix.
	if x.kind == apkSuffix {
		rest := *x
		if rest.token() < 0 {
			return -1
		}
	}
	if y.kind == apkSuffix {
		rest := *y
		if rest.token() < 0 {
			return 1
		}
	}
	if x.kind > y.kind {
		return -1
	}
	return 1
}
