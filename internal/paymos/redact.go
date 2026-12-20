package paymos

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// Redacted is the canonical redaction replacement marker.
	Redacted = "[REDACTED]"

	// MinExplicitSecretLength is the minimum rune length for explicit caller
	// secrets passed to RedactSecrets to avoid corrupting short prose tokens.
	MinExplicitSecretLength = 6

	// MaxCredentialLength is the maximum permitted length in bytes for API keys,
	// API secrets, and webhook signing secrets.
	MaxCredentialLength = 256

	// MaxDecodePasses is the maximum bounded number of escape-decoding passes
	// before failing closed on deeply nested escape evasion.
	MaxDecodePasses = 6

	maxChallengeParamLen       = 17 // len("error_description")
	maxChallengeValueLen       = 128
	maxUnquotedChallengeValLen = 64
	maxEscapedQuoteSlots       = 16
)

var (
	credentialPrefixes = []string{
		"pk_live_", "pk_test_",
		"rk_live_", "rk_test_",
		"sk_live_", "sk_test_",
		"rs_live_", "rs_test_",
		"whsec_", "wgt_",
	}

	shortAnchoredPrefixes = []string{
		"pk_live_", "pk_test_",
		"rk_live_", "rk_test_",
		"sk_live_", "sk_test_",
		"rs_live_", "rs_test_",
		"whsec_", "wgt_",
	}

	authProseStopwords = map[string]struct{}{
		"authentication": {}, "authorization": {}, "basic": {}, "bearer": {},
		"credentials": {}, "credential": {}, "token": {}, "tokens": {},
		"header": {}, "headers": {}, "scheme": {}, "signature": {},
		"signing": {}, "secret": {}, "verification": {}, "digest": {},
		"validation": {}, "setup": {}, "mode": {}, "access": {},
		"auth": {}, "request": {}, "payload": {}, "mismatch": {},
		"missing": {}, "invalid": {}, "required": {}, "failed": {},
		"error": {}, "paymos": {}, "expired": {}, "revoked": {},
		"refreshed": {}, "format": {}, "type": {}, "prefix": {},
		"length": {}, "status": {},
	}

	challengeParamNames = map[string]struct{}{
		"realm":             {},
		"charset":           {},
		"error":             {},
		"error_description": {},
		"error_uri":         {},
		"scope":             {},
	}

	redactedRunes = []rune(Redacted)
	redactedUpper = strings.ToUpper(Redacted)
)

type mappedView struct {
	runes      []rune
	origStarts []int
	origEnds   []int
	bsLevel    []int // 0 = raw unescaped quote; 1..MaxDecodePasses = decoded from \" / \' on that pass
}

type byteSpan struct {
	start int
	end   int
}

// ctrlStringWatermark guarantees strictly O(N) scanning across repeated ECMA-48
// control-string introducers (OSC \x1b]/\x9d, DCS \x1bP/\x90, SOS \x1bX/\x98,
// PM \x1b^/\x9e, APC \x1b_/\x9f).
type ctrlStringWatermark struct {
	nextOscTerm int // furthest index reached monotonically (-1 = uninitialized)
	termEnd     int // exclusive end index after terminator, or -1 if abort barrier/EOF
}

func isASCIIAlpha(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}

func isASCIILower(r rune) bool { return r >= 'a' && r <= 'z' }
func isASCIIUpper(r rune) bool { return r >= 'A' && r <= 'Z' }
func isASCIIDigit(r rune) bool { return r >= '0' && r <= '9' }
func isASCIIAlnum(r rune) bool { return isASCIIAlpha(r) || isASCIIDigit(r) }

func isHexRune(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}

func hexRuneVal(r rune) int {
	switch {
	case r >= '0' && r <= '9':
		return int(r - '0')
	case r >= 'a' && r <= 'f':
		return int(r-'a') + 10
	case r >= 'A' && r <= 'F':
		return int(r-'A') + 10
	default:
		return -1
	}
}

func isPrintableASCIIOnly(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7E {
			return false
		}
	}
	return true
}

func isDisallowedControlRune(r rune) bool {
	return r <= 0x1F || (r >= 0x7F && r <= 0x9F) || r == 0x2028 || r == 0x2029
}

func isRawC1SequenceByte(b byte) bool {
	return b == 0x90 || b == 0x98 || b == 0x9B || b == 0x9C || b == 0x9D || b == 0x9E || b == 0x9F
}

func is7BitControlStringIntroByte(b byte) (allowBEL bool, ok bool) {
	switch b {
	case ']':
		return true, true
	case 'P', 'X', '^', '_':
		return false, true
	default:
		return false, false
	}
}

func isC1ControlStringRune(r rune) (allowBEL bool, ok bool) {
	switch r {
	case 0x9D:
		return true, true
	case 0x90, 0x98, 0x9E, 0x9F:
		return false, true
	default:
		return false, false
	}
}

func is2ByteECMA48ESCByte(b byte) bool {
	if b < 0x30 || b > 0x7E {
		return false
	}
	switch b {
	case '[', ']', 'P', 'X', '^', '_':
		return false
	default:
		return true
	}
}

func isCredentialDelimiter(r rune) bool {
	switch r {
	case '"', '\'', '`', '<', '>', ',', ';', '(', ')', '[', ']', '{', '}', '\\', '&':
		return true
	default:
		return false
	}
}

func isCredentialBodyRune(r rune) bool {
	return r > 0x20 && r < 0x7F && !isCredentialDelimiter(r)
}

func isAuthTokenRune(r rune) bool {
	return r > 0x20 && r < 0x7F && !isCredentialDelimiter(r)
}

func isBasicTokenRune(r rune) bool {
	return isASCIIAlnum(r) || r == '+' || r == '/' || r == '=' || r == ':' || r == '-' || r == '_'
}

func isAuthSeparator(r rune) bool {
	return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\v' || r == '\f' || r == '+'
}

func isV1Whitespace(r rune) bool {
	return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\v' || r == '\f'
}

func isChallengeValueBadStart(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\r', ',', ';', ':', '}', ']', ')', '"', '\'', '\\', '<', '>', '&':
		return true
	default:
		return false
	}
}

func isChallengeAfterCloseOK(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\r', ',', ';', ')', ']', '}', '"', '\'':
		return true
	default:
		return false
	}
}

// isStrictUnquotedChallengeValue checks RFC 9110 tchar-only unquoted challenge
// parameter values (<= 64 chars, rejecting '+', ':', '/', '=', and JWT a.b.c).
func isStrictUnquotedChallengeValue(tok []rune) bool {
	if len(tok) == 0 || len(tok) > maxUnquotedChallengeValLen {
		return false
	}
	dots := 0
	for _, r := range tok {
		if r == '.' {
			dots++
			if dots >= 2 {
				return false
			}
			continue
		}
		if isASCIIAlnum(r) {
			continue
		}
		switch r {
		case '!', '#', '$', '%', '&', '\'', '*', '-', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}

func startsWithASCIICIRunes(runes []rune, offset int, targetLower string) bool {
	tLen := len(targetLower)
	if offset < 0 || offset+tLen > len(runes) {
		return false
	}
	for k := 0; k < tLen; k++ {
		c := runes[offset+k]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		if c != rune(targetLower[k]) {
			return false
		}
	}
	return true
}

func startsWithASCIICIString(s string, offset int, targetLower string) bool {
	tLen := len(targetLower)
	if offset < 0 || offset+tLen > len(s) {
		return false
	}
	for k := 0; k < tLen; k++ {
		c := s[offset+k]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		if c != targetLower[k] {
			return false
		}
	}
	return true
}

func startsWithRunes(runes []rune, offset int, target []rune) bool {
	if offset < 0 || offset+len(target) > len(runes) {
		return false
	}
	for k, tr := range target {
		if runes[offset+k] != tr {
			return false
		}
	}
	return true
}

// ContainsControlChar reports whether s contains C0 controls (0x00..0x1F),
// DEL (0x7F), C1 controls (0x80..0x9F), or Unicode line/paragraph separators (U+2028/U+2029).
func ContainsControlChar(s string) bool {
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			b := s[i]
			if b <= 0x1F || (b >= 0x7F && b <= 0x9F) {
				return true
			}
			i++
			continue
		}
		if isDisallowedControlRune(r) {
			return true
		}
		i += size
	}
	return false
}

// ContainsLoneSurrogate reports whether s contains invalid UTF-8 bytes
// (including WTF-8 encoded UTF-16 surrogate code points U+D800..U+DFFF).
func ContainsLoneSurrogate(s string) bool {
	return !utf8.ValidString(s)
}

// ContainsRawLoneJSONSurrogate reports whether raw JSON text contains an
// unpaired \uD800..\uDFFF escape sequence (ignoring valid surrogate pairs and
// escaped literal backslashes like \\uD800).
func ContainsRawLoneJSONSurrogate(s string) bool {
	n := len(s)
	for i := 0; i < n; i++ {
		if s[i] != '\\' {
			continue
		}
		bsStart := i
		for i < n && s[i] == '\\' {
			i++
		}
		if (i-bsStart)%2 == 0 || i >= n {
			i--
			continue
		}
		if (s[i] == 'u' || s[i] == 'U') && i+4 < n && isNHexString(s, i+1, 4) {
			v, err := strconv.ParseUint(s[i+1:i+5], 16, 32)
			if err != nil {
				continue
			}
			cu := uint32(v)
			if cu >= 0xD800 && cu <= 0xDBFF {
				if i+10 < n && s[i+5] == '\\' && (s[i+6] == 'u' || s[i+6] == 'U') && isNHexString(s, i+7, 4) {
					v2, err2 := strconv.ParseUint(s[i+7:i+11], 16, 32)
					if err2 == nil && v2 >= 0xDC00 && v2 <= 0xDFFF {
						i += 10
						continue
					}
				}
				return true
			}
			if cu >= 0xDC00 && cu <= 0xDFFF {
				return true
			}
		}
	}
	return false
}

func isNHexString(s string, start, count int) bool {
	if start+count > len(s) {
		return false
	}
	for k := start; k < start+count; k++ {
		if !isHexRune(rune(s[k])) {
			return false
		}
	}
	return true
}

// ContainsWhitespaceOrControl reports whether s contains whitespace or disallowed controls.
func ContainsWhitespaceOrControl(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || isDisallowedControlRune(r) {
			return true
		}
	}
	return false
}

// ContainsAnchoredSecretPrefix reports whether s contains a Paymos credential
// prefix (pk_live_, pk_test_, rk_live_, rk_test_, sk_live_, sk_test_, rs_live_,
// rs_test_, whsec_, wgt_) anchored at start-of-string or after any non-alphanumeric
// separator with non-mask material following it.
// Zero false positives on task_live_1, orders_live_1, inv_orders_live_1, or pk_test_****.
func ContainsAnchoredSecretPrefix(s string) bool {
	if s == "" {
		return false
	}
	n := len(s)
	for i := 0; i < n; i++ {
		if i > 0 && isASCIIAlnum(rune(s[i-1])) {
			continue
		}
		b := s[i]
		if b != 'p' && b != 'P' && b != 'r' && b != 'R' && b != 's' && b != 'S' && b != 'w' && b != 'W' {
			continue
		}
		for _, pref := range shortAnchoredPrefixes {
			if startsWithASCIICIString(s, i, pref) {
				bodyStart := i + len(pref)
				if bodyStart >= n || !isCredentialBodyRune(rune(s[bodyStart])) {
					continue
				}
				bodyEnd := bodyStart
				for bodyEnd < n && isCredentialBodyRune(rune(s[bodyEnd])) {
					bodyEnd++
				}
				allStars := true
				for k := bodyStart; k < bodyEnd; k++ {
					if s[k] != '*' {
						allStars = false
						break
					}
				}
				if !allStars {
					return true
				}
			}
		}
	}
	return false
}

// scanControlStringTermBytes finds a strict ECMA-48 control-string terminator
// (ST \x1b\\, raw C1 ST 0x9C, UTF-8 C1 ST 0xC2 0x9C, plus BEL 0x07 when allowBEL
// is true for OSC) using a strictly monotonic nextOscTerm watermark.
func scanControlStringTermBytes(text string, bodyStart int, allowBEL bool, wm *ctrlStringWatermark) (int, bool) {
	n := len(text)
	if wm != nil && bodyStart <= wm.nextOscTerm {
		if wm.termEnd >= 0 {
			return wm.termEnd, true
		}
		if bodyStart < wm.nextOscTerm {
			return 0, false
		}
	}
	j := bodyStart
	for j < n {
		b := text[j]
		if (allowBEL && b == 0x07) || b == 0x9C {
			if wm != nil {
				wm.nextOscTerm = j
				wm.termEnd = j + 1
			}
			return j + 1, true
		}
		if b == 0x1B {
			if j+1 < n && text[j+1] == '\\' {
				if wm != nil {
					wm.nextOscTerm = j
					wm.termEnd = j + 2
				}
				return j + 2, true
			}
			if wm != nil {
				wm.nextOscTerm = j
				wm.termEnd = -1
			}
			return 0, false
		}
		if b == 0x90 || b == 0x98 || b == 0x9B || b == 0x9D || b == 0x9E || b == 0x9F || b == '\n' || b == '\r' {
			if wm != nil {
				wm.nextOscTerm = j
				wm.termEnd = -1
			}
			return 0, false
		}
		if b == 0xC2 && j+1 < n {
			nb := text[j+1]
			if nb == 0x9C {
				if wm != nil {
					wm.nextOscTerm = j
					wm.termEnd = j + 2
				}
				return j + 2, true
			}
			if nb == 0x90 || nb == 0x98 || nb == 0x9B || nb == 0x9D || nb == 0x9E || nb == 0x9F {
				if wm != nil {
					wm.nextOscTerm = j
					wm.termEnd = -1
				}
				return 0, false
			}
		}
		j++
	}
	if wm != nil {
		wm.nextOscTerm = n
		wm.termEnd = -1
	}
	return 0, false
}

func consumeCSITailBytes(text string, start, fallback int) int {
	n := len(text)
	j := start
	for j < n && text[j] >= 0x30 && text[j] <= 0x3F {
		j++
	}
	for j < n && text[j] >= 0x20 && text[j] <= 0x2F {
		j++
	}
	if j < n && text[j] >= 0x40 && text[j] <= 0x7E {
		return j + 1
	}
	return fallback
}

func consume7BitESCString(text string, i int, oscWM, stWM *ctrlStringWatermark) int {
	n := len(text)
	if i+1 >= n {
		return i + 1
	}
	next := text[i+1]
	if next == '[' {
		return consumeCSITailBytes(text, i+2, i+1)
	}
	if allowBEL, isCS := is7BitControlStringIntroByte(next); isCS {
		wm := stWM
		if allowBEL {
			wm = oscWM
		}
		if end, ok := scanControlStringTermBytes(text, i+2, allowBEL, wm); ok {
			return end
		}
		return i + 1
	}
	// ECMA-48 nF escape: ESC intermediate(0x20..0x2F)+ final(0x30..0x7E) (e.g. ESC ( B).
	if next >= 0x20 && next <= 0x2F {
		j := i + 1
		for j < n && text[j] >= 0x20 && text[j] <= 0x2F {
			j++
		}
		if j < n && text[j] >= 0x30 && text[j] <= 0x7E {
			return j + 1
		}
		return i + 1
	}
	// 2-byte ECMA-48 ESC sequence (0x30..0x7E excluding [, ], P, X, ^, _; includes ESC =, ESC \, etc.).
	if is2ByteECMA48ESCByte(next) {
		return i + 2
	}
	return i + 1
}

// ScrubControlChars strips ANSI CSI, OSC/DCS/SOS/PM/APC control strings,
// ECMA-48 nF and 2-byte ESC sequences (7-bit ESC, UTF-8 C1, and raw single-byte
// 8-bit C1 0x90/0x98/0x9B/0x9C/0x9D/0x9E/0x9F), invalid UTF-8 / lone UTF-16
// surrogates, and C0/DEL/C1 controls in strict O(N) time using monotonic
// watermarks, converting CRLF/CR/LF/TAB/U+2028/U+2029 to single spaces.
func ScrubControlChars(text string) string {
	if text == "" {
		return ""
	}
	var out strings.Builder
	out.Grow(len(text))
	n := len(text)
	oscWM := ctrlStringWatermark{nextOscTerm: -1, termEnd: -1}
	stWM := ctrlStringWatermark{nextOscTerm: -1, termEnd: -1}

	for i := 0; i < n; {
		b := text[i]
		if b == 0x1B {
			i = consume7BitESCString(text, i, &oscWM, &stWM)
			continue
		}
		if b < 0x80 {
			if b == '\r' && i+1 < n && text[i+1] == '\n' {
				out.WriteByte(' ')
				i += 2
				continue
			}
			if b == '\r' || b == '\n' || b == '\t' {
				out.WriteByte(' ')
			} else if b >= 0x20 && b != 0x7F {
				out.WriteByte(b)
			}
			i++
			continue
		}

		r, size := utf8.DecodeRuneInString(text[i:])
		if r == utf8.RuneError && size == 1 {
			if b == 0x9B {
				i = consumeCSITailBytes(text, i+1, i+1)
				continue
			}
			if allowBEL, isCS := isC1ControlStringRune(rune(b)); isCS {
				wm := &stWM
				if allowBEL {
					wm = &oscWM
				}
				if end, ok := scanControlStringTermBytes(text, i+1, allowBEL, wm); ok {
					i = end
				} else {
					i++
				}
				continue
			}
			i++
			continue
		}
		if r == 0x9B {
			i = consumeCSITailBytes(text, i+size, i+size)
			continue
		}
		if allowBEL, isCS := isC1ControlStringRune(r); isCS {
			wm := &stWM
			if allowBEL {
				wm = &oscWM
			}
			if end, ok := scanControlStringTermBytes(text, i+size, allowBEL, wm); ok {
				i = end
			} else {
				i += size
			}
			continue
		}
		if r == '\u2028' || r == '\u2029' {
			out.WriteByte(' ')
		} else if !isDisallowedControlRune(r) {
			out.WriteRune(r)
		}
		i += size
	}
	return out.String()
}

// MaskKey returns a log-safe masked representation of a Paymos key (e.g. "pk_test_****").
func MaskKey(key string) string {
	if strings.TrimSpace(key) == "" {
		return "(not configured)"
	}
	if ContainsControlChar(key) || ContainsLoneSurrogate(key) {
		return "(invalid)"
	}
	scrubbed := strings.TrimSpace(ScrubControlChars(key))
	if scrubbed == "" {
		return "(not configured)"
	}
	for _, pref := range credentialPrefixes {
		if startsWithASCIICIString(scrubbed, 0, pref) {
			return scrubbed[:len(pref)] + "****"
		}
	}
	runes := []rune(scrubbed)
	if len(runes) > 4 {
		runes = runes[:4]
	}
	return string(runes) + "****"
}

// ---------------------------------------------------------------------------
// Multi-pass O(N) escape decoder & control-stripped view builder
// ---------------------------------------------------------------------------

func isValidPercentRunes(r []rune, i int) bool {
	return i+2 < len(r) && r[i] == '%' && isHexRune(r[i+1]) && isHexRune(r[i+2])
}

func isNHexRunes(r []rune, start, count int) bool {
	if start+count > len(r) {
		return false
	}
	for k := start; k < start+count; k++ {
		if !isHexRune(r[k]) {
			return false
		}
	}
	return true
}

func parseBracedUnicode(r []rune, braceIdx int) (closeIdx int, cp rune, ok bool) {
	n := len(r)
	if braceIdx >= n || r[braceIdx] != '{' {
		return 0, 0, false
	}
	p := braceIdx + 1
	sawZero := false
	for p < n && r[p] == '0' {
		sawZero = true
		p++
	}
	sigStart := p
	sigDigits := 0
	for p < n && sigDigits < 6 && isHexRune(r[p]) {
		p++
		sigDigits++
	}
	if (!sawZero && sigDigits == 0) || p >= n || r[p] != '}' {
		return 0, 0, false
	}
	var val uint32
	for k := sigStart; k < p; k++ {
		val = (val << 4) | uint32(hexRuneVal(r[k]))
	}
	if val > 0x10FFFF {
		return 0, 0, false
	}
	return p, rune(val), true
}

func parse8HexUnicode(r []rune, start int) (cp rune, ok bool) {
	if !isNHexRunes(r, start, 8) {
		return 0, false
	}
	var val uint32
	for k := start; k < start+8; k++ {
		val = (val << 4) | uint32(hexRuneVal(r[k]))
	}
	if val > 0x10FFFF {
		return 0, false
	}
	return rune(val), true
}

func jsonControlEscape(r rune) (rune, bool) {
	switch r {
	case 'n':
		return '\n', true
	case 'r':
		return '\r', true
	case 't':
		return '\t', true
	case 'b':
		return '\b', true
	case 'f':
		return '\f', true
	default:
		return 0, false
	}
}

func isNonQuoteBackslashEscapeTarget(r []rune, idx int) bool {
	if idx >= len(r) {
		return false
	}
	nxt := r[idx]
	if nxt == '/' {
		return true
	}
	if _, ok := jsonControlEscape(nxt); ok {
		return true
	}
	if (nxt == 'x' || nxt == 'X') && isNHexRunes(r, idx+1, 2) {
		return true
	}
	if nxt == 'U' {
		if _, ok := parse8HexUnicode(r, idx+1); ok {
			return true
		}
	}
	if nxt == 'u' || nxt == 'U' {
		if isNHexRunes(r, idx+1, 4) {
			return true
		}
		if _, _, ok := parseBracedUnicode(r, idx+1); ok {
			return true
		}
	}
	return false
}

func hasDecodableEscape(r []rune) bool {
	n := len(r)
	for i := 0; i < n; i++ {
		ch := r[i]
		if ch == '%' && isValidPercentRunes(r, i) {
			return true
		}
		if ch == '\\' {
			bsStart := i
			for i < n && r[i] == '\\' {
				i++
			}
			k := i - bsStart
			if i >= n {
				return false
			}
			nxt := r[i]
			if nxt == '"' || nxt == '\'' {
				if k%2 == 1 {
					return true
				}
			} else if isNonQuoteBackslashEscapeTarget(r, i) {
				return true
			}
			i--
		}
	}
	return false
}

func buildInitialView(text string) mappedView {
	n := len(text)
	runes := make([]rune, 0, n)
	starts := make([]int, 0, n)
	ends := make([]int, 0, n)
	levels := make([]int, 0, n)
	for i := 0; i < n; {
		b := text[i]
		if b < 0x80 {
			runes = append(runes, rune(b))
			starts = append(starts, i)
			ends = append(ends, i+1)
			levels = append(levels, 0)
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(text[i:])
		if r == utf8.RuneError && size == 1 {
			if isRawC1SequenceByte(b) {
				r = rune(b)
			}
		}
		runes = append(runes, r)
		starts = append(starts, i)
		ends = append(ends, i+size)
		levels = append(levels, 0)
		i += size
	}
	return mappedView{runes: runes, origStarts: starts, origEnds: ends, bsLevel: levels}
}

func decodeOneMappedPass(view mappedView, passNum int) (mappedView, bool) {
	s := view.runes
	inStarts := view.origStarts
	inEnds := view.origEnds
	inLevels := view.bsLevel
	n := len(s)

	outRunes := make([]rune, 0, n)
	outStarts := make([]int, 0, n)
	outEnds := make([]int, 0, n)
	outLevels := make([]int, 0, n)
	changed := false

	for i := 0; i < n; {
		ch := s[i]

		// 1. Multi-backslash runs: preserve even runs before quotes verbatim ("C:\\"),
		//    and unwrap odd runs >= 3 before quotes by one JSON escaping layer.
		if ch == '\\' && i+1 < n && s[i+1] == '\\' {
			bsEnd := i
			for bsEnd < n && s[bsEnd] == '\\' {
				bsEnd++
			}
			k := bsEnd - i
			if bsEnd < n && (s[bsEnd] == '"' || s[bsEnd] == '\'') {
				if k%2 == 0 {
					for t := i; t < bsEnd; t++ {
						outRunes = append(outRunes, s[t])
						outStarts = append(outStarts, inStarts[t])
						outEnds = append(outEnds, inEnds[t])
						outLevels = append(outLevels, inLevels[t])
					}
					i = bsEnd
					continue
				}
				newCount := (k - 1) / 2
				for m := 0; m < newCount; m++ {
					st := inStarts[i+m*2]
					en := inEnds[i+m*2+1]
					if m == newCount-1 {
						en = inEnds[bsEnd-1]
					}
					outRunes = append(outRunes, '\\')
					outStarts = append(outStarts, st)
					outEnds = append(outEnds, en)
					outLevels = append(outLevels, 0)
				}
				changed = true
				i = bsEnd
				continue
			}
			if bsEnd < n && isNonQuoteBackslashEscapeTarget(s, bsEnd) {
				outRunes = append(outRunes, '\\')
				outStarts = append(outStarts, inStarts[i])
				outEnds = append(outEnds, inEnds[i+1])
				outLevels = append(outLevels, 0)
				changed = true
				i += 2
				continue
			}
			for t := i; t < bsEnd; t++ {
				outRunes = append(outRunes, s[t])
				outStarts = append(outStarts, inStarts[t])
				outEnds = append(outEnds, inEnds[t])
				outLevels = append(outLevels, inLevels[t])
			}
			i = bsEnd
			continue
		}

		// 2. Braced Unicode escape \u{000...H}
		if ch == '\\' && i+1 < n && (s[i+1] == 'u' || s[i+1] == 'U') {
			if closeIdx, cp, ok := parseBracedUnicode(s, i+2); ok {
				emitted := cp
				if cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF) {
					emitted = utf8.RuneError
				}
				outRunes = append(outRunes, emitted)
				outStarts = append(outStarts, inStarts[i])
				outEnds = append(outEnds, inEnds[closeIdx])
				outLevels = append(outLevels, 0)
				changed = true
				i = closeIdx + 1
				continue
			}
		}

		// 3a. 8-hex Unicode escape \UXXXXXXXX (decoded BEFORE 4-hex \uXXXX).
		if ch == '\\' && i+1 < n && s[i+1] == 'U' && isNHexRunes(s, i+2, 8) {
			cp8, ok := parse8HexUnicode(s, i+2)
			emitted := utf8.RuneError
			if ok && !(cp8 >= 0xD800 && cp8 <= 0xDFFF) {
				emitted = cp8
			}
			outRunes = append(outRunes, emitted)
			outStarts = append(outStarts, inStarts[i])
			outEnds = append(outEnds, inEnds[i+9])
			outLevels = append(outLevels, 0)
			changed = true
			i += 10
			continue
		}

		// 3b. 4-hex Unicode escape \uXXXX (combining valid UTF-16 surrogate pairs).
		if ch == '\\' && i+1 < n && (s[i+1] == 'u' || s[i+1] == 'U') && isNHexRunes(s, i+2, 4) {
			cu := (hexRuneVal(s[i+2]) << 12) | (hexRuneVal(s[i+3]) << 8) | (hexRuneVal(s[i+4]) << 4) | hexRuneVal(s[i+5])
			if cu >= 0xD800 && cu <= 0xDBFF &&
				i+11 < n && s[i+6] == '\\' && (s[i+7] == 'u' || s[i+7] == 'U') && isNHexRunes(s, i+8, 4) {
				lo := (hexRuneVal(s[i+8]) << 12) | (hexRuneVal(s[i+9]) << 8) | (hexRuneVal(s[i+10]) << 4) | hexRuneVal(s[i+11])
				if lo >= 0xDC00 && lo <= 0xDFFF {
					combined := rune(0x10000 + ((cu - 0xD800) << 10) + (lo - 0xDC00))
					outRunes = append(outRunes, combined)
					outStarts = append(outStarts, inStarts[i])
					outEnds = append(outEnds, inEnds[i+11])
					outLevels = append(outLevels, 0)
					changed = true
					i += 12
					continue
				}
			}
			emitted := rune(cu)
			if cu >= 0xD800 && cu <= 0xDFFF {
				emitted = utf8.RuneError
			}
			outRunes = append(outRunes, emitted)
			outStarts = append(outStarts, inStarts[i])
			outEnds = append(outEnds, inEnds[i+5])
			outLevels = append(outLevels, 0)
			changed = true
			i += 6
			continue
		}

		// 4. 2-hex escape \xXX
		if ch == '\\' && i+1 < n && (s[i+1] == 'x' || s[i+1] == 'X') && isNHexRunes(s, i+2, 2) {
			cp := rune((hexRuneVal(s[i+2]) << 4) | hexRuneVal(s[i+3]))
			outRunes = append(outRunes, cp)
			outStarts = append(outStarts, inStarts[i])
			outEnds = append(outEnds, inEnds[i+3])
			outLevels = append(outLevels, 0)
			changed = true
			i += 4
			continue
		}

		// 5. JSON escaped slash \/, escaped quotes \" / \', and single-char control escapes.
		if ch == '\\' && i+1 < n {
			nxt := s[i+1]
			if nxt == '/' || nxt == '"' || nxt == '\'' {
				lvl := 0
				if nxt == '"' || nxt == '\'' {
					lvl = passNum
				}
				outRunes = append(outRunes, nxt)
				outStarts = append(outStarts, inStarts[i])
				outEnds = append(outEnds, inEnds[i+1])
				outLevels = append(outLevels, lvl)
				changed = true
				i += 2
				continue
			}
			if ctrl, ok := jsonControlEscape(nxt); ok {
				outRunes = append(outRunes, ctrl)
				outStarts = append(outStarts, inStarts[i])
				outEnds = append(outEnds, inEnds[i+1])
				outLevels = append(outLevels, 0)
				changed = true
				i += 2
				continue
			}
		}

		// 6. Percent-encoding %XX (single ASCII byte or contiguous UTF-8 / raw C1 sequence).
		if ch == '%' && isValidPercentRunes(s, i) {
			bVal := (hexRuneVal(s[i+1]) << 4) | hexRuneVal(s[i+2])
			if bVal < 0x80 {
				outRunes = append(outRunes, rune(bVal))
				outStarts = append(outStarts, inStarts[i])
				outEnds = append(outEnds, inEnds[i+2])
				outLevels = append(outLevels, 0)
				changed = true
				i += 3
				continue
			}
			runStart := i
			rawBytes := make([]byte, 0, 8)
			for i < n && isValidPercentRunes(s, i) {
				b := (hexRuneVal(s[i+1]) << 4) | hexRuneVal(s[i+2])
				if b < 0x80 {
					break
				}
				rawBytes = append(rawBytes, byte(b))
				i += 3
			}
			spanStart := inStarts[runStart]
			spanEnd := inEnds[i-1]
			for bi := 0; bi < len(rawBytes); {
				dr, dsz := utf8.DecodeRune(rawBytes[bi:])
				if dr == utf8.RuneError && dsz == 1 {
					if rb := rawBytes[bi]; isRawC1SequenceByte(rb) {
						dr = rune(rb)
					}
				}
				outRunes = append(outRunes, dr)
				outStarts = append(outStarts, spanStart)
				outEnds = append(outEnds, spanEnd)
				outLevels = append(outLevels, 0)
				bi += dsz
			}
			changed = true
			continue
		}

		outRunes = append(outRunes, ch)
		outStarts = append(outStarts, inStarts[i])
		outEnds = append(outEnds, inEnds[i])
		outLevels = append(outLevels, inLevels[i])
		i++
	}

	return mappedView{runes: outRunes, origStarts: outStarts, origEnds: outEnds, bsLevel: outLevels}, changed
}

func viewContainsANSIEscape(v mappedView) bool {
	for _, r := range v.runes {
		if r == 0x1B || r == 0x9B || r == 0x90 || r == 0x98 || r == 0x9D || r == 0x9E || r == 0x9F {
			return true
		}
	}
	return false
}

func viewContainsControlString(v mappedView) bool {
	s := v.runes
	n := len(s)
	for i := 0; i < n; i++ {
		if _, isC1 := isC1ControlStringRune(s[i]); isC1 {
			return true
		}
		if s[i] == 0x1B && i+1 < n && s[i+1] < 0x80 {
			if _, is7 := is7BitControlStringIntroByte(byte(s[i+1])); is7 {
				return true
			}
		}
	}
	return false
}

func viewContainsESC(v mappedView) bool {
	for _, r := range v.runes {
		if r == 0x1B {
			return true
		}
	}
	return false
}

func viewContainsSpliceControl(v mappedView) bool {
	for _, r := range v.runes {
		if r == 0x1B || r == 0x7F || (r >= 0x80 && r <= 0x9F) || r == utf8.RuneError {
			return true
		}
		if r <= 0x1F && r != '\n' && r != '\r' && r != '\t' {
			return true
		}
	}
	return false
}

func scanControlStringTermRunes(s []rune, bodyStart int, allowBEL bool, wm *ctrlStringWatermark) (int, bool) {
	n := len(s)
	if wm != nil && bodyStart <= wm.nextOscTerm {
		if wm.termEnd >= 0 {
			return wm.termEnd, true
		}
		if bodyStart < wm.nextOscTerm {
			return 0, false
		}
	}
	j := bodyStart
	for j < n {
		c := s[j]
		if (allowBEL && c == 0x07) || c == 0x9C {
			if wm != nil {
				wm.nextOscTerm = j
				wm.termEnd = j + 1
			}
			return j + 1, true
		}
		if c == 0x1B {
			if j+1 < n && s[j+1] == '\\' {
				if wm != nil {
					wm.nextOscTerm = j
					wm.termEnd = j + 2
				}
				return j + 2, true
			}
			if wm != nil {
				wm.nextOscTerm = j
				wm.termEnd = -1
			}
			return 0, false
		}
		if c == 0x90 || c == 0x98 || c == 0x9B || c == 0x9D || c == 0x9E || c == 0x9F || c == '\n' || c == '\r' {
			if wm != nil {
				wm.nextOscTerm = j
				wm.termEnd = -1
			}
			return 0, false
		}
		j++
	}
	if wm != nil {
		wm.nextOscTerm = n
		wm.termEnd = -1
	}
	return 0, false
}

func consumeANSIRunes(s []rune, i int, stripControlStrings, strip2ByteESC bool, oscWM, stWM *ctrlStringWatermark) int {
	n := len(s)
	r := s[i]
	if r == 0x1B {
		if i+1 >= n {
			return i + 1
		}
		next := s[i+1]
		if next == '[' {
			j := i + 2
			for j < n && s[j] >= 0x30 && s[j] <= 0x3F {
				j++
			}
			for j < n && s[j] >= 0x20 && s[j] <= 0x2F {
				j++
			}
			if j < n && s[j] >= 0x40 && s[j] <= 0x7E {
				return j + 1
			}
			return i + 1
		}
		if next < 0x80 {
			if allowBEL, isCS := is7BitControlStringIntroByte(byte(next)); isCS {
				if !stripControlStrings {
					// Controls-only mode: strip the 2-byte introducer (\x1b], \x1bP,
					// \x1bX, \x1b^, \x1b_) without swallowing the wrapped secret body.
					return i + 2
				}
				wm := stWM
				if allowBEL {
					wm = oscWM
				}
				if end, ok := scanControlStringTermRunes(s, i+2, allowBEL, wm); ok {
					return end
				}
				return i + 1
			}
		}
		if next >= 0x20 && next <= 0x2F {
			j := i + 1
			for j < n && s[j] >= 0x20 && s[j] <= 0x2F {
				j++
			}
			if j < n && s[j] >= 0x30 && s[j] <= 0x7E {
				return j + 1
			}
			return i + 1
		}
		// 2-byte ECMA-48 ESC sequence (includes \x1b\\ ST and \x1b=).
		if strip2ByteESC && next < 0x80 && is2ByteECMA48ESCByte(byte(next)) {
			return i + 2
		}
		return i + 1
	}
	if r == 0x9B {
		j := i + 1
		for j < n && s[j] >= 0x30 && s[j] <= 0x3F {
			j++
		}
		for j < n && s[j] >= 0x20 && s[j] <= 0x2F {
			j++
		}
		if j < n && s[j] >= 0x40 && s[j] <= 0x7E {
			return j + 1
		}
		return i + 1
	}
	if allowBEL, isCS := isC1ControlStringRune(r); isCS {
		if !stripControlStrings {
			return i + 1
		}
		wm := stWM
		if allowBEL {
			wm = oscWM
		}
		if end, ok := scanControlStringTermRunes(s, i+1, allowBEL, wm); ok {
			return end
		}
		return i + 1
	}
	return i
}

// stripMappedControls strips ANSI CSI/nF (plus 2-byte ESC when strip2ByteESC is
// true, and control strings when stripControlStrings is true), plus C0 controls
// (except \n/\r/\t), DEL, C1 controls, and invalid UTF-8 runes when
// stripAllControls is true.
func stripMappedControls(view mappedView, stripAllControls, stripControlStrings, strip2ByteESC bool) (mappedView, bool) {
	s := view.runes
	inStarts := view.origStarts
	inEnds := view.origEnds
	inLevels := view.bsLevel
	n := len(s)

	outRunes := make([]rune, 0, n)
	outStarts := make([]int, 0, n)
	outEnds := make([]int, 0, n)
	outLevels := make([]int, 0, n)
	changed := false
	oscWM := ctrlStringWatermark{nextOscTerm: -1, termEnd: -1}
	stWM := ctrlStringWatermark{nextOscTerm: -1, termEnd: -1}

	for i := 0; i < n; {
		r := s[i]
		if r == 0x1B || r == 0x9B || r == 0x90 || r == 0x98 || r == 0x9D || r == 0x9E || r == 0x9F {
			changed = true
			i = consumeANSIRunes(s, i, stripControlStrings, strip2ByteESC, &oscWM, &stWM)
			continue
		}
		if stripAllControls && (r == utf8.RuneError || r == 0x7F || (r >= 0x80 && r <= 0x9F) || (r <= 0x1F && r != '\n' && r != '\r' && r != '\t')) {
			changed = true
			i++
			continue
		}
		outRunes = append(outRunes, r)
		outStarts = append(outStarts, inStarts[i])
		outEnds = append(outEnds, inEnds[i])
		outLevels = append(outLevels, inLevels[i])
		i++
	}
	return mappedView{runes: outRunes, origStarts: outStarts, origEnds: outEnds, bsLevel: outLevels}, changed
}

func runesEqual(a, b []rune) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func appendBoundedDecodes(views *[]mappedView, startView mappedView, maxPasses int) bool {
	current := startView
	for pass := 1; pass <= maxPasses; pass++ {
		if !hasDecodableEscape(current.runes) {
			return false
		}
		nxt, changed := decodeOneMappedPass(current, pass)
		if !changed || runesEqual(nxt.runes, current.runes) {
			return false
		}
		*views = append(*views, nxt)
		current = nxt
		if pass == maxPasses && hasDecodableEscape(current.runes) {
			probe, probeChanged := decodeOneMappedPass(current, pass+1)
			if probeChanged && !runesEqual(probe.runes, current.runes) {
				return true
			}
		}
	}
	return false
}

func buildMappedViews(text string, includeControlScrub bool) ([]mappedView, bool) {
	initial := buildInitialView(text)
	views := make([]mappedView, 0, MaxDecodePasses+6)
	views = append(views, initial)

	if strings.IndexByte(text, '\\') >= 0 || strings.IndexByte(text, '%') >= 0 {
		if appendBoundedDecodes(&views, initial, MaxDecodePasses) {
			return views, true
		}
	}

	if includeControlScrub {
		baseCount := len(views)
		for idx := 0; idx < baseCount; idx++ {
			base := views[idx]
			var ansiStripped mappedView
			hasANSI := false
			if viewContainsANSIEscape(base) {
				var changed bool
				ansiStripped, changed = stripMappedControls(base, false, true, true)
				if changed && len(ansiStripped.runes) > 0 {
					hasANSI = true
					views = append(views, ansiStripped)
					if appendBoundedDecodes(&views, ansiStripped, MaxDecodePasses) {
						return views, true
					}
				}
			}

			var ctrlStripped mappedView
			hasCtrl := false
			if viewContainsSpliceControl(base) && (!hasANSI || viewContainsSpliceControl(ansiStripped)) {
				var changed bool
				ctrlStripped, changed = stripMappedControls(base, true, true, true)
				if changed && len(ctrlStripped.runes) > 0 {
					if !hasANSI || !runesEqual(ctrlStripped.runes, ansiStripped.runes) {
						hasCtrl = true
						views = append(views, ctrlStripped)
						if appendBoundedDecodes(&views, ctrlStripped, MaxDecodePasses) {
							return views, true
						}
					}
				}
			}

			// Controls-only view (stripControlStrings=false) whenever ANY ECMA-48
			// control-string introducer (OSC/DCS/SOS/PM/APC) is present so secrets
			// wrapped inside terminated or unterminated control strings are ALWAYS redacted.
			var noCS mappedView
			hasNoCS := false
			if viewContainsControlString(base) {
				var changed bool
				noCS, changed = stripMappedControls(base, true, false, true)
				if changed && len(noCS.runes) > 0 {
					dup := (hasANSI && runesEqual(noCS.runes, ansiStripped.runes)) ||
						(hasCtrl && runesEqual(noCS.runes, ctrlStripped.runes))
					if !dup {
						hasNoCS = true
						views = append(views, noCS)
						if appendBoundedDecodes(&views, noCS, MaxDecodePasses) {
							return views, true
						}
					}
				}
			}

			// Controls-only view with strip2ByteESC=false whenever 0x1B is present so
			// bare ESC spliced before a credential letter (e.g. "s\x1bk\x1b[0m_test_...")
			// strips CSI/nF/controls/introducers without consuming \x1b<letter>.
			if viewContainsESC(base) {
				no2Byte, changed := stripMappedControls(base, true, false, false)
				if changed && len(no2Byte.runes) > 0 {
					dup := (hasANSI && runesEqual(no2Byte.runes, ansiStripped.runes)) ||
						(hasCtrl && runesEqual(no2Byte.runes, ctrlStripped.runes)) ||
						(hasNoCS && runesEqual(no2Byte.runes, noCS.runes))
					if !dup {
						views = append(views, no2Byte)
						if appendBoundedDecodes(&views, no2Byte, MaxDecodePasses) {
							return views, true
						}
					}
				}
			}
		}
	}

	return views, false
}

// ---------------------------------------------------------------------------
// Linear-time O(N) span scanners
// ---------------------------------------------------------------------------

func stripSpliceControlsOnlyString(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == utf8.RuneError || r == 0x7F || (r >= 0x80 && r <= 0x9F) || (r <= 0x1F && r != '\n' && r != '\r' && r != '\t') {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func expandExplicitSecrets(secrets []string) [][]rune {
	if len(secrets) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(secrets)*8)
	add := func(cand string) {
		if utf8.RuneCountInString(cand) < MinExplicitSecretLength {
			return
		}
		if strings.Contains(redactedUpper, strings.ToUpper(cand)) {
			return
		}
		seen[cand] = struct{}{}
	}
	expandOne := func(base string) {
		if utf8.RuneCountInString(base) < MinExplicitSecretLength {
			return
		}
		if strings.Contains(redactedUpper, strings.ToUpper(base)) {
			return
		}
		add(base)
		if b, err := json.Marshal(base); err == nil && len(b) >= 2 {
			jStr := string(b[1 : len(b)-1])
			add(jStr)
			if strings.ContainsRune(jStr, '/') {
				add(strings.ReplaceAll(jStr, "/", `\/`))
			}
		}
		if strings.ContainsRune(base, '/') {
			add(strings.ReplaceAll(base, "/", `\/`))
		}
		pctUpper := rfc3986EncodeBytes([]byte(base), true)
		pctLower := rfc3986EncodeBytes([]byte(base), false)
		add(pctUpper)
		add(pctLower)
		add(rfc3986EncodeBytes([]byte(pctUpper), true))
	}

	for _, s := range secrets {
		if s == "" {
			continue
		}
		variants := []string{s}
		if trimmed := strings.TrimSpace(s); trimmed != s {
			variants = append(variants, trimmed)
		}
		// Normalize CRLF/CR <-> LF in BOTH directions so LF secrets match CRLF input and vice versa.
		lf := strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
		if lf != s {
			variants = append(variants, lf)
			if lfTrim := strings.TrimSpace(lf); lfTrim != lf {
				variants = append(variants, lfTrim)
			}
		}
		if strings.ContainsRune(lf, '\n') {
			if crlf := strings.ReplaceAll(lf, "\n", "\r\n"); crlf != s {
				variants = append(variants, crlf)
			}
			// Include both 1-space and 2-space collapsed variants for CRLF logs.
			if twoSpace := strings.ReplaceAll(lf, "\n", "  "); twoSpace != s {
				variants = append(variants, twoSpace)
			}
		}
		if ContainsControlChar(s) || ContainsLoneSurrogate(s) {
			if scrubbed := ScrubControlChars(s); scrubbed != s {
				variants = append(variants, scrubbed)
				if st := strings.TrimSpace(scrubbed); st != scrubbed {
					variants = append(variants, st)
				}
			}
			if lfScrubbed := ScrubControlChars(lf); lfScrubbed != lf {
				variants = append(variants, lfScrubbed)
				if st := strings.TrimSpace(lfScrubbed); st != lfScrubbed {
					variants = append(variants, st)
				}
			}
			if ctrlOnly := stripSpliceControlsOnlyString(s); ctrlOnly != s {
				variants = append(variants, ctrlOnly)
			}
		}
		for _, v := range variants {
			expandOne(v)
		}
	}
	list := make([]string, 0, len(seen))
	for k := range seen {
		list = append(list, k)
	}
	sort.Slice(list, func(i, j int) bool {
		if len(list[i]) != len(list[j]) {
			return len(list[i]) > len(list[j])
		}
		return list[i] < list[j]
	})
	out := make([][]rune, len(list))
	for i, s := range list {
		out[i] = []rune(s)
	}
	return out
}

func matchCredentialPrefixAt(s []rune, offset int) int {
	c0 := s[offset]
	switch c0 {
	case 'p', 'P':
		if startsWithASCIICIRunes(s, offset, "pk_live_") || startsWithASCIICIRunes(s, offset, "pk_test_") {
			return 8
		}
	case 'r', 'R':
		if startsWithASCIICIRunes(s, offset, "rk_live_") || startsWithASCIICIRunes(s, offset, "rk_test_") ||
			startsWithASCIICIRunes(s, offset, "rs_live_") || startsWithASCIICIRunes(s, offset, "rs_test_") {
			return 8
		}
	case 's', 'S':
		if startsWithASCIICIRunes(s, offset, "sk_live_") || startsWithASCIICIRunes(s, offset, "sk_test_") {
			return 8
		}
	case 'w', 'W':
		if startsWithASCIICIRunes(s, offset, "whsec_") {
			return 6
		}
		if startsWithASCIICIRunes(s, offset, "wgt_") {
			return 4
		}
	}
	return 0
}

func isRedactedPlaceholderToken(tok []rune) bool {
	if runesEqual(tok, redactedRunes) {
		return true
	}
	if len(tok) == len(redactedRunes)+1 && tok[len(tok)-1] == '.' && runesEqual(tok[:len(redactedRunes)], redactedRunes) {
		return true
	}
	return false
}

func isAuthProseWord(tok []rune) bool {
	if len(tok) == 0 {
		return false
	}
	allLower := true
	allUpper := true
	titleCase := isASCIIUpper(tok[0])
	for idx, r := range tok {
		if !isASCIIAlpha(r) {
			return false
		}
		if isASCIIUpper(r) {
			allLower = false
			if idx > 0 {
				titleCase = false
			}
		} else {
			allUpper = false
		}
	}
	if !(allLower || allUpper || titleCase) {
		return false
	}
	_, ok := authProseStopwords[strings.ToLower(string(tok))]
	return ok
}

func looksLikeBearerToken(tok []rune) bool {
	if len(tok) < 4 || isRedactedPlaceholderToken(tok) || isAuthProseWord(tok) {
		return false
	}
	if len(tok) >= 6 {
		return true
	}
	for _, r := range tok {
		if !isASCIILower(r) {
			return true
		}
	}
	return false
}

func looksLikeBasicToken(tok []rune) bool {
	if len(tok) < 4 || isRedactedPlaceholderToken(tok) || isAuthProseWord(tok) {
		return false
	}
	hasUpper := false
	hasLower := false
	hasSpecial := false
	for _, r := range tok {
		switch {
		case isASCIIUpper(r):
			hasUpper = true
		case isASCIILower(r):
			hasLower = true
		case isASCIIDigit(r) || r == '+' || r == '/' || r == '=' || r == ':' || r == '-' || r == '_':
			hasSpecial = true
		default:
			return false
		}
	}
	if len(tok) >= 8 {
		return true
	}
	return (hasUpper && hasLower) || hasSpecial
}

func matchAuthSchemeAt(s []rune, offset int) (scheme string, schemeLen int, ok bool) {
	switch s[offset] {
	case 'b', 'B':
		if startsWithASCIICIRunes(s, offset, "bearer") {
			return "bearer", 6, true
		}
		if startsWithASCIICIRunes(s, offset, "basic") {
			return "basic", 5, true
		}
	case 't', 'T':
		if startsWithASCIICIRunes(s, offset, "token") {
			return "token", 5, true
		}
	case 'h', 'H':
		if startsWithASCIICIRunes(s, offset, "hmac-sha256") {
			return "hmac", 11, true
		}
	}
	return "", 0, false
}

func isAdjacentAuthScheme(s []rune, pos int) bool {
	_, schemeLen, ok := matchAuthSchemeAt(s, pos)
	if !ok {
		return false
	}
	after := pos + schemeLen
	if after >= len(s) {
		return true
	}
	ch := s[after]
	return isAuthSeparator(ch) || ch == ':' || !isAuthTokenRune(ch)
}

func isEnglishContractionAt(s []rune, idx int) bool {
	if idx <= 0 || idx+1 >= len(s) || s[idx] != '\'' || !isASCIIAlpha(s[idx-1]) {
		return false
	}
	prevUpper := isASCIIUpper(s[idx-1])
	c1 := s[idx+1]
	// 1-letter English contraction tails: t, s, m, d (lowercase, or uppercase when preceded by uppercase).
	if idx+2 >= len(s) || !isASCIIAlnum(s[idx+2]) {
		switch c1 {
		case 't', 's', 'm', 'd':
			return true
		case 'T', 'S', 'M', 'D':
			return prevUpper
		default:
			return false
		}
	}
	// 2-letter English contraction tails: re, ve, ll (lowercase, or uppercase when preceded by uppercase).
	if idx+2 < len(s) && (idx+3 >= len(s) || !isASCIIAlnum(s[idx+3])) {
		c2 := s[idx+2]
		if (c1 == 'r' && c2 == 'e') || (c1 == 'v' && c2 == 'e') || (c1 == 'l' && c2 == 'l') {
			return true
		}
		if prevUpper && ((c1 == 'R' && c2 == 'E') || (c1 == 'V' && c2 == 'E') || (c1 == 'L' && c2 == 'L')) {
			return true
		}
	}
	return false
}

func isEnglishPluralPossessiveAt(s []rune, idx int) bool {
	return idx >= 2 && s[idx] == '\'' &&
		(s[idx-1] == 's' || s[idx-1] == 'S') &&
		isASCIIAlpha(s[idx-2]) &&
		(idx+1 >= len(s) || !isASCIIAlnum(s[idx+1]))
}

type quoteState struct {
	outerQuote          rune
	innerUnescapedQuote rune
	decodedQuote        [MaxDecodePasses + 2]rune
	escapedQuote        [maxEscapedQuoteSlots]rune // odd backslash depth k -> slot (k-1)/2
	escapedQuoteDeep    rune
}

func (qs *quoteState) getEscaped(oddK int) rune {
	slot := (oddK - 1) / 2
	if slot >= 0 && slot < maxEscapedQuoteSlots {
		return qs.escapedQuote[slot]
	}
	return qs.escapedQuoteDeep
}

func (qs *quoteState) setEscaped(oddK int, q rune) {
	slot := (oddK - 1) / 2
	if slot >= 0 && slot < maxEscapedQuoteSlots {
		qs.escapedQuote[slot] = q
		return
	}
	qs.escapedQuoteDeep = q
}

type quoteTracker struct {
	runes      []rune
	origStarts []int
	origEnds   []int
	bsLevel    []int
	pos        int
	state      quoteState
}

func (qt *quoteTracker) advanceTo(target int) {
	s := qt.runes
	os := qt.origStarts
	oe := qt.origEnds
	lvl := qt.bsLevel
	n := len(s)
	if target > n {
		target = n
	}
	for qt.pos < target {
		c := s[qt.pos]
		// Reset quote state ONLY on raw single-byte newlines (\n/\r), NEVER on
		// JSON-decoded \n inside string literals (origEnds - origStarts > 1).
		if c == '\n' || c == '\r' {
			if os == nil || oe == nil || oe[qt.pos]-os[qt.pos] == 1 {
				qt.state = quoteState{}
			}
			qt.pos++
			continue
		}
		if c == '\\' {
			// Track escaped quotes even when outerQuote == 0 (e.g. log: a=\"Basic realm=\"ok\").
			bsStart := qt.pos
			for qt.pos < n && s[qt.pos] == '\\' {
				qt.pos++
			}
			k := qt.pos - bsStart
			if k%2 == 1 && qt.pos < n {
				escapedChar := s[qt.pos]
				if escapedChar == '"' || escapedChar == '\'' {
					cur := qt.state.getEscaped(k)
					if escapedChar == '\'' && isEnglishContractionAt(s, qt.pos) {
						qt.pos++
						continue
					}
					if escapedChar == '\'' && cur == 0 && isEnglishPluralPossessiveAt(s, qt.pos) {
						qt.pos++
						continue
					}
					if cur == 0 {
						qt.state.setEscaped(k, escapedChar)
					} else if cur == escapedChar {
						qt.state.setEscaped(k, 0)
					}
				}
				qt.pos++
			}
			continue
		}
		if c == '"' || c == '\'' {
			dl := 0
			if lvl != nil {
				dl = lvl[qt.pos]
			}
			if dl > 0 && dl < len(qt.state.decodedQuote) {
				cur := qt.state.decodedQuote[dl]
				if c == '\'' && isEnglishContractionAt(s, qt.pos) {
					qt.pos++
					continue
				}
				if c == '\'' && cur == 0 && isEnglishPluralPossessiveAt(s, qt.pos) {
					qt.pos++
					continue
				}
				if cur == 0 {
					qt.state.decodedQuote[dl] = c
				} else if cur == c {
					qt.state.decodedQuote[dl] = 0
				}
				qt.pos++
				continue
			}
			if qt.state.outerQuote == 0 {
				if c == '\'' && (isEnglishContractionAt(s, qt.pos) || isEnglishPluralPossessiveAt(s, qt.pos)) {
					qt.pos++
					continue
				}
				qt.state.outerQuote = c
				qt.state.innerUnescapedQuote = 0
				qt.state.decodedQuote = [MaxDecodePasses + 2]rune{}
				qt.state.escapedQuote = [maxEscapedQuoteSlots]rune{}
				qt.state.escapedQuoteDeep = 0
			} else if qt.state.outerQuote == c {
				if c == '\'' && isEnglishContractionAt(s, qt.pos) {
					qt.pos++
					continue
				}
				qt.state.outerQuote = 0
				qt.state.innerUnescapedQuote = 0
				qt.state.decodedQuote = [MaxDecodePasses + 2]rune{}
				qt.state.escapedQuote = [maxEscapedQuoteSlots]rune{}
				qt.state.escapedQuoteDeep = 0
			} else {
				if c == '\'' && isEnglishContractionAt(s, qt.pos) {
					qt.pos++
					continue
				}
				if c == '\'' && qt.state.innerUnescapedQuote == 0 && isEnglishPluralPossessiveAt(s, qt.pos) {
					qt.pos++
					continue
				}
				if qt.state.innerUnescapedQuote == 0 {
					qt.state.innerUnescapedQuote = c
				} else if qt.state.innerUnescapedQuote == c {
					qt.state.innerUnescapedQuote = 0
				}
			}
		}
		qt.pos++
	}
}

// isRFC9110ChallengeParamAt performs a bounded O(1) check against RFC 9110
// challenge parameters (Basic/Bearer only) using incremental quote-parity.
func isRFC9110ChallengeParamAt(view mappedView, rawState, viewState quoteState, tokStart, coreEnd int) bool {
	s := view.runes
	lvl := view.bsLevel
	n := len(s)

	limit := tokStart + maxChallengeParamLen + 1
	if limit > coreEnd {
		limit = coreEnd
	}
	eqIdx := -1
	for k := tokStart; k < limit; k++ {
		if s[k] == '=' {
			eqIdx = k
			break
		}
	}
	if eqIdx <= tokStart {
		return false
	}
	if eqIdx+1 < n && s[eqIdx+1] == '=' {
		return false
	}
	paramName := strings.ToLower(string(s[tokStart:eqIdx]))
	if _, ok := challengeParamNames[paramName]; !ok {
		return false
	}

	// Unquoted challenge parameter value (e.g., Basic realm=Paymos): require strict
	// RFC 9110 tchar-only token (<= 64 chars, no ':', '/', '=', '+', or JWT a.b.c).
	if eqIdx+1 < coreEnd {
		return isStrictUnquotedChallengeValue(s[eqIdx+1 : coreEnd])
	}

	if coreEnd >= n {
		return false
	}

	var (
		q           rune
		escapedOddK int
		decodedLvl  int
		valStart    int
	)

	ch := s[coreEnd]
	if ch == '\\' {
		bsEnd := coreEnd
		for bsEnd < n && s[bsEnd] == '\\' {
			bsEnd++
		}
		k := bsEnd - coreEnd
		if k%2 == 1 && bsEnd < n && (s[bsEnd] == '"' || s[bsEnd] == '\'') {
			q = s[bsEnd]
			escapedOddK = k
			valStart = bsEnd + 1
		} else {
			return false
		}
	} else if ch == '"' || ch == '\'' {
		q = ch
		if lvl != nil && lvl[coreEnd] > 0 {
			decodedLvl = lvl[coreEnd]
			valStart = coreEnd + 1
		} else {
			if rawState.outerQuote == q || rawState.innerUnescapedQuote == q ||
				viewState.outerQuote == q || viewState.innerUnescapedQuote == q {
				return false
			}
			valStart = coreEnd + 1
		}
	} else {
		return false
	}

	if escapedOddK > 0 {
		if viewState.getEscaped(escapedOddK) == q {
			return false
		}
	}
	if decodedLvl > 0 && decodedLvl < len(viewState.decodedQuote) {
		if viewState.decodedQuote[decodedLvl] == q {
			return false
		}
	}

	if valStart >= n || isChallengeValueBadStart(s[valStart]) {
		return false
	}

	scanLimit := valStart + maxChallengeValueLen
	if scanLimit > n {
		scanLimit = n
	}

	foundClose := -1
	afterClose := -1

	for p := valStart; p < scanLimit; {
		c := s[p]
		if c <= 0x1F || c >= 0x7F || c == '{' || c == '}' || c == '[' || c == ']' {
			return false
		}
		if escapedOddK > 0 {
			if c == q {
				return false
			}
			if c == '\\' {
				bsEnd := p
				for bsEnd < n && s[bsEnd] == '\\' {
					bsEnd++
				}
				k := bsEnd - p
				if bsEnd < n && s[bsEnd] == q {
					if k == escapedOddK {
						foundClose = p
						afterClose = bsEnd + 1
						break
					}
					if k < escapedOddK && k%2 == 1 {
						return false
					}
					p = bsEnd + 1
					continue
				}
				p = bsEnd
				if k%2 == 1 && p < n {
					p++
				}
				continue
			}
		} else if decodedLvl > 0 {
			if c == q {
				if lvl != nil && lvl[p] == decodedLvl {
					foundClose = p
					afterClose = p + 1
					break
				}
				if lvl == nil || lvl[p] < decodedLvl {
					return false
				}
			}
		} else {
			if c == '\\' {
				if p+1 < n {
					p += 2
					continue
				}
				return false
			}
			if c == q && (lvl == nil || lvl[p] == 0) {
				foundClose = p
				afterClose = p + 1
				break
			}
		}
		p++
	}

	if foundClose <= valStart {
		return false
	}
	if afterClose < n && !isChallengeAfterCloseOK(s[afterClose]) {
		if !((escapedOddK > 0 || decodedLvl > 0) && s[afterClose] == '\\') {
			return false
		}
	}
	return true
}

func collectAuthSchemeSpans(rawView, view mappedView, outSpans *[]byteSpan) {
	s := view.runes
	os := view.origStarts
	oe := view.origEnds
	lvl := view.bsLevel
	n := len(s)

	rawQT := quoteTracker{
		runes:      rawView.runes,
		origStarts: rawView.origStarts,
		origEnds:   rawView.origEnds,
		bsLevel:    rawView.bsLevel,
	}
	rawRuneIdx := 0
	rawLen := len(rawView.runes)

	viewQT := quoteTracker{
		runes:      view.runes,
		origStarts: view.origStarts,
		origEnds:   view.origEnds,
		bsLevel:    view.bsLevel,
	}

	advanceQuotesTo := func(viewIdx int) (quoteState, quoteState) {
		origByte := os[viewIdx]
		for rawRuneIdx < rawLen && rawView.origStarts[rawRuneIdx] < origByte {
			rawRuneIdx++
		}
		rawQT.advanceTo(rawRuneIdx)
		viewQT.advanceTo(viewIdx)
		return rawQT.state, viewQT.state
	}

	cachedRunStart := -1
	cachedRunEnd := -1
	cachedCoreEnd := -1
	cachedBasicLastBad := -2
	cachedBasicCheckedFrom := -1

	for i := 0; i < n; {
		c0 := s[i]
		if c0 != 'h' && c0 != 'H' && c0 != 'b' && c0 != 'B' && c0 != 't' && c0 != 'T' {
			i++
			continue
		}
		if i > 0 && os[i] == oe[i-1] && (isASCIIAlnum(s[i-1]) || s[i-1] == '_') {
			i++
			continue
		}

		scheme, schemeLen, ok := matchAuthSchemeAt(s, i)
		if !ok {
			i++
			continue
		}

		wsStart := i + schemeLen
		wsEnd := wsStart
		for wsEnd < n && (isAuthSeparator(s[wsEnd]) || s[wsEnd] == ':') {
			wsEnd++
		}
		if wsEnd == wsStart || wsEnd >= n {
			if wsEnd > i+1 {
				i = wsEnd
			} else {
				i++
			}
			continue
		}

		quoted := (s[wsEnd] == '"' || s[wsEnd] == '\'') && (lvl == nil || lvl[wsEnd] == 0)
		innerStart := wsEnd
		if quoted {
			innerStart = wsEnd + 1
		}
		if innerStart >= n {
			if wsEnd > i+1 {
				i = wsEnd
			} else {
				i++
			}
			continue
		}

		if isAdjacentAuthScheme(s, innerStart) {
			i = innerStart
			continue
		}

		var tokEnd, coreEnd int
		if cachedRunStart <= innerStart && innerStart < cachedRunEnd {
			tokEnd = cachedRunEnd
			coreEnd = cachedCoreEnd
		} else {
			tokEnd = innerStart
			for tokEnd < n {
				if startsWithRunes(s, tokEnd, redactedRunes) {
					tokEnd += len(redactedRunes)
				} else if isAuthTokenRune(s[tokEnd]) {
					tokEnd++
				} else if s[tokEnd] == '\\' && tokEnd+1 < n && s[tokEnd+1] == '/' {
					tokEnd += 2
				} else {
					break
				}
			}

			coreEnd = tokEnd
			if tokEnd == n || !isAuthTokenRune(s[tokEnd]) {
				for coreEnd > innerStart && s[coreEnd-1] == '.' {
					coreEnd--
				}
			}

			cachedRunStart = innerStart
			cachedRunEnd = tokEnd
			cachedCoreEnd = coreEnd
			cachedBasicLastBad = -2
			cachedBasicCheckedFrom = coreEnd
		}

		if coreEnd > innerStart {
			if !quoted && (scheme == "basic" || scheme == "bearer") {
				rawState, viewState := advanceQuotesTo(i)
				if isRFC9110ChallengeParamAt(view, rawState, viewState, innerStart, coreEnd) {
					if wsEnd > i+1 {
						i = wsEnd
					} else {
						i++
					}
					continue
				}
			}

			shouldRedact := false
			switch scheme {
			case "basic":
				if cachedBasicLastBad == -2 {
					foundBad := -1
					for idx := coreEnd - 1; idx >= innerStart; idx-- {
						if !isBasicTokenRune(s[idx]) {
							foundBad = idx
							break
						}
					}
					cachedBasicLastBad = foundBad
					if foundBad == -1 {
						cachedBasicCheckedFrom = innerStart
					} else {
						cachedBasicCheckedFrom = foundBad
					}
				} else if cachedBasicLastBad == -1 && innerStart < cachedBasicCheckedFrom {
					for idx := cachedBasicCheckedFrom - 1; idx >= innerStart; idx-- {
						if !isBasicTokenRune(s[idx]) {
							cachedBasicLastBad = idx
							break
						}
					}
					cachedBasicCheckedFrom = innerStart
				}
				if cachedBasicLastBad >= innerStart {
					if quoted {
						i = innerStart
					} else if wsEnd > i+1 {
						i = wsEnd
					} else {
						i++
					}
					continue
				}
				shouldRedact = looksLikeBasicToken(s[innerStart:coreEnd])
			case "hmac":
				tok := s[innerStart:coreEnd]
				hasColon := false
				for _, r := range tok {
					if r == ':' {
						hasColon = true
						break
					}
				}
				shouldRedact = !isRedactedPlaceholderToken(tok) && !isAuthProseWord(tok) && (hasColon || len(tok) >= 6)
			default:
				shouldRedact = looksLikeBearerToken(s[innerStart:coreEnd])
			}

			if shouldRedact {
				*outSpans = append(*outSpans, byteSpan{start: os[innerStart], end: oe[coreEnd-1]})
				if quoted && tokEnd < n && s[tokEnd] == s[wsEnd] {
					i = tokEnd + 1
				} else {
					i = tokEnd
				}
				continue
			}
		}

		if quoted {
			i = innerStart
		} else if wsEnd > i+1 {
			i = wsEnd
		} else {
			i++
		}
	}
}

func collectV1HexSpans(view mappedView, outSpans *[]byteSpan) {
	s := view.runes
	os := view.origStarts
	oe := view.origEnds
	n := len(s)
	if n < 19 {
		return
	}
	for i := 0; i <= n-3; {
		if (s[i] != 'v' && s[i] != 'V') || s[i+1] != '1' {
			i++
			continue
		}
		if i > 0 && os[i] == oe[i-1] && isASCIIAlnum(s[i-1]) {
			i++
			continue
		}
		p := i + 2
		for p < n && isV1Whitespace(s[p]) {
			p++
		}
		if p >= n || s[p] != '=' {
			i += 2
			continue
		}
		p++
		for p < n && isV1Whitespace(s[p]) {
			p++
		}
		quoted := p < n && (s[p] == '"' || s[p] == '\'')
		var qChar rune
		if quoted {
			qChar = s[p]
			p++
		}
		hexStart := p
		for p < n && isHexRune(s[p]) {
			p++
		}
		hexLen := p - hexStart
		rightOK := p == n || !isASCIIAlnum(s[p])
		if hexLen >= 64 || (hexLen >= 16 && rightOK) {
			*outSpans = append(*outSpans, byteSpan{start: os[hexStart], end: oe[p-1]})
			if quoted && p < n && s[p] == qChar {
				i = p + 1
			} else {
				i = p
			}
		} else if quoted {
			i = hexStart
		} else if p > i+2 {
			i = p
		} else {
			i += 2
		}
	}
}

func collectCredentialPrefixSpans(view mappedView, outSpans *[]byteSpan) {
	s := view.runes
	os := view.origStarts
	oe := view.origEnds
	n := len(s)
	if n < 5 {
		return
	}
	for i := 0; i < n; {
		c0 := s[i]
		if c0 != 'p' && c0 != 'P' && c0 != 'r' && c0 != 'R' && c0 != 's' && c0 != 'S' && c0 != 'w' && c0 != 'W' {
			i++
			continue
		}
		if i > 0 && os[i] == oe[i-1] && isASCIIAlnum(s[i-1]) {
			i++
			continue
		}
		prefLen := matchCredentialPrefixAt(s, i)
		if prefLen == 0 {
			i++
			continue
		}
		bodyStart := i + prefLen
		bodyEnd := bodyStart
		for bodyEnd < n {
			ch := s[bodyEnd]
			if ch == '%' {
				if isValidPercentRunes(s, bodyEnd) {
					decByte := (hexRuneVal(s[bodyEnd+1]) << 4) | hexRuneVal(s[bodyEnd+2])
					if decByte <= 0x20 || decByte == 0x7F || (decByte < 0x80 && isCredentialDelimiter(rune(decByte))) {
						break
					}
					bodyEnd += 3
					continue
				}
				bodyEnd++
			} else if isCredentialBodyRune(ch) {
				bodyEnd++
			} else if ch == '\\' && bodyEnd+1 < n && s[bodyEnd+1] == '/' {
				bodyEnd += 2
			} else {
				break
			}
		}

		coreEnd := bodyEnd
		if bodyEnd > bodyStart && (bodyEnd == n || !isCredentialBodyRune(s[bodyEnd])) {
			trimmed := coreEnd
			for trimmed > bodyStart && s[trimmed-1] == '.' {
				trimmed--
			}
			if trimmed > bodyStart {
				coreEnd = trimmed
			}
		}

		if coreEnd > bodyStart {
			starsStart := coreEnd
			for starsStart > bodyStart && s[starsStart-1] == '*' {
				starsStart--
			}
			if starsStart == bodyStart {
				i = bodyEnd
				continue
			}
			*outSpans = append(*outSpans, byteSpan{start: os[i], end: oe[coreEnd-1]})
		}
		if bodyEnd > bodyStart {
			i = bodyEnd
		} else {
			i = bodyStart
		}
	}
}

func buildKMPTable(needle []rune) []int {
	lps := make([]int, len(needle))
	length := 0
	for i := 1; i < len(needle); {
		if needle[i] == needle[length] {
			length++
			lps[i] = length
			i++
		} else if length != 0 {
			length = lps[length-1]
		} else {
			lps[i] = 0
			i++
		}
	}
	return lps
}

func findRunesFromKMP(haystack, needle []rune, lps []int, from int) int {
	hLen := len(haystack)
	nLen := len(needle)
	if nLen == 0 || from < 0 || from+nLen > hLen {
		return -1
	}
	i, j := from, 0
	for i < hLen {
		if haystack[i] == needle[j] {
			i++
			j++
			if j == nLen {
				return i - j
			}
		} else if j != 0 {
			j = lps[j-1]
		} else {
			i++
		}
	}
	return -1
}

func findRunesFrom(haystack, needle []rune, from int) int {
	if len(needle) == 0 || from < 0 || from+len(needle) > len(haystack) {
		return -1
	}
	return findRunesFromKMP(haystack, needle, buildKMPTable(needle), from)
}

func collectExplicitSecretSpans(view mappedView, expandedSecrets [][]rune, outSpans *[]byteSpan) {
	if len(expandedSecrets) == 0 {
		return
	}
	s := view.runes
	os := view.origStarts
	oe := view.origEnds
	sLen := len(s)
	for _, variant := range expandedSecrets {
		vLen := len(variant)
		if vLen == 0 || vLen > sLen {
			continue
		}
		lps := buildKMPTable(variant)
		pos := 0
		for pos <= sLen-vLen {
			idx := findRunesFromKMP(s, variant, lps, pos)
			if idx < 0 {
				break
			}
			*outSpans = append(*outSpans, byteSpan{start: os[idx], end: oe[idx+vLen-1]})
			pos = idx + vLen
		}
	}
}

func mergeSpans(spans []byteSpan, textLen int) []byteSpan {
	valid := make([]byteSpan, 0, len(spans))
	for _, sp := range spans {
		if sp.start >= 0 && sp.start < sp.end && sp.end <= textLen {
			valid = append(valid, sp)
		}
	}
	if len(valid) <= 1 {
		return valid
	}
	sort.Slice(valid, func(i, j int) bool {
		if valid[i].start != valid[j].start {
			return valid[i].start < valid[j].start
		}
		return valid[i].end < valid[j].end
	})
	merged := []byteSpan{valid[0]}
	for _, sp := range valid[1:] {
		last := &merged[len(merged)-1]
		if sp.start <= last.end {
			if sp.end > last.end {
				last.end = sp.end
			}
		} else {
			merged = append(merged, sp)
		}
	}
	return merged
}

func applySpans(text string, spans []byteSpan) string {
	merged := mergeSpans(spans, len(text))
	if len(merged) == 0 {
		return text
	}
	var out strings.Builder
	out.Grow(len(text))
	cursor := 0
	for _, sp := range merged {
		if sp.start > cursor {
			out.WriteString(text[cursor:sp.start])
		}
		out.WriteString(Redacted)
		cursor = sp.end
	}
	if cursor < len(text) {
		out.WriteString(text[cursor:])
	}
	return out.String()
}

func collectAllSpansAcrossViews(views []mappedView, expanded [][]rune) []byteSpan {
	if len(views) == 0 {
		return nil
	}
	rawView := views[0]
	var spans []byteSpan
	for _, v := range views {
		collectExplicitSecretSpans(v, expanded, &spans)
		collectAuthSchemeSpans(rawView, v, &spans)
		collectV1HexSpans(v, &spans)
		collectCredentialPrefixSpans(v, &spans)
	}
	return spans
}

func redactExplicitSecretsOnly(text string, controlSecrets []string) string {
	if text == "" || len(controlSecrets) == 0 {
		return text
	}
	expanded := expandExplicitSecrets(controlSecrets)
	if len(expanded) == 0 {
		return text
	}
	views, exceeded := buildMappedViews(text, true)
	if exceeded {
		return Redacted
	}
	var spans []byteSpan
	for _, v := range views {
		collectExplicitSecretSpans(v, expanded, &spans)
	}
	if len(spans) == 0 {
		return text
	}
	return applySpans(text, spans)
}

// RedactSecrets redacts Paymos credentials, HMAC/Bearer/Basic/Token auth values,
// v1= hex webhook signatures, ANSI CSI/OSC/DCS/SOS/PM/APC/nF/2-byte ESC & C0/C1/NUL
// spliced credentials, multi-pass escaped credentials, and explicit caller secrets
// in guaranteed linear O(N) time.
func RedactSecrets(text string, extraSecrets ...string) string {
	if text == "" {
		return ""
	}
	expanded := expandExplicitSecrets(extraSecrets)
	views, exceeded := buildMappedViews(text, true)
	if exceeded {
		return Redacted
	}

	spans := collectAllSpansAcrossViews(views, expanded)
	if len(spans) == 0 {
		return text
	}
	result := applySpans(text, spans)

	checkViews, checkExceeded := buildMappedViews(result, true)
	if checkExceeded {
		return Redacted
	}
	if len(collectAllSpansAcrossViews(checkViews, expanded)) > 0 {
		return Redacted
	}
	return result
}

// SanitizeForDisplay defeats ANSI CSI/OSC/DCS/SOS/PM/APC/nF/2-byte ESC,
// C0/C1/NUL splice, prefix-gluing, lone-surrogate, and control-bearing
// explicit-secret attacks via pre-scrub -> RedactSecrets -> ScrubControlChars -> RedactSecrets.
func SanitizeForDisplay(text string, extraSecrets ...string) string {
	if text == "" {
		return ""
	}
	work := text
	var controlBearing []string
	for _, s := range extraSecrets {
		if s != "" && (ContainsControlChar(s) || ContainsLoneSurrogate(s)) {
			controlBearing = append(controlBearing, s)
		}
	}
	if len(controlBearing) > 0 {
		work = redactExplicitSecretsOnly(work, controlBearing)
	}
	work = RedactSecrets(work, extraSecrets...)
	scrubbed := ScrubControlChars(work)
	return strings.TrimSpace(RedactSecrets(scrubbed, extraSecrets...))
}

// RedactAndTruncate redacts secrets, scrubs controls/surrogates, and truncates
// to at most maxRunes Unicode scalar values with "..." ellipsis without ever
// splitting "[REDACTED]" or multi-byte UTF-8 sequences.
func RedactAndTruncate(text string, maxRunes int, extraSecrets ...string) string {
	if maxRunes <= 0 || text == "" {
		return ""
	}
	sanitized := SanitizeForDisplay(text, extraSecrets...)
	runes := []rune(sanitized)
	if len(runes) <= maxRunes {
		return sanitized
	}

	ellipsis := []rune("...")
	if len(ellipsis) > maxRunes {
		ellipsis = nil
	}
	cut := maxRunes - len(ellipsis)

	markerLen := len(redactedRunes)
	searchPos := 0
	for {
		found := findRunesFrom(runes, redactedRunes, searchPos)
		if found < 0 || found >= cut {
			break
		}
		if found < cut && cut < found+markerLen {
			cut = found
			break
		}
		searchPos = found + markerLen
	}

	if len(ellipsis) > 0 {
		for cut > 0 && runes[cut-1] == ' ' {
			cut--
		}
	}
	return string(runes[:cut]) + string(ellipsis)
}
