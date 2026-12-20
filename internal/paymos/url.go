package paymos

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	httpsSchemePrefix     = "https://"
	checkoutInvoicePrefix = "https://checkout.paymos.io/invoice/"
	payInvoicePrefix      = "https://pay.paymos.io/i/"
)

// ValidateAPIBaseURL strictly validates the Paymos Merchant API base URL.
//
// By default, only https://api.paymos.io (with optional single trailing '/') is
// accepted. Loopback HTTP origins (http://127.0.0.1:<port>, http://localhost:<port>,
// http://[::1]:<port>) are permitted ONLY when allowInsecureLoopback is explicitly true.
func ValidateAPIBaseURL(raw string, allowInsecureLoopback bool) (string, error) {
	if raw == "" || len(raw) > MaxURLLength {
		return "", errors.New("API base URL must be " + CanonicalAPIBaseURL)
	}
	if !isPrintableASCIIOnly(raw) || ContainsControlChar(raw) {
		return "", errors.New("API base URL must contain printable ASCII without whitespace or controls")
	}
	if strings.ContainsAny(raw, `\?#%@;{}|^<>"'`+"`") {
		return "", errors.New("API base URL must not contain userinfo, query strings, fragments, percent-escapes, or backslashes")
	}

	if len(raw) >= len(httpsSchemePrefix) && strings.EqualFold(raw[:len(httpsSchemePrefix)], httpsSchemePrefix) {
		rest := raw[len(httpsSchemePrefix):]
		authority := rest
		pathPart := ""
		if idx := strings.IndexByte(rest, '/'); idx != -1 {
			authority = rest[:idx]
			pathPart = rest[idx:]
		}
		if pathPart != "" && pathPart != "/" {
			return "", errors.New("API base URL must be a root origin without a path prefix")
		}
		if strings.ContainsAny(authority, ":[]") {
			return "", errors.New("API base URL must not specify an explicit port or IPv6 literal for api.paymos.io")
		}
		if strings.EqualFold(authority, "api.paymos.io") {
			return CanonicalAPIBaseURL, nil
		}
		return "", errors.New("API base URL must strictly match " + CanonicalAPIBaseURL)
	}

	if allowInsecureLoopback && len(raw) > len("http://") && strings.EqualFold(raw[:len("http://")], "http://") {
		trimmed := strings.TrimSuffix(raw, "/")
		hostPort := trimmed[len("http://"):]
		if strings.IndexByte(hostPort, '/') < 0 {
			var host, portStr string
			lowerHP := strings.ToLower(hostPort)
			switch {
			case strings.HasPrefix(lowerHP, "127.0.0.1:"):
				host = "127.0.0.1"
				portStr = hostPort[len("127.0.0.1:"):]
			case strings.HasPrefix(lowerHP, "localhost:"):
				host = "localhost"
				portStr = hostPort[len("localhost:"):]
			case strings.HasPrefix(lowerHP, "[::1]:"):
				host = "[::1]"
				portStr = hostPort[len("[::1]:"):]
			}
			if host != "" && isCanonicalPort(portStr) {
				parsed, err := url.Parse("http://" + host + ":" + portStr)
				if err == nil && parsed.Scheme == "http" && parsed.User == nil &&
					parsed.RawQuery == "" && parsed.Fragment == "" && (parsed.Path == "" || parsed.Path == "/") {
					return "http://" + host + ":" + portStr, nil
				}
			}
		}
	}

	return "", errors.New("untrusted API base URL rejected: Paymos Merchant API is locked to " + CanonicalAPIBaseURL)
}

func isCanonicalPort(portStr string) bool {
	if len(portStr) == 0 || len(portStr) > 5 || portStr[0] == '0' {
		return false
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return false
		}
	}
	p, err := strconv.Atoi(portStr)
	return err == nil && p >= 1 && p <= 65535
}

// ValidateRequestPath validates a Paymos API request path against empty interior
// segments ("//"), dot-segment traversal, encoded traversal, matrix parameters
// (';'), query ('?'), fragment ('#'), backslashes, control characters, non-ASCII
// bytes, and malformed or excessively nested (> 6 passes) percent-encoding.
func ValidateRequestPath(path string) (string, error) {
	if path == "" || len(path) > MaxURLLength || !strings.HasPrefix(path, "/") || strings.Contains(path, "//") {
		return "", errors.New("request path must start with '/' and must not contain empty interior segments")
	}
	for i := 0; i < len(path); i++ {
		b := path[i]
		if b <= 0x20 || b >= 0x7f {
			return "", errors.New("request path must contain printable ASCII without whitespace or control characters")
		}
		switch b {
		case '?', '#', '\\', ';', '"', '<', '>', '{', '}', '|', '^', '`', '\'':
			return "", errors.New("request path contains disallowed characters")
		}
	}
	if hasMalformedPercentEscape(path) {
		return "", errors.New("request path contains malformed percent-encoding")
	}

	// Validate full path across up to 6 percent-decoding passes.
	fullForms, ok := iterativelyDecodePercent(path, MaxPercentDecodePasses)
	if !ok {
		return "", errors.New("request path contains malformed or excessively nested percent-encoding")
	}
	for _, form := range fullForms {
		if strings.Contains(form, "//") {
			return "", errors.New("request path must not contain empty interior segments")
		}
		if strings.ContainsAny(form, `;?#\`) {
			return "", errors.New("request path must not contain encoded matrix parameters, queries, fragments, or backslashes")
		}
		if ContainsControlChar(form) {
			return "", errors.New("request path must not contain control characters")
		}
		for _, seg := range strings.Split(form, "/") {
			if seg == "." || seg == ".." {
				return "", errors.New("request path must not contain dot-segment traversal")
			}
		}
	}

	// Also validate each individual segment across up to 6 passes (catches %2f inside segments).
	segments := strings.Split(path, "/")
	for _, seg := range segments {
		forms, segOK := iterativelyDecodePercent(seg, MaxPercentDecodePasses)
		if !segOK {
			return "", errors.New("request path contains malformed or excessively nested percent-encoding")
		}
		for _, form := range forms {
			if form == "." || form == ".." {
				return "", errors.New("request path must not contain dot-segment traversal")
			}
			if strings.ContainsAny(form, `/\;?#`) {
				return "", errors.New("request path segment must not contain encoded separators, matrix params, queries, or fragments")
			}
			if ContainsControlChar(form) {
				return "", errors.New("request path segment must not contain control characters")
			}
		}
	}
	return path, nil
}

// DecodePercentFixedPoint returns the fully percent-decoded form of s after up
// to MaxPercentDecodePasses (6) passes, or false on malformed/over-nested encoding.
func DecodePercentFixedPoint(s string) ([]string, bool) {
	return iterativelyDecodePercent(s, MaxPercentDecodePasses)
}

// ValidateCheckoutURL strictly validates a Paymos Hosted Checkout URL against:
//   - https://checkout.paymos.io/invoice/{safeId}
//   - https://pay.paymos.io/i/{safeId}
func ValidateCheckoutURL(raw string) (string, error) {
	if raw == "" || len(raw) > MaxURLLength {
		return "", errors.New("checkout URL must not be empty")
	}
	if !isPrintableASCIIOnly(raw) || ContainsControlChar(raw) {
		return "", errors.New("checkout URL must contain printable ASCII without whitespace or control characters")
	}
	if strings.ContainsAny(raw, `\?#%@;{}|^<>"'`+"`") {
		return "", errors.New("checkout URL contains disallowed characters")
	}

	var host, id string
	switch {
	case strings.HasPrefix(raw, checkoutInvoicePrefix):
		host = CheckoutHost
		id = strings.TrimPrefix(raw, checkoutInvoicePrefix)
	case strings.HasPrefix(raw, payInvoicePrefix):
		host = ShortCheckoutHost
		id = strings.TrimPrefix(raw, payInvoicePrefix)
	default:
		return "", errors.New("checkout URL must match https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}")
	}

	if !isSafeResourceID(id) {
		return "", errors.New("checkout URL invoice ID must be 1..128 ASCII [A-Za-z0-9_-] characters without Paymos secret prefixes")
	}

	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host != host ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("checkout URL failed structural verification")
	}
	return raw, nil
}

// IsValidCheckoutURL reports whether raw is a valid Paymos Hosted Checkout URL.
func IsValidCheckoutURL(raw string) bool {
	_, err := ValidateCheckoutURL(raw)
	return err == nil
}

func isSafeResourceID(id string) bool {
	if len(id) < 1 || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return !ContainsAnchoredSecretPrefix(id) && RedactSecrets(id) == id
}

func hasMalformedPercentEscape(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			if i+2 >= len(s) || !isHexRune(rune(s[i+1])) || !isHexRune(rune(s[i+2])) {
				return true
			}
			i += 2
		}
	}
	return false
}

func percentDecodeOnce(s string) (string, bool) {
	if hasMalformedPercentEscape(s) {
		return "", false
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			hi := hexRuneVal(rune(s[i+1]))
			lo := hexRuneVal(rune(s[i+2]))
			out = append(out, byte((hi<<4)|lo))
			i += 2
		} else {
			out = append(out, s[i])
		}
	}
	if !utf8.Valid(out) {
		return "", false
	}
	return string(out), true
}

func iterativelyDecodePercent(s string, maxPasses int) ([]string, bool) {
	forms := make([]string, 0, maxPasses+1)
	forms = append(forms, s)
	cur := s
	for range maxPasses {
		next, ok := percentDecodeOnce(cur)
		if !ok {
			return nil, false
		}
		if next == cur {
			return forms, true
		}
		forms = append(forms, next)
		cur = next
	}
	finalCheck, ok := percentDecodeOnce(cur)
	if !ok || finalCheck != cur {
		return nil, false
	}
	return forms, true
}
