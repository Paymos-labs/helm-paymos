package paymos

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

type keyRole string
type keyEnv string

const (
	keyRolePayment keyRole = "payment"
	keyRolePayout  keyRole = "payout"

	keyEnvLive keyEnv = "live"
	keyEnvTest keyEnv = "test"
)

// SignedRequest holds canonical Paymos Merchant API HMAC-SHA256 authentication output.
type SignedRequest struct {
	Timestamp     string
	BodySHA256    string
	StringToSign  string
	Signature     string
	Authorization string
	Headers       map[string]string
}

// String returns a redacted representation safe for logging.
func (s SignedRequest) String() string {
	return fmt.Sprintf(
		"SignedRequest{Timestamp:%q BodySHA256:%q Signature:\"[REDACTED]\" Authorization:\"HMAC-SHA256 [REDACTED]\"}",
		s.Timestamp,
		s.BodySHA256,
	)
}

// GoString returns a redacted representation safe for %#v formatting.
func (s SignedRequest) GoString() string {
	return s.String()
}

// SHA256Hex returns lowercase hex SHA-256 of exact body bytes, or "" when body is empty.
// The Paymos wire contract NEVER hashes an empty body to e3b0c442...
func SHA256Hex(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func classifyAPIKey(apiKey string) (keyRole, keyEnv, error) {
	if apiKey == "" || len(apiKey) > MaxCredentialLength {
		return "", "", errors.New("api key must be non-empty and within maximum length")
	}
	for i := 0; i < len(apiKey); i++ {
		b := apiKey[i]
		if b <= 0x20 || b >= 0x7f || b == ':' {
			return "", "", errors.New("api key must be printable ASCII without whitespace, colons, or control characters")
		}
	}
	switch {
	case strings.HasPrefix(apiKey, "pk_live_") && len(apiKey) > len("pk_live_"):
		return keyRolePayment, keyEnvLive, nil
	case strings.HasPrefix(apiKey, "pk_test_") && len(apiKey) > len("pk_test_"):
		return keyRolePayment, keyEnvTest, nil
	case strings.HasPrefix(apiKey, "rk_live_") && len(apiKey) > len("rk_live_"):
		return keyRolePayout, keyEnvLive, nil
	case strings.HasPrefix(apiKey, "rk_test_") && len(apiKey) > len("rk_test_"):
		return keyRolePayout, keyEnvTest, nil
	default:
		return "", "", errors.New("api key must use a strict lowercase prefix: pk_live_, pk_test_, rk_live_, or rk_test_")
	}
}

func classifyAPISecret(apiSecret string) (keyRole, keyEnv, error) {
	if apiSecret == "" || len(apiSecret) > MaxCredentialLength || !utf8.ValidString(apiSecret) {
		return "", "", errors.New("api secret must be non-empty valid UTF-8 within maximum length")
	}
	if ContainsWhitespaceOrControl(apiSecret) || !isPrintableASCIIOnly(apiSecret) {
		return "", "", errors.New("api secret must be printable ASCII without whitespace or control characters")
	}
	switch {
	case strings.HasPrefix(apiSecret, "sk_live_") && len(apiSecret) > len("sk_live_"):
		return keyRolePayment, keyEnvLive, nil
	case strings.HasPrefix(apiSecret, "sk_test_") && len(apiSecret) > len("sk_test_"):
		return keyRolePayment, keyEnvTest, nil
	case strings.HasPrefix(apiSecret, "rs_live_") && len(apiSecret) > len("rs_live_"):
		return keyRolePayout, keyEnvLive, nil
	case strings.HasPrefix(apiSecret, "rs_test_") && len(apiSecret) > len("rs_test_"):
		return keyRolePayout, keyEnvTest, nil
	default:
		return "", "", errors.New("api secret must use a strict lowercase prefix: sk_live_, sk_test_, rs_live_, or rs_test_")
	}
}

// ValidateAPIKey validates a Paymos API key format (pk_live_*, pk_test_*, rk_live_*, rk_test_*).
func ValidateAPIKey(apiKey string) error {
	_, _, err := classifyAPIKey(apiKey)
	return err
}

// ValidateAPISecret validates a Paymos API signing secret (sk_live_*, sk_test_*, rs_live_*, rs_test_*).
func ValidateAPISecret(apiSecret string) error {
	_, _, err := classifyAPISecret(apiSecret)
	return err
}

// validateSignedRoute enforces Paymos route, role, and environment boundaries
// across all 6-pass percent-decoded path forms.
func validateSignedRoute(path string, role keyRole, env keyEnv) error {
	forms, ok := DecodePercentFixedPoint(path)
	if !ok || len(forms) == 0 {
		return errors.New("request path failed percent-decoding validation")
	}
	for _, form := range forms {
		lower := strings.ToLower(form)
		if lower == "/v1/time" || strings.HasPrefix(lower, "/v1/time/") {
			return errors.New("GET /v1/time is an unsigned system time route and must not be signed")
		}
		if lower == "/v1/sandbox" || strings.HasPrefix(lower, "/v1/sandbox/") {
			if env != keyEnvTest {
				return errors.New("sandbox routes require test credentials (pk_test_* / rk_test_*)")
			}
		}
	}

	decoded := strings.ToLower(forms[len(forms)-1])
	switch {
	case hasRoutePrefix(decoded, "/v1/balances"),
		hasRoutePrefix(decoded, "/v1/withdrawals"),
		hasRoutePrefix(decoded, "/v1/sandbox/balances"),
		hasRoutePrefix(decoded, "/v1/sandbox/withdrawals"):
		if role != keyRolePayout {
			return errors.New("balances and withdrawals routes require a payout key (rk_live_* / rk_test_*)")
		}
		return nil

	case hasRoutePrefix(decoded, "/v1/invoices"),
		hasRoutePrefix(decoded, "/v1/refunds"),
		hasRoutePrefix(decoded, "/v1/payment-channels"),
		hasRoutePrefix(decoded, "/v1/payment-channel-deposits"),
		hasRoutePrefix(decoded, "/v1/sandbox/invoices"),
		hasRoutePrefix(decoded, "/v1/sandbox/refunds"),
		hasRoutePrefix(decoded, "/v1/sandbox/payment-channels"):
		if role != keyRolePayment {
			return errors.New("invoices, refunds, and payment-channel routes require a payment key (pk_live_* / pk_test_*)")
		}
		return nil

	default:
		return errors.New("unsupported Paymos Merchant API route for HMAC signing")
	}
}

func hasRoutePrefix(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// RFC3986Escape percent-encodes a UTF-8 string keeping only unreserved RFC 3986
// characters (A-Z, a-z, 0-9, '-', '_', '.', '~') literal and using uppercase hex.
func RFC3986Escape(s string) string {
	return rfc3986EncodeBytes([]byte(s), true)
}

func rfc3986EncodeBytes(raw []byte, upper bool) string {
	const upperHex = "0123456789ABCDEF"
	const lowerHex = "0123456789abcdef"
	digits := lowerHex
	if upper {
		digits = upperHex
	}
	var b strings.Builder
	b.Grow(len(raw))
	for _, c := range raw {
		if (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(digits[c>>4])
			b.WriteByte(digits[c&0x0f])
		}
	}
	return b.String()
}

// CanonicalQuery encodes url.Values per the Paymos HMAC wire contract:
// RFC 3986 percent-encoding, sorted encoded keys, sorted encoded repeated values,
// with a leading "?" when non-empty and "" when empty.
func CanonicalQuery(params url.Values) (string, error) {
	if len(params) == 0 {
		return "", nil
	}
	type pair struct {
		k string
		v string
	}
	var pairs []pair
	for k, vals := range params {
		if k == "" || !utf8.ValidString(k) || ContainsControlChar(k) {
			return "", errors.New("query key must be non-empty valid UTF-8 without control characters")
		}
		if len(vals) == 0 {
			return "", errors.New("query parameter value list must not be empty")
		}
		ek := RFC3986Escape(k)
		for _, v := range vals {
			if v == "" || !utf8.ValidString(v) || ContainsControlChar(v) {
				return "", errors.New("query value must be non-empty valid UTF-8 without control characters")
			}
			pairs = append(pairs, pair{k: ek, v: RFC3986Escape(v)})
		}
	}
	if len(pairs) == 0 {
		return "", nil
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	var b strings.Builder
	b.WriteByte('?')
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.k)
		b.WriteByte('=')
		b.WriteString(p.v)
	}
	return b.String(), nil
}

// CanonicalQueryString validates and canonicalizes a raw query string (with or
// without leading "?") using RFC 3986 encode-before-sort semantics.
func CanonicalQueryString(raw string) (string, error) {
	if raw == "" || raw == "?" {
		return "", nil
	}
	if !isPrintableASCIIOnly(raw) || strings.Contains(raw, "#") {
		return "", errors.New("query string must be printable ASCII without whitespace, controls, or '#'")
	}
	trimmed := strings.TrimPrefix(raw, "?")
	if trimmed == "" {
		return "", nil
	}
	if strings.Contains(trimmed, "?") {
		return "", errors.New("query string must not contain multiple '?' characters")
	}

	params := make(url.Values)
	for _, seg := range strings.Split(trimmed, "&") {
		eq := strings.IndexByte(seg, '=')
		if eq <= 0 || eq == len(seg)-1 {
			return "", errors.New("each query parameter must be formatted as non-empty key=value")
		}
		decK, ok := percentDecodeOnce(seg[:eq])
		if !ok || decK == "" || ContainsControlChar(decK) {
			return "", errors.New("query parameter key has invalid percent-encoding or control characters")
		}
		decV, ok := percentDecodeOnce(seg[eq+1:])
		if !ok || decV == "" || ContainsControlChar(decV) {
			return "", errors.New("query parameter value has invalid percent-encoding or control characters")
		}
		params.Add(decK, decV)
	}
	return CanonicalQuery(params)
}

// StringToSign builds the canonical Paymos Merchant API string-to-sign:
//
//	{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query_with_optional_leading_question_mark}\n{body_hash}
func StringToSign(timestamp int64, method, path, query string, body []byte) (string, error) {
	if timestamp < 1 || timestamp > MaxUnixTimestamp {
		return "", errors.New("timestamp must be a positive Unix epoch second")
	}
	if !isAlphaASCIIString(method) {
		return "", errors.New("HTTP method must be a non-empty ASCII alphabetic token")
	}
	cleanPath, err := ValidateRequestPath(path)
	if err != nil {
		return "", err
	}
	normQuery, err := CanonicalQueryString(query)
	if err != nil {
		return "", err
	}
	tsStr := strconv.FormatInt(timestamp, 10)
	bodyHash := SHA256Hex(body)
	return tsStr + "\n" + strings.ToUpper(method) + "\n" + cleanPath + "\n" + normQuery + "\n" + bodyHash, nil
}

// SignRequest computes canonical Paymos Merchant API HMAC-SHA256 authentication headers
// while enforcing credential pair role/environment matching (pk_live_<->sk_live_,
// pk_test_<->sk_test_, rk_live_<->rs_live_, rk_test_<->rs_test_) and route boundaries.
func SignRequest(apiKey, apiSecret string, timestamp int64, method, path, query string, body []byte) (SignedRequest, error) {
	kRole, kEnv, err := classifyAPIKey(apiKey)
	if err != nil {
		return SignedRequest{}, err
	}
	sRole, sEnv, err := classifyAPISecret(apiSecret)
	if err != nil {
		return SignedRequest{}, err
	}
	if kRole != sRole || kEnv != sEnv {
		return SignedRequest{}, errors.New("API key and API secret role and environment prefixes must match (pk_live_<->sk_live_, pk_test_<->sk_test_, rk_live_<->rs_live_, rk_test_<->rs_test_)")
	}
	cleanPath, err := ValidateRequestPath(path)
	if err != nil {
		return SignedRequest{}, err
	}
	if err := validateSignedRoute(cleanPath, kRole, kEnv); err != nil {
		return SignedRequest{}, err
	}
	canonical, err := StringToSign(timestamp, method, cleanPath, query, body)
	if err != nil {
		return SignedRequest{}, err
	}
	tsStr := strconv.FormatInt(timestamp, 10)
	bodyHash := SHA256Hex(body)

	secretBytes := []byte(apiSecret)
	defer ZeroBytes(secretBytes)
	mac := hmac.New(sha256.New, secretBytes)
	_, _ = mac.Write([]byte(canonical))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	auth := AuthorizationScheme + " " + apiKey + ":" + sig

	return SignedRequest{
		Timestamp:     tsStr,
		BodySHA256:    bodyHash,
		StringToSign:  canonical,
		Signature:     sig,
		Authorization: auth,
		Headers: map[string]string{
			"Authorization":        auth,
			RequestTimestampHeader: tsStr,
		},
	}, nil
}

func isAlphaASCIIString(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
			return false
		}
	}
	return true
}
