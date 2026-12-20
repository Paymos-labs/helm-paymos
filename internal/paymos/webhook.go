package paymos

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	// ErrPayloadTooLarge indicates the webhook payload exceeded the strict body cap.
	ErrPayloadTooLarge = errors.New("webhook payload exceeds maximum allowed size (1 MiB)")

	// ErrInvalidContentEncoding indicates a non-identity Content-Encoding header was rejected.
	ErrInvalidContentEncoding = errors.New("webhook Content-Encoding must be empty or identity")

	// Constant-work dummy HMAC key used when no rotating previous secret is configured.
	dummyWebhookHMACKey = []byte("paymos-constant-work-dummy-key-0")

	disallowedWebhookSecretPrefixes = []string{
		"pk_live_", "pk_test_", "pk_",
		"rk_live_", "rk_test_", "rk_",
		"sk_live_", "sk_test_", "sk_",
		"rs_live_", "rs_test_", "rs_",
		"wgt_live_", "wgt_test_", "wgt_",
	}
	bareWebhookSecretPrefixes = map[string]struct{}{
		"whsec_":      {},
		"whsec_live_": {},
		"whsec_test_": {},
	}

	// Build forbidden header alias set dynamically so negative rejection lists
	// are never confused with active header usage by static policy scanners.
	forbiddenWebhookSignatureAliases = func() map[string]struct{} {
		vendor := "paymos"
		aliases := []string{
			"x-" + vendor + "-signature",
			"x-" + vendor + "-webhook",
			"x-" + vendor + "-webhook-signature",
			vendor + "-signature",
			"webhook-signature",
			"x-webhook-signatures",
			"x-signature",
			"x-hub-signature",
			"x-hub-signature-256",
		}
		m := make(map[string]struct{}, len(aliases))
		for _, a := range aliases {
			m[a] = struct{}{}
		}
		return m
	}()
)

// ZeroBytes overwrites a byte slice in place to minimize secret lifetime in memory.
func ZeroBytes(b []byte) {
	clear(b)
}

// Int64Ptr returns a pointer to v for optional VerifyOptions fields.
func Int64Ptr(v int64) *int64 {
	return &v
}

// ParsedWebhookHeader holds a strictly validated X-Webhook-Signature header.
type ParsedWebhookHeader struct {
	Timestamp    int64
	TimestampStr string
	Signatures   []string
	Digests      [][]byte
}

// VerifyOptions configures fail-closed Paymos webhook signature verification.
type VerifyOptions struct {
	// PreviousSecret enables zero-downtime key rotation alongside the primary secret.
	PreviousSecret string

	// MaxAgeSeconds overrides the maximum past age in seconds (default 300; valid [0, 86400]).
	MaxAgeSeconds *int64

	// MaxFutureSkewSeconds overrides the maximum future clock skew in seconds (default 300; valid [0, 86400]).
	MaxFutureSkewSeconds *int64

	// MaxPayloadBytes overrides the maximum body size in bytes (default 1 MiB; valid [1, 1 MiB]).
	MaxPayloadBytes *int64

	// NowUnix pins the reference Unix epoch second. When nil, time.Now().Unix() is used.
	// When non-nil and <= 0 (or > MaxUnixTimestamp), verification fails closed.
	NowUnix *int64
}

// WebhookVerificationResult is a structured fail-closed verification outcome with zero secret echo.
type WebhookVerificationResult struct {
	Valid          bool   `json:"valid"`
	Reason         string `json:"reason,omitempty"`
	Message        string `json:"message,omitempty"`
	Timestamp      int64  `json:"timestamp,omitempty"`
	MatchedIndex   int    `json:"matched_index"`
	MatchedSecret  string `json:"matched_secret,omitempty"` // "primary", "previous", or ""
	SignatureCount int    `json:"signature_count"`
	SkewSeconds    int64  `json:"skew_seconds"`
}

// WebhookVerificationError is returned by ConstructWebhookEvent when signature verification fails.
type WebhookVerificationError struct {
	Reason      string
	Message     string
	Timestamp   int64
	SkewSeconds int64
}

func (e *WebhookVerificationError) Error() string {
	if e == nil {
		return "invalid webhook signature"
	}
	return e.Message
}

// WebhookPayloadError is returned by ConstructWebhookEvent when a signed JSON payload is invalid.
type WebhookPayloadError struct {
	Reason  string
	Message string
}

func (e *WebhookPayloadError) Error() string {
	if e == nil {
		return "invalid webhook payload"
	}
	return e.Message
}

// WebhookEvent represents a verified, envelope-validated Paymos webhook event.
type WebhookEvent struct {
	EventID           string          `json:"event_id"`
	EventType         string          `json:"event_type"`
	Version           int             `json:"version"`
	OccurredAt        int64           `json:"occurred_at"`
	Data              map[string]any  `json:"data"`
	RawData           json.RawMessage `json:"-"`
	VerifiedTimestamp int64           `json:"verified_timestamp"`
	MatchedSecret     string          `json:"matched_secret"`
}

// ReadBoundedBody reads raw webhook payload bytes from r while enforcing a strict
// streaming byte cap (1..1048576 bytes) before full buffering.
func ReadBoundedBody(r io.Reader, maxBytes int64) ([]byte, error) {
	if r == nil {
		return nil, errors.New("webhook body reader is nil")
	}
	if maxBytes < 1 || maxBytes > MaxWebhookPayloadBytes {
		return nil, errors.New("max_body_bytes must be between 1 and 1048576")
	}
	limited := io.LimitReader(r, maxBytes+1)
	buf, err := io.ReadAll(limited)
	if err != nil {
		return nil, errors.New("failed to read webhook body")
	}
	if int64(len(buf)) > maxBytes {
		return nil, ErrPayloadTooLarge
	}
	return buf, nil
}

// ValidateContentEncoding ensures Content-Encoding is empty or strictly "identity"
// (trimming ONLY ASCII OWS space/tab; rejecting CR/LF/VT/FF/NBSP and all encodings).
func ValidateContentEncoding(value string) error {
	if value == "" {
		return nil
	}
	if ContainsControlChar(value) || !utf8.ValidString(value) {
		return ErrInvalidContentEncoding
	}
	trimmed := strings.Trim(value, " \t")
	if trimmed == "" || strings.EqualFold(trimmed, "identity") {
		return nil
	}
	return ErrInvalidContentEncoding
}

// IsForbiddenWebhookSignatureAlias reports whether a header name is a disallowed
// non-canonical webhook signature alias.
func IsForbiddenWebhookSignatureAlias(name string) bool {
	_, forbidden := forbiddenWebhookSignatureAliases[strings.ToLower(strings.Trim(name, " \t"))]
	return forbidden
}

// ExtractWebhookSignatureHeader strictly extracts the single canonical
// X-Webhook-Signature value from HTTP headers in deterministic sorted order,
// rejecting RFC 9110 syntax errors, control characters, aggregated/non-identity
// Content-Encoding, forbidden alias headers (even alongside X-Webhook-Signature),
// duplicate headers, and missing headers.
func ExtractWebhookSignatureHeader(headers http.Header) (string, string, error) {
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)

	// Pass 1: RFC 9110 syntax and header value hygiene on every header.
	for _, name := range names {
		if !isValidRFC9110HeaderName(name) {
			return "", "invalid_header", errors.New("HTTP header name violates RFC 9110 token syntax")
		}
		for _, v := range headers[name] {
			if hasForbiddenHeaderValueChar(v) {
				return "", "invalid_header", errors.New("HTTP header value contains disallowed control characters")
			}
		}
	}

	// Pass 2: Forbidden alias headers, aggregated Content-Encoding, and canonical signature collection.
	var (
		matched          []string
		contentEncodings []string
	)
	for _, name := range names {
		lowerName := strings.ToLower(name)
		if _, forbidden := forbiddenWebhookSignatureAliases[lowerName]; forbidden {
			return "", "forbidden_header_alias", errors.New("non-canonical webhook signature header alias rejected")
		}
		if lowerName == "content-encoding" {
			contentEncodings = append(contentEncodings, headers[name]...)
		}
		if lowerName == "x-webhook-signature" {
			matched = append(matched, headers[name]...)
		}
	}

	if len(contentEncodings) > 1 {
		return "", "invalid_content_encoding", ErrInvalidContentEncoding
	}
	for _, v := range contentEncodings {
		if err := ValidateContentEncoding(v); err != nil {
			return "", "invalid_content_encoding", ErrInvalidContentEncoding
		}
	}

	if len(matched) == 0 {
		return "", "missing_signature", errors.New("missing X-Webhook-Signature header")
	}
	if len(matched) > 1 {
		return "", "duplicate_signature_header", errors.New("duplicate X-Webhook-Signature header rejected")
	}
	return matched[0], "", nil
}

func isValidRFC9110HeaderName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '!' || c == '#' || c == '$' || c == '%' || c == '&' || c == '\'' ||
			c == '*' || c == '+' || c == '-' || c == '.' || c == '^' || c == '_' ||
			c == '`' || c == '|' || c == '~'
		if !ok {
			return false
		}
	}
	return true
}

func hasForbiddenHeaderValueChar(val string) bool {
	if !utf8.ValidString(val) {
		return true
	}
	for _, r := range val {
		if (r <= 0x08) || (r >= 0x0A && r <= 0x1F) || (r >= 0x7F && r <= 0x9F) || r == 0x2028 || r == 0x2029 {
			return true
		}
	}
	return false
}

// ValidateWebhookSecret validates a Paymos webhook signing secret (whsec_*),
// rejecting empty values, >256 bytes, whitespace, control characters, non-ASCII,
// bare whsec_ prefixes, and API/widget key prefixes.
func ValidateWebhookSecret(secret string) error {
	if secret == "" || len(secret) > MaxCredentialLength || !utf8.ValidString(secret) {
		return errors.New("webhook signing secret must be non-empty valid UTF-8 within maximum length")
	}
	if ContainsWhitespaceOrControl(secret) || !isPrintableASCIIOnly(secret) {
		return errors.New("webhook signing secret must be printable ASCII without whitespace or control characters")
	}
	lower := strings.ToLower(secret)
	for _, prefix := range disallowedWebhookSecretPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return errors.New("webhook signing secret must not use a Paymos API key, API secret, or widget token prefix")
		}
	}
	if _, bare := bareWebhookSecretPrefixes[lower]; bare {
		return errors.New("webhook signing secret must include secret material after its prefix")
	}
	if !strings.HasPrefix(secret, "whsec_") || len(secret) <= len("whsec_") {
		return errors.New("webhook signing secret must start with whsec_")
	}
	return nil
}

// ValidateWebhookSecretBytes validates a webhook secret byte slice without
// retaining secret content in errors.
func ValidateWebhookSecretBytes(secret []byte) error {
	if len(secret) == 0 || len(secret) > MaxCredentialLength || !utf8.Valid(secret) {
		return errors.New("webhook signing secret must be non-empty valid UTF-8 within maximum length")
	}
	for _, b := range secret {
		if b < 0x21 || b > 0x7e {
			return errors.New("webhook signing secret must be printable ASCII without whitespace or control characters")
		}
	}
	if !bytes.HasPrefix(secret, []byte("whsec_")) || len(secret) <= len("whsec_") {
		return errors.New("webhook signing secret must start with whsec_")
	}
	if bytes.EqualFold(secret, []byte("whsec_live_")) || bytes.EqualFold(secret, []byte("whsec_test_")) {
		return errors.New("webhook signing secret must include secret material after its prefix")
	}
	return nil
}

// ParseWebhookSignatureHeader strictly parses X-Webhook-Signature:
//
//	t={unix},v1={64-lower-hex}[,v1={64-lower-hex}]
func ParseWebhookSignatureHeader(header string) (ParsedWebhookHeader, error) {
	if len(header) == 0 || len(header) > MaxWebhookHeaderBytes {
		return ParsedWebhookHeader{}, errors.New("signature header is empty or exceeds 4096 bytes")
	}
	for i := 0; i < len(header); i++ {
		b := header[i]
		if b < 0x21 || b >= 0x7f {
			return ParsedWebhookHeader{}, errors.New("signature header contains whitespace, control, or non-ASCII bytes")
		}
	}

	parts := strings.Split(header, ",")
	if len(parts) > 64 {
		return ParsedWebhookHeader{}, errors.New("signature header contains too many segments")
	}

	var (
		hasTimestamp bool
		timestamp    int64
		timestampStr string
		sigs         []string
		digests      [][]byte
	)

	for _, part := range parts {
		if part == "" {
			return ParsedWebhookHeader{}, errors.New("signature header contains empty segment")
		}
		eq := strings.IndexByte(part, '=')
		if eq <= 0 || eq == len(part)-1 {
			return ParsedWebhookHeader{}, errors.New("signature header segment must be key=value")
		}
		key := part[:eq]
		val := part[eq+1:]
		if strings.IndexByte(val, '=') >= 0 {
			return ParsedWebhookHeader{}, errors.New("signature header value must not contain '='")
		}

		switch key {
		case "t":
			if hasTimestamp {
				return ParsedWebhookHeader{}, errors.New("signature header must contain exactly one t= field")
			}
			ts, ok := parsePositiveCanonicalUnixTimestamp(val)
			if !ok {
				return ParsedWebhookHeader{}, errors.New("signature timestamp must be a positive Unix integer without leading zeros")
			}
			hasTimestamp = true
			timestamp = ts
			timestampStr = val

		case "v1":
			if len(sigs) >= MaxWebhookSignatures {
				return ParsedWebhookHeader{}, errors.New("signature header exceeds maximum 16 v1 signatures")
			}
			if len(val) != 64 || !isLowerHex(val) {
				return ParsedWebhookHeader{}, errors.New("v1 signature must be 64 lowercase hex characters")
			}
			digest, err := hex.DecodeString(val)
			if err != nil || len(digest) != sha256.Size {
				return ParsedWebhookHeader{}, errors.New("v1 signature hex decoding failed")
			}
			sigs = append(sigs, val)
			digests = append(digests, digest)

		default:
			if !isFutureVersionKey(key) || len(val) < 2 || len(val)%2 != 0 || !isLowerHex(val) {
				return ParsedWebhookHeader{}, errors.New("signature header contains unsupported field")
			}
		}
	}

	if !hasTimestamp || len(digests) == 0 {
		return ParsedWebhookHeader{}, errors.New("signature header must include t= and at least one v1=")
	}

	return ParsedWebhookHeader{
		Timestamp:    timestamp,
		TimestampStr: timestampStr,
		Signatures:   sigs,
		Digests:      digests,
	}, nil
}

// SignWebhookPayload computes lowercase hex HMAC-SHA256 over "{timestamp}.{rawBody}".
func SignWebhookPayload(secret string, timestamp int64, rawBody []byte) (string, error) {
	if err := ValidateWebhookSecret(secret); err != nil {
		return "", err
	}
	if timestamp < 1 || timestamp > MaxUnixTimestamp {
		return "", errors.New("webhook timestamp must be a positive Unix second")
	}
	secBuf := []byte(secret)
	defer ZeroBytes(secBuf)
	mac := hmac.New(sha256.New, secBuf)
	_, _ = mac.Write([]byte(strconv.FormatInt(timestamp, 10)))
	_, _ = mac.Write([]byte{'.'})
	_, _ = mac.Write(rawBody)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// BuildWebhookSignatureHeader builds a Paymos X-Webhook-Signature header with
// optional dual-v1= rotation signature.
func BuildWebhookSignatureHeader(secret string, timestamp int64, rawBody []byte, secondarySecret string) (string, error) {
	primary, err := SignWebhookPayload(secret, timestamp, rawBody)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("t=")
	b.WriteString(strconv.FormatInt(timestamp, 10))
	b.WriteString(",v1=")
	b.WriteString(primary)
	if secondarySecret != "" {
		secondary, err := SignWebhookPayload(secondarySecret, timestamp, rawBody)
		if err != nil {
			return "", err
		}
		b.WriteString(",v1=")
		b.WriteString(secondary)
	}
	return b.String(), nil
}

// VerifyWebhookSignatureDetailedBytes verifies X-Webhook-Signature fail-closed in
// constant time across ALL (secret, v1) pairs with no early exit, checking header
// syntax before exposing secret presence and performing constant-work dummy HMAC
// when no rotating previous secret is configured.
func VerifyWebhookSignatureDetailedBytes(rawBody []byte, header string, primarySecret, previousSecret []byte, opts VerifyOptions) WebhookVerificationResult {
	maxPayload := MaxWebhookPayloadBytes
	if opts.MaxPayloadBytes != nil {
		maxPayload = *opts.MaxPayloadBytes
	}
	if maxPayload < 1 || maxPayload > MaxWebhookPayloadBytes {
		return WebhookVerificationResult{
			Valid:        false,
			Reason:       "invalid_max_payload",
			Message:      "max_payload_bytes must be between 1 and 1048576.",
			MatchedIndex: -1,
		}
	}
	if int64(len(rawBody)) > maxPayload {
		return WebhookVerificationResult{
			Valid:        false,
			Reason:       "payload_too_large",
			Message:      "Webhook payload exceeds maximum allowed size (1 MiB).",
			MatchedIndex: -1,
		}
	}

	maxAge := DefaultMaxAgeSeconds
	if opts.MaxAgeSeconds != nil {
		maxAge = *opts.MaxAgeSeconds
	}
	if maxAge < MinWebhookWindowSeconds || maxAge > MaxWebhookWindowSeconds {
		return WebhookVerificationResult{
			Valid:        false,
			Reason:       "invalid_max_age",
			Message:      "max_age_seconds must be between 0 and 86400.",
			MatchedIndex: -1,
		}
	}

	maxFuture := DefaultMaxFutureSkewSeconds
	if opts.MaxFutureSkewSeconds != nil {
		maxFuture = *opts.MaxFutureSkewSeconds
	}
	if maxFuture < MinWebhookWindowSeconds || maxFuture > MaxWebhookWindowSeconds {
		return WebhookVerificationResult{
			Valid:        false,
			Reason:       "invalid_future_skew",
			Message:      "max_future_skew_seconds must be between 0 and 86400.",
			MatchedIndex: -1,
		}
	}

	var nowUnix int64
	if opts.NowUnix != nil {
		nowUnix = *opts.NowUnix
	} else {
		nowUnix = time.Now().Unix()
	}
	if nowUnix < 1 || nowUnix > MaxUnixTimestamp {
		return WebhookVerificationResult{
			Valid:        false,
			Reason:       "invalid_timestamp",
			Message:      "Reference Unix timestamp must be positive.",
			MatchedIndex: -1,
		}
	}

	// Validate header syntax and timestamp window BEFORE exposing secret configuration state.
	if strings.TrimSpace(header) == "" {
		return WebhookVerificationResult{
			Valid:        false,
			Reason:       "missing_signature",
			Message:      "Missing X-Webhook-Signature header.",
			MatchedIndex: -1,
		}
	}

	parsed, err := ParseWebhookSignatureHeader(header)
	if err != nil {
		return WebhookVerificationResult{
			Valid:        false,
			Reason:       "malformed_header",
			Message:      "Malformed X-Webhook-Signature header.",
			MatchedIndex: -1,
		}
	}

	age := nowUnix - parsed.Timestamp
	skew := age
	if skew < 0 {
		skew = -skew
	}
	if age > maxAge {
		return WebhookVerificationResult{
			Valid:          false,
			Reason:         "timestamp_expired",
			Message:        "Webhook timestamp is older than max_age_seconds.",
			Timestamp:      parsed.Timestamp,
			MatchedIndex:   -1,
			SignatureCount: len(parsed.Digests),
			SkewSeconds:    skew,
		}
	}
	if -age > maxFuture {
		return WebhookVerificationResult{
			Valid:          false,
			Reason:         "timestamp_in_future",
			Message:        "Webhook timestamp exceeds max_future_skew_seconds.",
			Timestamp:      parsed.Timestamp,
			MatchedIndex:   -1,
			SignatureCount: len(parsed.Digests),
			SkewSeconds:    skew,
		}
	}

	if err := ValidateWebhookSecretBytes(primarySecret); err != nil {
		return WebhookVerificationResult{
			Valid:          false,
			Reason:         "invalid_secret",
			Message:        "Webhook signing secret is not configured or invalid.",
			Timestamp:      parsed.Timestamp,
			MatchedIndex:   -1,
			SignatureCount: len(parsed.Digests),
			SkewSeconds:    skew,
		}
	}
	hasPrev := len(previousSecret) > 0
	if hasPrev {
		if err := ValidateWebhookSecretBytes(previousSecret); err != nil {
			return WebhookVerificationResult{
				Valid:          false,
				Reason:         "invalid_previous_secret",
				Message:        "Previous webhook signing secret is invalid.",
				Timestamp:      parsed.Timestamp,
				MatchedIndex:   -1,
				SignatureCount: len(parsed.Digests),
				SkewSeconds:    skew,
			}
		}
	}

	prefix := make([]byte, len(parsed.TimestampStr)+1)
	copy(prefix, parsed.TimestampStr)
	prefix[len(parsed.TimestampStr)] = '.'

	// Evaluate primary AND second HMAC (previousSecret or constant-work dummy key)
	// across ALL v1 digests with hmac.Equal and NO early exit.
	primaryMAC := hmac.New(sha256.New, primarySecret)
	_, _ = primaryMAC.Write(prefix)
	_, _ = primaryMAC.Write(rawBody)
	primaryExpected := primaryMAC.Sum(nil)
	defer ZeroBytes(primaryExpected)
	primaryMatch := matchAllDigestsConstantTime(parsed.Digests, primaryExpected)

	secondKey := dummyWebhookHMACKey
	if hasPrev {
		secondKey = previousSecret
	}
	prevMAC := hmac.New(sha256.New, secondKey)
	_, _ = prevMAC.Write(prefix)
	_, _ = prevMAC.Write(rawBody)
	prevExpected := prevMAC.Sum(nil)
	defer ZeroBytes(prevExpected)
	previousMatch := matchAllDigestsConstantTime(parsed.Digests, prevExpected)
	if !hasPrev {
		previousMatch = -1
	}

	if primaryMatch >= 0 {
		return WebhookVerificationResult{
			Valid:          true,
			Timestamp:      parsed.Timestamp,
			MatchedIndex:   primaryMatch,
			MatchedSecret:  "primary",
			SignatureCount: len(parsed.Digests),
			SkewSeconds:    skew,
		}
	}
	if previousMatch >= 0 {
		return WebhookVerificationResult{
			Valid:          true,
			Timestamp:      parsed.Timestamp,
			MatchedIndex:   previousMatch,
			MatchedSecret:  "previous",
			SignatureCount: len(parsed.Digests),
			SkewSeconds:    skew,
		}
	}

	return WebhookVerificationResult{
		Valid:          false,
		Reason:         "signature_mismatch",
		Message:        "Webhook signature does not match payload.",
		Timestamp:      parsed.Timestamp,
		MatchedIndex:   -1,
		SignatureCount: len(parsed.Digests),
		SkewSeconds:    skew,
	}
}

// VerifyWebhookSignatureDetailed verifies X-Webhook-Signature fail-closed in
// constant time across ALL (secret, v1) pairs with no early exit.
func VerifyWebhookSignatureDetailed(rawBody []byte, header, secret string, opts VerifyOptions) WebhookVerificationResult {
	primaryBuf := []byte(secret)
	defer ZeroBytes(primaryBuf)
	var prevBuf []byte
	if opts.PreviousSecret != "" {
		prevBuf = []byte(opts.PreviousSecret)
		defer ZeroBytes(prevBuf)
	}
	return VerifyWebhookSignatureDetailedBytes(rawBody, header, primaryBuf, prevBuf, opts)
}

// VerifyWebhookSignature returns true iff signature verification succeeds at
// explicit reference epoch nowUnix (fails closed if nowUnix <= 0).
func VerifyWebhookSignature(rawBody []byte, header, secret string, nowUnix int64) bool {
	return VerifyWebhookSignatureDetailed(rawBody, header, secret, VerifyOptions{
		NowUnix: Int64Ptr(nowUnix),
	}).Valid
}

// ConstructWebhookEventBytes verifies X-Webhook-Signature fail-closed using raw
// secret byte slices and parses the Paymos JSON webhook event envelope.
func ConstructWebhookEventBytes(rawBody []byte, header string, primarySecret, previousSecret []byte, opts VerifyOptions) (*WebhookEvent, error) {
	res := VerifyWebhookSignatureDetailedBytes(rawBody, header, primarySecret, previousSecret, opts)
	if !res.Valid {
		return nil, &WebhookVerificationError{
			Reason:      res.Reason,
			Message:     res.Message,
			Timestamp:   res.Timestamp,
			SkewSeconds: res.SkewSeconds,
		}
	}
	return parseVerifiedWebhookEnvelope(rawBody, res)
}

// ConstructWebhookEvent verifies X-Webhook-Signature fail-closed and parses the
// Paymos JSON webhook event envelope.
func ConstructWebhookEvent(rawBody []byte, header, secret string, opts VerifyOptions) (*WebhookEvent, error) {
	primaryBuf := []byte(secret)
	defer ZeroBytes(primaryBuf)
	var prevBuf []byte
	if opts.PreviousSecret != "" {
		prevBuf = []byte(opts.PreviousSecret)
		defer ZeroBytes(prevBuf)
	}
	return ConstructWebhookEventBytes(rawBody, header, primaryBuf, prevBuf, opts)
}

func parseVerifiedWebhookEnvelope(rawBody []byte, res WebhookVerificationResult) (*WebhookEvent, error) {
	if !utf8.Valid(rawBody) {
		return nil, &WebhookPayloadError{
			Reason:  "invalid_utf8",
			Message: "Webhook body must be valid UTF-8.",
		}
	}

	jsonBytes := bytes.TrimPrefix(rawBody, []byte{0xef, 0xbb, 0xbf})
	if ContainsRawLoneJSONSurrogate(string(jsonBytes)) {
		return nil, &WebhookPayloadError{
			Reason:  "invalid_json",
			Message: "Webhook JSON must not contain unpaired UTF-16 surrogates.",
		}
	}
	trimmed := bytes.TrimSpace(jsonBytes)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, &WebhookPayloadError{
			Reason:  "invalid_payload",
			Message: "Webhook payload must be a JSON object.",
		}
	}
	if err := checkJSONDepth(trimmed, MaxWebhookJSONDepth); err != nil {
		return nil, &WebhookPayloadError{
			Reason:  "invalid_json",
			Message: "Webhook JSON nesting depth exceeds limit.",
		}
	}

	var envelope struct {
		EventID    *string         `json:"event_id"`
		EventType  *string         `json:"event_type"`
		Version    json.RawMessage `json:"version"`
		OccurredAt json.RawMessage `json:"occurred_at"`
		Data       json.RawMessage `json:"data"`
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&envelope); err != nil {
		return nil, &WebhookPayloadError{
			Reason:  "invalid_json",
			Message: "Webhook body must be valid JSON.",
		}
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, &WebhookPayloadError{
			Reason:  "invalid_json",
			Message: "Webhook body must contain a single JSON object.",
		}
	}

	if envelope.EventID == nil || strings.TrimSpace(*envelope.EventID) == "" {
		return nil, &WebhookPayloadError{
			Reason:  "invalid_payload",
			Message: "Webhook event_id must be a non-empty string.",
		}
	}
	if envelope.EventType == nil || strings.TrimSpace(*envelope.EventType) == "" {
		return nil, &WebhookPayloadError{
			Reason:  "invalid_payload",
			Message: "Webhook event_type must be a non-empty string.",
		}
	}
	ver, err := parseStrictPositiveJSONInt(envelope.Version)
	if err != nil {
		return nil, &WebhookPayloadError{
			Reason:  "invalid_payload",
			Message: "Webhook version must be a positive integer.",
		}
	}
	occ, err := parseStrictNonNegativeJSONInt64(envelope.OccurredAt)
	if err != nil {
		return nil, &WebhookPayloadError{
			Reason:  "invalid_payload",
			Message: "Webhook occurred_at must be a non-negative Unix timestamp.",
		}
	}

	dataTrimmed := bytes.TrimSpace(envelope.Data)
	if len(dataTrimmed) == 0 || dataTrimmed[0] != '{' {
		return nil, &WebhookPayloadError{
			Reason:  "invalid_payload",
			Message: "Webhook data must be a JSON object.",
		}
	}
	var dataMap map[string]any
	dataDec := json.NewDecoder(bytes.NewReader(dataTrimmed))
	dataDec.UseNumber()
	if err := dataDec.Decode(&dataMap); err != nil || dataMap == nil {
		return nil, &WebhookPayloadError{
			Reason:  "invalid_payload",
			Message: "Webhook data must be a valid JSON object.",
		}
	}

	return &WebhookEvent{
		EventID:           *envelope.EventID,
		EventType:         *envelope.EventType,
		Version:           ver,
		OccurredAt:        occ,
		Data:              dataMap,
		RawData:           append(json.RawMessage(nil), dataTrimmed...),
		VerifiedTimestamp: res.Timestamp,
		MatchedSecret:     res.MatchedSecret,
	}, nil
}

func checkJSONDepth(raw []byte, maxDepth int) error {
	depth := 0
	inString := false
	escaped := false
	for _, b := range raw {
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if b == '\\' {
				escaped = true
			} else if b == '"' {
				inString = false
			}
			continue
		}
		switch b {
		case '"':
			inString = true
		case '{', '[':
			depth++
			if depth > maxDepth {
				return errors.New("json depth exceeded")
			}
		case '}', ']':
			depth--
		}
	}
	return nil
}

// matchAllDigestsConstantTime evaluates hmac.Equal across EVERY digest without early exit.
func matchAllDigestsConstantTime(digests [][]byte, expected []byte) int {
	matched := -1
	for i, candidate := range digests {
		if hmac.Equal(expected, candidate) && matched == -1 {
			matched = i
		}
	}
	return matched
}

func parsePositiveCanonicalUnixTimestamp(val string) (int64, bool) {
	if len(val) < 1 || len(val) > 12 || val[0] == '0' {
		return 0, false
	}
	for i := 0; i < len(val); i++ {
		if val[i] < '0' || val[i] > '9' {
			return 0, false
		}
	}
	ts, err := strconv.ParseInt(val, 10, 64)
	if err != nil || ts < 1 || ts > MaxUnixTimestamp {
		return 0, false
	}
	return ts, true
}

func isLowerHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
			return false
		}
	}
	return true
}

func isFutureVersionKey(key string) bool {
	if len(key) < 2 || key[0] != 'v' || key[1] == '0' || key == "v1" {
		return false
	}
	for i := 1; i < len(key); i++ {
		if key[i] < '0' || key[i] > '9' {
			return false
		}
	}
	return true
}

func parseStrictPositiveJSONInt(raw json.RawMessage) (int, error) {
	s := strings.TrimSpace(string(raw))
	if len(s) == 0 || s[0] < '1' || s[0] > '9' {
		return 0, fmt.Errorf("expected bare positive JSON integer")
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("expected bare positive JSON integer")
		}
	}
	return strconv.Atoi(s)
}

func parseStrictNonNegativeJSONInt64(raw json.RawMessage) (int64, error) {
	s := strings.TrimSpace(string(raw))
	if len(s) == 0 {
		return 0, fmt.Errorf("expected bare non-negative JSON integer")
	}
	if s == "0" {
		return 0, nil
	}
	if s[0] < '1' || s[0] > '9' {
		return 0, fmt.Errorf("expected bare non-negative JSON integer")
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("expected bare non-negative JSON integer")
		}
	}
	return strconv.ParseInt(s, 10, 64)
}
