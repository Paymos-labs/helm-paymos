package paymos_test

import (
	"bytes"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/Paymos-labs/helm-paymos/internal/paymos"
)

func TestReadBoundedBodyAndContentEncoding(t *testing.T) {
	exact := bytes.Repeat([]byte("a"), int(paymos.MaxWebhookPayloadBytes))
	got, err := paymos.ReadBoundedBody(bytes.NewReader(exact), paymos.MaxWebhookPayloadBytes)
	if err != nil || len(got) != int(paymos.MaxWebhookPayloadBytes) {
		t.Fatalf("exact 1 MiB body must succeed: len=%d err=%v", len(got), err)
	}

	over := bytes.Repeat([]byte("b"), int(paymos.MaxWebhookPayloadBytes)+1)
	if _, err := paymos.ReadBoundedBody(bytes.NewReader(over), paymos.MaxWebhookPayloadBytes); !errors.Is(err, paymos.ErrPayloadTooLarge) {
		t.Fatalf("1 MiB + 1 byte body must fail with ErrPayloadTooLarge, got %v", err)
	}

	for _, okEnc := range []string{"", "identity", "IDENTITY", " identity "} {
		if err := paymos.ValidateContentEncoding(okEnc); err != nil {
			t.Fatalf("expected Content-Encoding %q to pass, got %v", okEnc, err)
		}
	}
	for _, badEnc := range []string{"gzip", "br", "deflate", "zstd", "identity, gzip", "gzip\r\n"} {
		if err := paymos.ValidateContentEncoding(badEnc); err == nil {
			t.Fatalf("expected Content-Encoding %q to be rejected", badEnc)
		}
	}
}

func TestExtractWebhookSignatureHeader(t *testing.T) {
	sig := "t=1700000000,v1=" + strings.Repeat("a", 64)
	hdr := http.Header{
		paymos.WebhookSignatureHeader: []string{sig},
		"Content-Encoding":            []string{"identity"},
	}
	got, reason, err := paymos.ExtractWebhookSignatureHeader(hdr)
	if err != nil || reason != "" || got != sig {
		t.Fatalf("valid header failed: got=%q reason=%q err=%v", got, reason, err)
	}

	// Duplicate X-Webhook-Signature rejected.
	dupHdr := http.Header{
		paymos.WebhookSignatureHeader: []string{sig, sig},
	}
	if _, reason, err := paymos.ExtractWebhookSignatureHeader(dupHdr); err == nil || reason != "duplicate_signature_header" {
		t.Fatalf("duplicate signature header must fail: reason=%q err=%v", reason, err)
	}

	// Forbidden alias rejected even alongside valid X-Webhook-Signature.
	forbiddenAlias := "X-" + "Paymos" + "-Signature"
	aliasHdr := http.Header{
		paymos.WebhookSignatureHeader: []string{sig},
		forbiddenAlias:                []string{sig},
	}
	if _, reason, err := paymos.ExtractWebhookSignatureHeader(aliasHdr); err == nil || reason != "forbidden_header_alias" {
		t.Fatalf("forbidden alias must fail: reason=%q err=%v", reason, err)
	}

	// Non-identity Content-Encoding rejected.
	gzipHdr := http.Header{
		paymos.WebhookSignatureHeader: []string{sig},
		"Content-Encoding":            []string{"gzip"},
	}
	if _, reason, err := paymos.ExtractWebhookSignatureHeader(gzipHdr); err == nil || reason != "invalid_content_encoding" {
		t.Fatalf("gzip Content-Encoding must fail: reason=%q err=%v", reason, err)
	}
}

func TestWebhookVerificationRotationWindowsAndZeroing(t *testing.T) {
	now := int64(1700000000)
	primary := []byte("whsec_primary_rotate_1")
	previous := []byte("whsec_previous_rotate_0")
	body := []byte(`{"event_id":"evt_rot_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}`)

	// Exact-second tolerance (0) must be accepted when t == now.
	hdrPrimary, err := paymos.BuildWebhookSignatureHeader(string(primary), now, body, "")
	if err != nil {
		t.Fatalf("BuildWebhookSignatureHeader: %v", err)
	}
	resZero := paymos.VerifyWebhookSignatureDetailedBytes(body, hdrPrimary, primary, previous, paymos.VerifyOptions{
		MaxAgeSeconds:        paymos.Int64Ptr(0),
		MaxFutureSkewSeconds: paymos.Int64Ptr(0),
		NowUnix:              paymos.Int64Ptr(now),
	})
	if !resZero.Valid || resZero.MatchedSecret != "primary" {
		t.Fatalf("tolerance=0 at exact second must pass: %+v", resZero)
	}

	// Tolerance 0 rejects 1-second drift.
	resDrift := paymos.VerifyWebhookSignatureDetailedBytes(body, hdrPrimary, primary, previous, paymos.VerifyOptions{
		MaxAgeSeconds:        paymos.Int64Ptr(0),
		MaxFutureSkewSeconds: paymos.Int64Ptr(0),
		NowUnix:              paymos.Int64Ptr(now + 1),
	})
	if resDrift.Valid || resDrift.Reason != "timestamp_expired" {
		t.Fatalf("tolerance=0 must reject 1s drift: %+v", resDrift)
	}

	// Previous secret verifies cleanly during rotation.
	hdrPrev, err := paymos.BuildWebhookSignatureHeader(string(previous), now, body, "")
	if err != nil {
		t.Fatalf("BuildWebhookSignatureHeader prev: %v", err)
	}
	resPrev := paymos.VerifyWebhookSignatureDetailedBytes(body, hdrPrev, primary, previous, paymos.VerifyOptions{
		NowUnix: paymos.Int64Ptr(now),
	})
	if !resPrev.Valid || resPrev.MatchedSecret != "previous" {
		t.Fatalf("previous secret rotation must pass: %+v", resPrev)
	}

	// Fail closed on tolerance out of 0..86400, now<=0, leading-zero t=, uppercase hex.
	if r := paymos.VerifyWebhookSignatureDetailedBytes(body, hdrPrimary, primary, nil, paymos.VerifyOptions{
		MaxAgeSeconds: paymos.Int64Ptr(86401),
		NowUnix:       paymos.Int64Ptr(now),
	}); r.Valid || r.Reason != "invalid_max_age" {
		t.Fatalf("tolerance > 86400 must fail closed: %+v", r)
	}
	if r := paymos.VerifyWebhookSignatureDetailedBytes(body, hdrPrimary, primary, nil, paymos.VerifyOptions{
		NowUnix: paymos.Int64Ptr(0),
	}); r.Valid || r.Reason != "invalid_timestamp" {
		t.Fatalf("now=0 must fail closed: %+v", r)
	}
	if _, err := paymos.ParseWebhookSignatureHeader("t=01700000000,v1=" + strings.Repeat("a", 64)); err == nil {
		t.Fatal("leading-zero timestamp must be rejected")
	}
	if _, err := paymos.ParseWebhookSignatureHeader("t=1700000000,v1=" + strings.Repeat("A", 64)); err == nil {
		t.Fatal("uppercase hex v1 digest must be rejected")
	}

	// ZeroBytes overwrites buffer in place.
	buf := []byte("whsec_zero_me_now")
	paymos.ZeroBytes(buf)
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("ZeroBytes did not clear byte %d", i)
		}
	}
}

func TestValidateAPIBaseURL(t *testing.T) {
	if got, err := paymos.ValidateAPIBaseURL("https://api.paymos.io", false); err != nil || got != paymos.CanonicalAPIBaseURL {
		t.Fatalf("canonical base URL failed: got=%q err=%v", got, err)
	}
	if got, err := paymos.ValidateAPIBaseURL("https://api.paymos.io/", false); err != nil || got != paymos.CanonicalAPIBaseURL {
		t.Fatalf("canonical base URL with trailing slash failed: got=%q err=%v", got, err)
	}

	rejected := []string{
		"http://api.paymos.io",
		"https://api.paymos.io:443",
		"https://api.paymos.io/v1",
		"https://user:pass@api.paymos.io",
		"https://api.paymos.io?foo=1",
		"https://api.paymos.io#frag",
		"https://evil.example.com",
		"http://127.0.0.1:8080",
	}
	for _, u := range rejected {
		if _, err := paymos.ValidateAPIBaseURL(u, false); err == nil {
			t.Fatalf("expected %q to be rejected without allowInsecureLoopback", u)
		}
	}

	// Explicit loopback opt-in accepts ONLY 127.0.0.1:<port>, localhost:<port>, [::1]:<port>.
	for _, loop := range []string{"http://127.0.0.1:8080", "http://localhost:9000", "http://[::1]:8080"} {
		if _, err := paymos.ValidateAPIBaseURL(loop, true); err != nil {
			t.Fatalf("expected loopback %q with opt-in to succeed: %v", loop, err)
		}
	}
	for _, badLoop := range []string{"http://127.0.0.1", "http://127.0.0.1:8080/v1", "http://evil.example.com:8080"} {
		if _, err := paymos.ValidateAPIBaseURL(badLoop, true); err == nil {
			t.Fatalf("expected invalid loopback %q to be rejected", badLoop)
		}
	}
}

func TestRound1AuditSigningPathAndWebhookRegressionsH10M6(t *testing.T) {
	// H10: ValidateRequestPath rejects interior '//', encoded ';', '?', '#', and 6-pass dot traversal.
	badPaths := []string{
		"/v1//invoices",
		"/v1/invoices/%2e%2e/balances",
		"/v1/invoices/%252e%252e/balances",
		"/v1/invoices%3badmin=1",
		"/v1/invoices%3flimit=1",
		"/v1/invoices%23frag",
		"/v1/invoices/inv_1%2f..%2fbalances",
	}
	for _, p := range badPaths {
		if _, err := paymos.ValidateRequestPath(p); err == nil {
			t.Fatalf("H10: ValidateRequestPath must reject %q", p)
		}
	}

	// H10: SignRequest enforces strict role/env pairing, refuses /v1/time*, enforces sandbox test-only & route roles.
	ts := int64(1700000000)
	if _, err := paymos.SignRequest("pk_live_key1", "sk_test_sec1", ts, "GET", "/v1/invoices", "", nil); err == nil {
		t.Fatal("H10: mismatched live/test pair must fail")
	}
	if _, err := paymos.SignRequest("pk_test_key1", "rs_test_sec1", ts, "GET", "/v1/invoices", "", nil); err == nil {
		t.Fatal("H10: mismatched payment key + payout secret must fail")
	}
	if _, err := paymos.SignRequest("pk_test_key1", "sk_test_sec1", ts, "GET", "/v1/time", "", nil); err == nil {
		t.Fatal("H10: signing /v1/time must be refused")
	}
	if _, err := paymos.SignRequest("pk_test_key1", "sk_test_sec1", ts, "GET", "/v1/%74ime", "", nil); err == nil {
		t.Fatal("H10: signing percent-encoded /v1/time must be refused")
	}
	if _, err := paymos.SignRequest("pk_live_key1", "sk_live_sec1", ts, "POST", "/v1/sandbox/invoices/inv_1/simulate-payment", "", nil); err == nil {
		t.Fatal("H10: signing /v1/sandbox/* with live key must be refused")
	}
	if _, err := paymos.SignRequest("pk_live_key1", "sk_live_sec1", ts, "POST", "/v1/%73andbox/invoices/inv_1/simulate-payment", "", nil); err == nil {
		t.Fatal("H10: signing encoded /v1/sandbox/* with live key must be refused")
	}
	if _, err := paymos.SignRequest("pk_test_key1", "sk_test_sec1", ts, "GET", "/v1/balances", "", nil); err == nil {
		t.Fatal("H10: payment key on /v1/balances must fail")
	}
	if _, err := paymos.SignRequest("rk_test_key1", "rs_test_sec1", ts, "GET", "/v1/invoices", "", nil); err == nil {
		t.Fatal("H10: payout key on /v1/invoices must fail")
	}
	if _, err := paymos.SignRequest("rk_test_key1", "rs_test_sec1", ts, "GET", "/v1/balances", "", nil); err != nil {
		t.Fatalf("H10: valid payout key on /v1/balances must succeed: %v", err)
	}
	if _, err := paymos.SignRequest("rk_test_key1", "rs_test_sec1", ts, "POST", "/v1/sandbox/withdrawals/wdr_1/simulate-completion", "", nil); err != nil {
		t.Fatalf("H10: valid payout test key on sandbox withdrawal must succeed: %v", err)
	}

	// M6: Aggregated Content-Encoding across case-insensitive keys, new aliases, ASCII-only OWS, header-before-secret.
	sig := "t=1700000000,v1=" + strings.Repeat("a", 64)
	aggCE := http.Header{
		paymos.WebhookSignatureHeader: []string{sig},
		"Content-Encoding":            []string{"identity"},
		"content-encoding":            []string{"identity"},
	}
	if _, reason, err := paymos.ExtractWebhookSignatureHeader(aggCE); err == nil || reason != "invalid_content_encoding" {
		t.Fatalf("M6: duplicate case-variant Content-Encoding must fail: reason=%q err=%v", reason, err)
	}

	for _, alias := range []string{"Webhook-Signature", "X-Webhook-Signatures"} {
		h := http.Header{
			paymos.WebhookSignatureHeader: []string{sig},
			alias:                         []string{sig},
		}
		if _, reason, err := paymos.ExtractWebhookSignatureHeader(h); err == nil || reason != "forbidden_header_alias" {
			t.Fatalf("M6: alias %q must fail with forbidden_header_alias, got reason=%q err=%v", alias, reason, err)
		}
	}

	for _, badOWS := range []string{"identity\v", "identity\f", "\u00a0identity"} {
		if err := paymos.ValidateContentEncoding(badOWS); err == nil {
			t.Fatalf("M6: ValidateContentEncoding must reject non-ASCII-OWS %q", badOWS)
		}
	}

	// Header syntax checked BEFORE exposing secret presence (empty secret + missing header -> missing_signature).
	res := paymos.VerifyWebhookSignatureDetailedBytes([]byte("{}"), "", nil, nil, paymos.VerifyOptions{
		NowUnix: paymos.Int64Ptr(1700000000),
	})
	if res.Reason != "missing_signature" {
		t.Fatalf("M6: missing header must report missing_signature before secret check, got %q", res.Reason)
	}
}
