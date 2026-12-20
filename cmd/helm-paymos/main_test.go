package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Paymos-labs/helm-paymos/internal/paymos"
)

func TestCLIVerifyWebhookEndToEnd(t *testing.T) {
	dir := t.TempDir()
	primary := "whsec_cli_primary_1"
	previous := "whsec_cli_previous_0"
	primaryPath := filepath.Join(dir, "primary.sec")
	prevPath := filepath.Join(dir, "prev.sec")
	if err := os.WriteFile(primaryPath, []byte(primary+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prevPath, []byte(previous+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	now := int64(1700000000)
	body := `{"event_id":"evt_cli_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}`
	sig, err := paymos.BuildWebhookSignatureHeader(previous, now, []byte(body), "")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Valid verification via stdin + previous secret + tolerance 0 + JSON output.
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"verify-webhook",
		"--secret-file", primaryPath,
		"--previous-secret-file", prevPath,
		"--signature", sig,
		"--now", "1700000000",
		"--tolerance", "0",
		"--output", "json",
	}, strings.NewReader(body), &stdout, &stderr, func(string) string { return "" })
	if code != 0 {
		t.Fatalf("expected exit 0, got %d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	var outMap map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &outMap); err != nil {
		t.Fatalf("invalid JSON output: %v (%s)", err, stdout.String())
	}
	if outMap["valid"] != true || outMap["matched_secret"] != "previous" || outMap["event_id"] != "evt_cli_1" {
		t.Fatalf("unexpected verification JSON: %+v", outMap)
	}

	// 2. Reject --secret CLI argv flag immediately (never leak secrets in argv/ps).
	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"verify-webhook",
		"--secret", primary,
		"--signature", sig,
		"--output", "json",
	}, strings.NewReader(body), &stdout, &stderr, func(string) string { return "" })
	if code == 0 {
		t.Fatal("--secret CLI flag must be rejected")
	}
	if strings.Contains(stdout.String()+stderr.String(), primary) {
		t.Fatal("rejection message leaked secret")
	}
	var pd paymos.ProblemDetails
	if err := json.Unmarshal(stdout.Bytes(), &pd); err != nil || pd.Code != "secret_cli_flag_forbidden" {
		t.Fatalf("expected RFC 9457 ProblemDetails with secret_cli_flag_forbidden, got %s", stdout.String())
	}

	// 3. Reject non-identity Content-Encoding.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"verify-webhook",
		"--secret-file", primaryPath,
		"--signature", sig,
		"--content-encoding", "gzip",
		"--now", "1700000000",
		"--output", "json",
	}, strings.NewReader(body), &stdout, &stderr, func(string) string { return "" })
	if code == 0 {
		t.Fatal("gzip Content-Encoding must fail closed")
	}

	// 4. Reject forbidden header alias via --http-header.
	stdout.Reset()
	stderr.Reset()
	forbiddenAlias := "X-" + "Paymos" + "-Signature"
	code = run([]string{
		"verify-webhook",
		"--secret-file", primaryPath,
		"--http-header", paymos.WebhookSignatureHeader + ": " + sig,
		"--http-header", forbiddenAlias + ": " + sig,
		"--now", "1700000000",
		"--output", "json",
	}, strings.NewReader(body), &stdout, &stderr, func(string) string { return "" })
	if code == 0 {
		t.Fatal("forbidden signature header alias must fail closed")
	}

	// 5. Reject > 1 MiB body via streaming cap before buffering.
	stdout.Reset()
	stderr.Reset()
	oversized := bytes.Repeat([]byte("x"), int(paymos.MaxWebhookPayloadBytes)+1)
	code = run([]string{
		"verify-webhook",
		"--secret-file", primaryPath,
		"--signature", sig,
		"--now", "1700000000",
		"--output", "json",
	}, bytes.NewReader(oversized), &stdout, &stderr, func(string) string { return "" })
	if code == 0 {
		t.Fatal(">1 MiB body must fail closed")
	}
}

func TestCLIScaffoldPipedToLintAndRotateAndVersion(t *testing.T) {
	// 1. scaffold -> lint - round-trip.
	var scOut, scErr bytes.Buffer
	if code := run([]string{"scaffold", "--kind", "all", "--namespace", "payments"}, nil, &scOut, &scErr, os.Getenv); code != 0 {
		t.Fatalf("scaffold failed: code=%d err=%s", code, scErr.String())
	}

	var lintOut, lintErr bytes.Buffer
	if code := run([]string{"lint", "-", "--output", "json"}, bytes.NewReader(scOut.Bytes()), &lintOut, &lintErr, os.Getenv); code != 0 {
		t.Fatalf("lint - failed on scaffold output: code=%d out=%s err=%s", code, lintOut.String(), lintErr.String())
	}

	// 2. lint failure emits RFC 9457 ProblemDetails JSON without echoing raw secrets.
	badManifest := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: bad\ndata:\n  key: sk_live_demo9\n"
	lintOut.Reset()
	lintErr.Reset()
	if code := run([]string{"lint", "--output", "json", "-"}, strings.NewReader(badManifest), &lintOut, &lintErr, os.Getenv); code == 0 {
		t.Fatal("bad manifest must fail lint")
	}
	if strings.Contains(lintOut.String()+lintErr.String(), "sk_live_demo9") {
		t.Fatalf("lint leaked secret: %s", lintOut.String())
	}
	var pd paymos.ProblemDetails
	if err := json.Unmarshal(lintOut.Bytes(), &pd); err != nil || pd.Code != "helm_lint_failed" || pd.Status != 422 {
		t.Fatalf("expected RFC 9457 ProblemDetails on lint failure, got: %s", lintOut.String())
	}

	// 3. rotate-manifest rejects --secret CLI flag and succeeds with --secret-file.
	dir := t.TempDir()
	secFile := filepath.Join(dir, "w.sec")
	outFile := filepath.Join(dir, "secret.yaml")
	_ = os.WriteFile(secFile, []byte("whsec_cli_rotate_77\n"), 0o600)

	var rotOut, rotErr bytes.Buffer
	if code := run([]string{"rotate-manifest", "--secret", "whsec_cli_rotate_77"}, nil, &rotOut, &rotErr, os.Getenv); code == 0 {
		t.Fatal("rotate-manifest must reject --secret CLI flag")
	}
	rotOut.Reset()
	rotErr.Reset()
	if code := run([]string{"rotate-manifest", "--secret-file", secFile, "--out", outFile}, nil, &rotOut, &rotErr, os.Getenv); code != 0 {
		t.Fatalf("rotate-manifest failed: code=%d err=%s", code, rotErr.String())
	}
	if _, err := os.Stat(outFile); err != nil {
		t.Fatalf("expected Secret file at %s: %v", outFile, err)
	}

	// 4. version includes canonical webhook docs URL.
	var verOut, verErr bytes.Buffer
	if code := run([]string{"version"}, nil, &verOut, &verErr, os.Getenv); code != 0 {
		t.Fatalf("version failed: %d", code)
	}
	if !strings.Contains(verOut.String(), paymos.DocsWebhookVerifyURL) {
		t.Fatalf("version output missing docs URL: %s", verOut.String())
	}
}

func TestRound1AuditCLIRegressionsH3H5H6L1(t *testing.T) {
	dir := t.TempDir()
	primary := "whsec_audit_primary_1"
	previous := "whsec_audit_prev_0"
	primaryPath := filepath.Join(dir, "primary.sec")
	if err := os.WriteFile(primaryPath, []byte(primary+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// H3: HELM_NAMESPACE propagated into scaffold & rotate-manifest; invalid HELM_NAMESPACE rejected.
	var out, errBuf bytes.Buffer
	helmEnv := func(k string) string {
		if k == "HELM_NAMESPACE" {
			return "payments-prod"
		}
		return ""
	}
	if code := run([]string{"scaffold", "--kind", "endpoint"}, nil, &out, &errBuf, helmEnv); code != 0 || !strings.Contains(out.String(), `namespace: "payments-prod"`) {
		t.Fatalf("H3: scaffold did not pick up HELM_NAMESPACE: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"rotate-manifest", "--secret-file", primaryPath}, nil, &out, &errBuf, helmEnv); code != 0 || !strings.Contains(out.String(), `namespace: "payments-prod"`) {
		t.Fatalf("H3: rotate-manifest did not pick up HELM_NAMESPACE: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	badNSEnv := func(k string) string {
		if k == "HELM_NAMESPACE" {
			return "INVALID_NS"
		}
		return ""
	}
	if code := run([]string{"scaffold", "--kind", "endpoint"}, nil, &out, &errBuf, badNSEnv); code == 0 {
		t.Fatal("H3: invalid HELM_NAMESPACE must fail closed")
	}

	// H5: Positional args rejected; explicit --max-future-skew -1 fails with invalid_future_skew;
	//     --allowed-events with --parse-event=false rejected.
	for _, cmd := range [][]string{
		{"verify-webhook", "--secret-file", primaryPath, "extra-pos"},
		{"scaffold", "extra-pos"},
		{"rotate-manifest", "--secret-file", primaryPath, "extra-pos"},
		{"version", "extra-pos"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(cmd, strings.NewReader("{}"), &out, &errBuf, func(string) string { return "" }); code == 0 {
			t.Fatalf("H5: positional arg must fail for %v", cmd)
		}
	}

	now := int64(1700000000)
	body := `{"event_id":"evt_h5","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}`
	sig, _ := paymos.BuildWebhookSignatureHeader(primary, now, []byte(body), "")

	out.Reset()
	errBuf.Reset()
	code := run([]string{
		"verify-webhook",
		"--secret-file", primaryPath,
		"--signature", sig,
		"--now", "1700000000",
		"--max-future-skew", "-1",
		"-output=json",
	}, strings.NewReader(body), &out, &errBuf, func(string) string { return "" })
	if code == 0 {
		t.Fatal("H5: explicit --max-future-skew -1 must fail closed")
	}
	var pd paymos.ProblemDetails
	if err := json.Unmarshal(out.Bytes(), &pd); err != nil || pd.Code != "invalid_future_skew" {
		t.Fatalf("H5: expected invalid_future_skew ProblemDetails, got: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{
		"verify-webhook",
		"--secret-file", primaryPath,
		"--signature", sig,
		"--now", "1700000000",
		"--parse-event=false",
		"--allowed-events", "invoice.paid",
	}, strings.NewReader(body), &out, &errBuf, func(string) string { return "" }); code == 0 {
		t.Fatal("H5: --allowed-events with --parse-event=false must fail")
	}

	// H6: Header name NOT trimmed ("X-Webhook-Signature : ...") rejected; header value NOT trimmed of \v.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{
		"verify-webhook",
		"--secret-file", primaryPath,
		"--http-header", paymos.WebhookSignatureHeader + " : " + sig,
		"--now", "1700000000",
	}, strings.NewReader(body), &out, &errBuf, func(string) string { return "" }); code == 0 {
		t.Fatal("H6: space before colon in --http-header name must be rejected")
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{
		"verify-webhook",
		"--secret-file", primaryPath,
		"--http-header", paymos.WebhookSignatureHeader + ": " + sig + "\v",
		"--now", "1700000000",
	}, strings.NewReader(body), &out, &errBuf, func(string) string { return "" }); code == 0 {
		t.Fatal("H6: trailing vertical tab in --http-header value must be rejected")
	}

	// L1: --secret-file MUST be isolated from ambient PAYMOS_WEBHOOK_SECRET_PREVIOUS;
	//     -o json supported on rotate-manifest & version; last-match-wins output format.
	prevSig, _ := paymos.BuildWebhookSignatureHeader(previous, now, []byte(body), "")
	ambientPrevEnv := func(k string) string {
		if k == "PAYMOS_WEBHOOK_SECRET_PREVIOUS" {
			return previous
		}
		return ""
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{
		"verify-webhook",
		"--secret-file", primaryPath,
		"--signature", prevSig,
		"--now", "1700000000",
	}, strings.NewReader(body), &out, &errBuf, ambientPrevEnv); code == 0 {
		t.Fatal("L1: --secret-file must NOT pick up ambient PAYMOS_WEBHOOK_SECRET_PREVIOUS")
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"version", "-o", "json"}, nil, &out, &errBuf, func(string) string { return "" }); code != 0 || !strings.Contains(out.String(), `"version": "1.0.0"`) {
		t.Fatalf("L1: version -o json failed: code=%d out=%s", code, out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"rotate-manifest", "--secret-file", primaryPath, "--out", filepath.Join(dir, "s.yaml"), "-o", "json"}, nil, &out, &errBuf, func(string) string { return "" }); code != 0 || !strings.Contains(out.String(), `"mode": "0600"`) {
		t.Fatalf("L1: rotate-manifest -o json failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
}
