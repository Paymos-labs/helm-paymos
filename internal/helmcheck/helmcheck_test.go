package helmcheck_test

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Paymos-labs/helm-paymos/internal/helmcheck"
	"github.com/Paymos-labs/helm-paymos/internal/paymos"
)

func TestLintCompanionChartValuesPassesCleanly(t *testing.T) {
	valuesPath := filepath.Join("..", "..", "charts", "paymos-webhook-receiver", "values.yaml")
	report, err := helmcheck.LintPath(valuesPath, nil, helmcheck.LintOptions{Strict: true})
	if err != nil {
		t.Fatalf("LintPath(%s): %v", valuesPath, err)
	}
	if !report.Passed || report.Errors != 0 || report.Warnings != 0 {
		t.Fatalf("chart values.yaml should pass with 0 errors/warnings, got %+v", report)
	}
}

func TestLintRejectsHardcodedCredentialsWithoutEchoingSecret(t *testing.T) {
	liveTok := "sk_live_demo1"
	whTok := "whsec_leak99"
	manifest := `apiVersion: v1
kind: ConfigMap
metadata:
  name: bad-cm
  annotations:
    debug: "token ` + liveTok + `"
data:
  PAYMOS_WEBHOOK_SECRET: "` + whTok + `"
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: bad-deploy
spec:
  template:
    spec:
      containers:
        - name: app
          image: quay.io/paymoslabs/paymos-webhook-operator:1.0.0
          env:
            - name: PAYMOS_API_SECRET
              value: "sk_test_demo2"
          securityContext:
            runAsNonRoot: true
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
`
	report, err := helmcheck.LintStream(strings.NewReader(manifest), "bad.yaml", helmcheck.LintOptions{Strict: true})
	if err != nil {
		t.Fatalf("LintStream: %v", err)
	}
	if report.Passed || report.Errors < 3 {
		t.Fatalf("expected >=3 hardcoded_credential errors, got %+v", report)
	}

	// Verify BOTH JSON report AND RFC 9457 ProblemDetails NEVER echo raw secrets!
	pdBytes := paymos.MarshalProblemJSON(report.ToProblemDetails())
	repBytes, _ := json.Marshal(report)
	combined := string(pdBytes) + string(repBytes)
	for _, secret := range []string{liveTok, whTok, "sk_test_demo2"} {
		if strings.Contains(combined, secret) {
			t.Fatalf("lint output leaked raw secret %q: %s", secret, combined)
		}
	}
}

func TestLintZeroFalsePositivesOnBenignIdentifiers(t *testing.T) {
	manifest := `apiVersion: v1
kind: ConfigMap
metadata:
  name: benign-cm
  annotations:
    auth-hint: 'WWW-Authenticate: Basic realm="Paymos"'
data:
  ORDER_TAG: "orders_live_1"
  TASK_TAG: "task_live_1"
  INVOICE_ID: "inv_orders_live_1"
  MASKED_KEY: "pk_test_****"
  PAYMOS_API_BASE_URL: "https://api.paymos.io"
`
	report, err := helmcheck.LintStream(strings.NewReader(manifest), "benign.yaml", helmcheck.LintOptions{Strict: true})
	if err != nil {
		t.Fatalf("LintStream: %v", err)
	}
	if !report.Passed || report.Errors != 0 || report.Warnings != 0 {
		t.Fatalf("expected zero false positives on benign identifiers, got %+v", report)
	}
}

func TestLintPaymosWebhookEndpointValidation(t *testing.T) {
	validAll18 := `apiVersion: payments.paymos.io/v1alpha1
kind: PaymosWebhookEndpoint
metadata:
  name: paymos-webhook-prod
spec:
  secretRef:
    name: paymos-webhook-secret
    secretKey: webhook-secret
    previousSecretKey: previous-webhook-secret
  maxAgeSeconds: 300
  maxFutureSkewSeconds: 300
  maxBodyBytes: 1048576
  verifyEndpointEnabled: true
  allowedEventTypes:
    - invoice.awaiting_payment
    - invoice.confirming
    - invoice.paid
    - invoice.paid_over
    - invoice.underpaid_waiting
    - invoice.underpaid
    - invoice.expired
    - invoice.cancelled
    - invoice.paid_late
    - payment_channel.deposit.confirming
    - payment_channel.deposit.confirmed
    - payment_channel.deposit.reorged
    - withdrawal.created
    - withdrawal.processing
    - withdrawal.completed
    - withdrawal.failed
    - withdrawal.cancelled
    - withdrawal.completion_rewound
`
	repOK, err := helmcheck.LintStream(strings.NewReader(validAll18), "valid-crd.yaml", helmcheck.LintOptions{Strict: true})
	if err != nil || !repOK.Passed {
		t.Fatalf("valid PaymosWebhookEndpoint with all 18 events failed: err=%v report=%+v", err, repOK)
	}

	invalidCRD := `apiVersion: payments.paymos.io/v1beta1
kind: PaymosWebhookEndpoint
metadata:
  name: INVALID_NAME
spec:
  secretRef:
    name: Bad_Secret_Name
    namespace: other-ns
    secretKey: webhook-secret
    previousSecretKey: webhook-secret
  maxAgeSeconds: 99999
  maxBodyBytes: 2097152
  allowedEventTypes:
    - invoice.paid
    - invoice.not_a_real_event
`
	repBad, err := helmcheck.LintStream(strings.NewReader(invalidCRD), "bad-crd.yaml", helmcheck.LintOptions{Strict: true})
	if err != nil {
		t.Fatalf("LintStream invalid CRD: %v", err)
	}
	if repBad.Passed {
		t.Fatal("invalid CRD must fail lint")
	}
	wantCodes := map[string]bool{
		"invalid_crd_version":        false,
		"invalid_resource_name":      false,
		"cross_namespace_secret_ref": false,
		"invalid_secret_ref_name":    false,
		"duplicate_secret_key":       false,
		"invalid_max_age":            false,
		"body_limit_exceeded":        false,
		"invalid_webhook_event":      false,
	}
	for _, f := range repBad.Findings {
		if _, ok := wantCodes[f.Code]; ok {
			wantCodes[f.Code] = true
		}
	}
	for code, seen := range wantCodes {
		if !seen {
			t.Fatalf("expected finding code %q in %+v", code, repBad.Findings)
		}
	}
}

func TestLintBaseURLProbesHeadersAndSecurityContext(t *testing.T) {
	forbiddenAlias := "X-" + "Paymos" + "-Signature"
	badDeploy := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: receiver
  annotations:
    webhook-header: "` + forbiddenAlias + `"
spec:
  template:
    spec:
      containers:
        - name: app
          image: quay.io/paymoslabs/paymos-webhook-operator:1.0.0
          env:
            - name: PAYMOS_API_BASE_URL
              value: "http://api.paymos.io"
          livenessProbe:
            httpGet:
              path: /v1/time
              port: 8081
`
	rep, err := helmcheck.LintStream(strings.NewReader(badDeploy), "bad-deploy.yaml", helmcheck.LintOptions{Strict: true})
	if err != nil {
		t.Fatalf("LintStream: %v", err)
	}
	if rep.Passed {
		t.Fatal("bad deployment must fail lint")
	}
	found := map[string]bool{}
	for _, f := range rep.Findings {
		found[f.Code] = true
	}
	for _, req := range []string{"forbidden_header_alias", "invalid_api_base_url", "forbidden_time_probe", "insecure_security_context"} {
		if !found[req] {
			t.Fatalf("expected finding %q in %+v", req, rep.Findings)
		}
	}

	// Explicit loopback opt-in works only with AllowLoopback: true.
	loopbackValues := "paymos:\n  apiBaseUrl: http://127.0.0.1:8080\n"
	repDeny, _ := helmcheck.LintStream(strings.NewReader(loopbackValues), "values.yaml", helmcheck.LintOptions{Strict: true, AllowLoopback: false})
	if repDeny.Passed {
		t.Fatal("loopback URL must fail without AllowLoopback")
	}
	repAllow, _ := helmcheck.LintStream(strings.NewReader(loopbackValues), "values.yaml", helmcheck.LintOptions{Strict: true, AllowLoopback: true})
	if !repAllow.Passed {
		t.Fatalf("loopback URL must pass with AllowLoopback: %+v", repAllow)
	}
}

func TestScaffoldPassesLintWithZeroSecrets(t *testing.T) {
	for _, kind := range []string{"endpoint", "values", "all"} {
		opts := helmcheck.DefaultScaffoldOptions()
		opts.Kind = kind
		opts.Namespace = "payments"
		yamlOut, err := helmcheck.RenderScaffold(opts)
		if err != nil {
			t.Fatalf("RenderScaffold(%s): %v", kind, err)
		}
		if paymos.ContainsAnchoredSecretPrefix(yamlOut) {
			t.Fatalf("scaffold(%s) must never embed any Paymos secret prefix", kind)
		}
		rep, err := helmcheck.LintStream(strings.NewReader(yamlOut), "scaffold-"+kind+".yaml", helmcheck.LintOptions{Strict: true})
		if err != nil || !rep.Passed || rep.Errors != 0 || rep.Warnings != 0 {
			t.Fatalf("scaffold(%s) did not pass lint cleanly: err=%v report=%+v", kind, err, rep)
		}
	}
}

func TestRotateManifestValidationEncodingAndMode0600(t *testing.T) {
	dir := t.TempDir()
	primaryFile := filepath.Join(dir, "primary.sec")
	prevFile := filepath.Join(dir, "prev.sec")
	outFile := filepath.Join(dir, "secret.yaml")

	primarySecret := "whsec_primary_rot_123"
	prevSecret := "whsec_prev_rot_456"
	if err := os.WriteFile(primaryFile, []byte(primarySecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prevFile, []byte(prevSecret+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	manifest, err := helmcheck.BuildRotateSecretManifest(helmcheck.RotateManifestOptions{
		Name:               "paymos-webhook-secret",
		Namespace:          "payments",
		SecretFile:         primaryFile,
		PreviousSecretFile: prevFile,
	})
	if err != nil {
		t.Fatalf("BuildRotateSecretManifest: %v", err)
	}
	if strings.Contains(string(manifest), primarySecret) || strings.Contains(string(manifest), prevSecret) {
		t.Fatal("rendered Secret YAML must use base64 data:, not plaintext secret")
	}

	var parsed struct {
		APIVersion string            `yaml:"apiVersion"`
		Kind       string            `yaml:"kind"`
		Type       string            `yaml:"type"`
		Data       map[string]string `yaml:"data"`
	}
	if err := yaml.Unmarshal(manifest, &parsed); err != nil {
		t.Fatalf("yaml.Unmarshal Secret: %v", err)
	}
	if parsed.Kind != "Secret" || parsed.Type != "Opaque" {
		t.Fatalf("unexpected Secret envelope: %+v", parsed)
	}
	decPrimary, err := base64.StdEncoding.DecodeString(parsed.Data["webhook-secret"])
	if err != nil || string(decPrimary) != primarySecret {
		t.Fatalf("decoded primary secret mismatch: %q err=%v", string(decPrimary), err)
	}
	decPrev, err := base64.StdEncoding.DecodeString(parsed.Data["previous-webhook-secret"])
	if err != nil || string(decPrev) != prevSecret {
		t.Fatalf("decoded previous secret mismatch: %q err=%v", string(decPrev), err)
	}

	if err := helmcheck.WriteSecretManifestFile(outFile, manifest); err != nil {
		t.Fatalf("WriteSecretManifestFile: %v", err)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(outFile)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("expected mode 0600 on %s, got %o", outFile, st.Mode().Perm())
		}
	}

	// Bad secret (whitespace / wrong prefix) rejected without leaking secret value.
	badFile := filepath.Join(dir, "bad.sec")
	badVal := "whsec_has space_leak99"
	_ = os.WriteFile(badFile, []byte(badVal), 0o600)
	if _, err := helmcheck.BuildRotateSecretManifest(helmcheck.RotateManifestOptions{SecretFile: badFile}); err == nil {
		t.Fatal("secret with whitespace must be rejected")
	} else if strings.Contains(err.Error(), "leak99") {
		t.Fatalf("error leaked raw secret: %v", err)
	}
}

func TestRound1AuditHelmcheckRegressionsC1C2H4H7H8M2M3M4(t *testing.T) {
	// C1: Secret.data (raw & base64 Std/RawStdEncoding + sensitive key) AND ConfigMap.binaryData!
	t.Run("C1_secret_data_and_configmap_binaryData", func(t *testing.T) {
		rawSec := "whsec_b64_hidden_99"
		b64Std := base64.StdEncoding.EncodeToString([]byte(rawSec))
		b64Raw := base64.RawStdEncoding.EncodeToString([]byte("sk_test_raw99"))
		manifest := `apiVersion: v1
kind: Secret
metadata:
  name: leaked-sec
type: Opaque
data:
  webhook-secret: "` + b64Std + `"
  raw-key: "` + b64Raw + `"
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: leaked-cm
binaryData:
  cfg.txt: "` + b64Std + `"
`
		rep, err := helmcheck.LintStream(strings.NewReader(manifest), "c1.yaml", helmcheck.LintOptions{Strict: true})
		if err != nil {
			t.Fatalf("LintStream: %v", err)
		}
		if rep.Passed || rep.Errors < 3 {
			t.Fatalf("C1 expected >=3 hardcoded_credential errors, got %+v", rep)
		}
		outJSON, _ := json.Marshal(rep)
		if strings.Contains(string(outJSON), rawSec) || strings.Contains(string(outJSON), "sk_test_raw99") {
			t.Fatalf("C1 leaked decoded secret in diagnostics: %s", string(outJSON))
		}
	})

	// C2: Duplicate YAML mapping keys, merge-key (<<) hidden secret resolution, and alias bomb/cycle rejection!
	t.Run("C2_duplicate_keys_merge_keys_and_yaml_bombs", func(t *testing.T) {
		dupYAML := `apiVersion: v1
kind: ConfigMap
metadata:
  name: dup-cm
data:
  foo: "ok"
  foo: "override"
`
		repDup, _ := helmcheck.LintStream(strings.NewReader(dupYAML), "dup.yaml", helmcheck.LintOptions{Strict: true})
		if repDup.Passed || !hasFindingCode(repDup, "duplicate_yaml_key") {
			t.Fatalf("C2 must reject duplicate YAML mapping keys: %+v", repDup)
		}

		// Merge key << hiding a cross-namespace secretRef MUST be expanded and caught!
		mergeYAML := `apiVersion: payments.paymos.io/v1alpha1
kind: PaymosWebhookEndpoint
metadata:
  name: paymos-merged
spec:
  secretRef:
    <<: &baseRef
      name: paymos-webhook-secret
      namespace: foreign-ns
`
		repMerge, _ := helmcheck.LintStream(strings.NewReader(mergeYAML), "merge.yaml", helmcheck.LintOptions{Strict: true})
		if repMerge.Passed || !hasFindingCode(repMerge, "cross_namespace_secret_ref") {
			t.Fatalf("C2 merge-key << must expand and catch cross_namespace_secret_ref: %+v", repMerge)
		}

		// Billion-laughs alias bomb MUST fail closed with yaml_bomb_rejected cleanly in < 1s!
		bomb := `a: &a ["x","x","x","x","x","x","x","x","x","x"]
b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]
c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]
d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]
e: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d,*d]
f: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e,*e]
`
		repBomb, _ := helmcheck.LintStream(strings.NewReader(bomb), "bomb.yaml", helmcheck.LintOptions{Strict: true})
		if repBomb.Passed || !hasFindingCode(repBomb, "yaml_bomb_rejected") {
			t.Fatalf("C2 alias bomb must fail closed with yaml_bomb_rejected: %+v", repBomb)
		}

		// Deep nesting > 64 MUST fail closed with yaml_bomb_rejected!
		deep := strings.Repeat("a:\n  ", 70) + "x: 1\n"
		// Build nested flow maps: {{{...}}} (70 levels)
		_ = deep
		deepFlow := strings.Repeat("{a: ", 70) + "1" + strings.Repeat("}", 70)
		repDeep, _ := helmcheck.LintStream(strings.NewReader(deepFlow), "deep.yaml", helmcheck.LintOptions{Strict: true})
		if repDeep.Passed || !hasFindingCode(repDeep, "yaml_bomb_rejected") {
			t.Fatalf("C2 depth > 64 must fail closed with yaml_bomb_rejected: %+v", repDeep)
		}
	})

	// H7: Multi-URL extraction, exact Hostname(), and 6-pass multi-occurrence /v1/time probes!
	t.Run("H7_urls_and_multio_encoded_time_probes", func(t *testing.T) {
		badURLs := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: url-audit
spec:
  template:
    spec:
      containers:
        - name: app
          image: quay.io/paymoslabs/paymos-webhook-operator:1.0.0
          args:
            - "--paymos-api-url=https://evil.example.com"
            - "docs https://paymos.io/docs/overview and bad https://user:pw@api.paymos.io"
          livenessProbe:
            httpGet:
              path: "/v1/timeout?next=/v1//%74ime"
              port: 8081
          securityContext:
            runAsNonRoot: true
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
`
		rep, _ := helmcheck.LintStream(strings.NewReader(badURLs), "h7.yaml", helmcheck.LintOptions{Strict: true})
		if rep.Passed || !hasFindingCode(rep, "invalid_api_base_url") || !hasFindingCode(rep, "forbidden_time_probe") {
			t.Fatalf("H7 failed to catch embedded bad URL / encoded /v1/time probe: %+v", rep)
		}
	})

	// H8: Container runAsNonRoot:false overrides pod true, privileged, runAsUser:0, capabilities.add,
	//     hostNetwork/PID/IPC, ephemeralContainers, proxy-body-size: 0 & overflow, args --secret, values checks!
	t.Run("H8_security_context_and_body_limits", func(t *testing.T) {
		badPod := `apiVersion: v1
kind: Pod
metadata:
  name: insecure-pod
  annotations:
    nginx.ingress.kubernetes.io/proxy-body-size: "0"
    haproxy.org/max-body-size: "999999999999999Gi"
spec:
  hostNetwork: true
  hostPID: true
  hostIPC: true
  securityContext:
    runAsNonRoot: true
    runAsUser: 0
  containers:
    - name: main
      image: quay.io/paymoslabs/paymos-webhook-operator:1.0.0
      args:
        - "--secret=whsec_arg_leak"
      securityContext:
        runAsNonRoot: false
        privileged: true
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
          add: ["NET_ADMIN"]
  ephemeralContainers:
    - name: debug
      image: busybox:1.36
`
		rep, _ := helmcheck.LintStream(strings.NewReader(badPod), "h8.yaml", helmcheck.LintOptions{Strict: true})
		if rep.Passed {
			t.Fatal("H8 insecure pod must fail")
		}
		for _, code := range []string{"insecure_security_context", "body_limit_exceeded", "hardcoded_credential"} {
			if !hasFindingCode(rep, code) {
				t.Fatalf("H8 missing expected code %q in %+v", code, rep.Findings)
			}
		}

		// Values.yaml H8 checks (inline secret, duplicate secretKey, missing capabilities.drop).
		badVals := `webhookEndpoint:
  name: BAD_NAME
  webhookSecret: "inline_bad"
  secretRef:
    name: paymos-webhook-secret
    secretKey: webhook-secret
    previousSecretKey: webhook-secret
securityContext:
  runAsNonRoot: true
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
`
		repV, _ := helmcheck.LintStream(strings.NewReader(badVals), "values.yaml", helmcheck.LintOptions{Strict: true})
		for _, code := range []string{"hardcoded_credential", "invalid_resource_name", "duplicate_secret_key", "insecure_security_context"} {
			if !hasFindingCode(repV, code) {
				t.Fatalf("H8 values check missing %q in %+v", code, repV.Findings)
			}
		}
	})

	// H4, M2, M3: Symlink rejection on WriteSecretManifestFile, '.'/'..' secret keys rejected,
	//             RenderSecretManifestBytes direct validation, ReadSecretFile rejects directory.
	t.Run("H4_M2_M3_file_safety_and_key_validation", func(t *testing.T) {
		if helmcheck.IsValidSecretKeyName(".") || helmcheck.IsValidSecretKeyName("..") {
			t.Fatal("M3: '.' and '..' must be rejected as secret keys")
		}
		if _, err := helmcheck.RenderSecretManifestBytes("BAD_NAME", "", "webhook-secret", "previous-webhook-secret", []byte("whsec_valid_1"), nil); err == nil {
			t.Fatal("M3: RenderSecretManifestBytes must validate DNS-1123 name")
		}
		if _, err := helmcheck.RenderSecretManifestBytes("ok-name", "", "..", "previous-webhook-secret", []byte("whsec_valid_1"), nil); err == nil {
			t.Fatal("M3: RenderSecretManifestBytes must reject '..' key")
		}
		dir := t.TempDir()
		if _, err := helmcheck.ReadSecretFile(dir); err == nil {
			t.Fatal("M2: ReadSecretFile must reject directory")
		}
		if runtime.GOOS != "windows" {
			target := filepath.Join(dir, "target.txt")
			link := filepath.Join(dir, "link.yaml")
			_ = os.WriteFile(target, []byte("keep"), 0o600)
			if err := os.Symlink(target, link); err == nil {
				if err := helmcheck.WriteSecretManifestFile(link, []byte("data")); err == nil {
					t.Fatal("H4: WriteSecretManifestFile must reject symlink output path")
				}
			}
		}
	})

	// M4: Strict !!int/!!bool tags, metadata.namespace, unknown_crd_field, control-scrubbed header aliases,
	//     and directory literally named "templates".
	t.Run("M4_strict_crd_types_aliases_and_dir_walk", func(t *testing.T) {
		badCRD := `apiVersion: payments.paymos.io/v1alpha1
kind: PaymosWebhookEndpoint
metadata:
  name: ok-endpoint
  namespace: BAD_NS
spec:
  secretRef:
    name: paymos-webhook-secret
    extraRefField: nope
  maxAgeSeconds: "300"
  verifyEndpointEnabled: "true"
  unknownField: 123
`
		rep, _ := helmcheck.LintStream(strings.NewReader(badCRD), "m4.yaml", helmcheck.LintOptions{Strict: true})
		for _, code := range []string{"invalid_namespace", "unknown_crd_field", "invalid_max_age", "invalid_crd_field"} {
			if !hasFindingCode(rep, code) {
				t.Fatalf("M4 missing %q in %+v", code, rep.Findings)
			}
		}

		// Control-spliced forbidden non-canonical API key header detected while X-Webhook-Signature passes.
		apiKeyHeader := "X-Api" + "-Key"
		cmAlias := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: hdr-cm\ndata:\n  ok: \"X-Webhook-Signature\"\n  bad: \"" + apiKeyHeader + "\"\n"
		repH, _ := helmcheck.LintStream(strings.NewReader(cmAlias), "hdr.yaml", helmcheck.LintOptions{Strict: true})
		if repH.Passed || !hasFindingCode(repH, "forbidden_header_alias") {
			t.Fatalf("M4 must detect disallowed header alias: %+v", repH)
		}

		// Passing a directory literally named "templates" directly must still audit its files!
		root := t.TempDir()
		tmplDir := filepath.Join(root, "templates")
		_ = os.MkdirAll(tmplDir, 0o755)
		_ = os.WriteFile(filepath.Join(tmplDir, "values.yaml"), []byte("paymos:\n  apiBaseUrl: https://api.paymos.io\n"), 0o644)
		repDir, err := helmcheck.LintPath(tmplDir, nil, helmcheck.LintOptions{Strict: true})
		if err != nil || !repDir.Passed || repDir.Documents != 1 {
			t.Fatalf("M4: LintPath on directory named 'templates' failed: err=%v rep=%+v", err, repDir)
		}
	})

	// R2-H2: Lookalike hostnames and paymos.io userinfo spoof URLs rejected fail-closed.
	t.Run("R2_H2_lookalike_host_and_userinfo_spoof_urls", func(t *testing.T) {
		for _, badURL := range []string{
			"https://paymos.io.evil.com",
			"https://api.paymos.io.evil.com",
			"https://paymos.io@evil.com/v1/invoices",
			"https://api.paymos.io@evil.com",
		} {
			doc := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: url-spoof\ndata:\n  endpoint: " + badURL + "\n"
			rep, _ := helmcheck.LintStream(strings.NewReader(doc), "r2-h2.yaml", helmcheck.LintOptions{Strict: true})
			if rep.Passed || !hasFindingCode(rep, "invalid_api_base_url") {
				t.Fatalf("R2-H2 must reject spoof URL %q: %+v", badURL, rep)
			}
		}
	})

	// R2-M1: YAML alias key pointing to an existing mapping key triggers duplicate_yaml_key.
	t.Run("R2_M1_alias_key_duplicate_detection", func(t *testing.T) {
		aliasDup := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: alias-dup
spec:
  template:
    spec:
      containers:
        - name: app
          &sc securityContext:
            runAsNonRoot: true
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          *sc:
            privileged: true
`
		rep, _ := helmcheck.LintStream(strings.NewReader(aliasDup), "r2-m1.yaml", helmcheck.LintOptions{Strict: true})
		if rep.Passed || !hasFindingCode(rep, "duplicate_yaml_key") {
			t.Fatalf("R2-M1 must detect duplicate alias key: %+v", rep)
		}
	})
}

func hasFindingCode(rep *helmcheck.LintReport, code string) bool {
	if rep == nil {
		return false
	}
	for _, f := range rep.Findings {
		if f.Code == code {
			return true
		}
	}
	return false
}
