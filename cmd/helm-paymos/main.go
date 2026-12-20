package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/Paymos-labs/helm-paymos/internal/helmcheck"
	"github.com/Paymos-labs/helm-paymos/internal/paymos"
)

const pluginVersion = "1.0.0"

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ", ") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	code := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, os.Getenv)
	os.Exit(code)
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) int {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}

	switch args[0] {
	case "verify-webhook":
		return runVerifyWebhook(args[1:], stdin, stdout, stderr, getenv)
	case "lint":
		return runLint(args[1:], stdin, stdout, stderr)
	case "scaffold":
		return runScaffold(args[1:], stdout, stderr, getenv)
	case "rotate-manifest":
		return runRotateManifest(args[1:], stdout, stderr, getenv)
	case "version", "--version", "-v":
		return runVersion(args[1:], stdout, stderr)
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "error: unknown subcommand %q\n\n", paymos.SanitizeForDisplay(args[0]))
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "helm-paymos — Paymos Helm CLI plugin (https://paymos.io/docs/webhooks/verify)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  helm paymos verify-webhook [flags]")
	fmt.Fprintln(w, "  helm paymos lint [flags] <manifests-or-values-path|->")
	fmt.Fprintln(w, "  helm paymos scaffold [flags]")
	fmt.Fprintln(w, "  helm paymos rotate-manifest [flags]")
	fmt.Fprintln(w, "  helm paymos version [--output json]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Documentation:")
	fmt.Fprintln(w, "  Overview: https://paymos.io/docs/overview")
	fmt.Fprintln(w, "  Webhooks: https://paymos.io/docs/webhooks/verify")
}

func hasForbiddenSecretArgvFlag(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "--secret" || a == "-secret" ||
			a == "--previous-secret" || a == "-previous-secret" ||
			strings.HasPrefix(a, "--secret=") || strings.HasPrefix(a, "-secret=") ||
			strings.HasPrefix(a, "--previous-secret=") || strings.HasPrefix(a, "-previous-secret=") {
			return true
		}
	}
	return false
}

func writeFailure(stdout, stderr io.Writer, outputFmt string, status int, code, title, detail string, extraSecrets ...string) int {
	if strings.EqualFold(outputFmt, "json") {
		pd := paymos.NewProblemDetails(status, code, title, detail, extraSecrets...)
		_, _ = stdout.Write(paymos.MarshalProblemJSON(pd, extraSecrets...))
		return 1
	}
	fmt.Fprintf(stderr, "error [%s]: %s\n", code, paymos.SanitizeForDisplay(detail, extraSecrets...))
	return 1
}

// detectOutputFormat scans raw args (supporting --output, -output, -o, and = forms)
// using last-match-wins semantics so pre-parse errors respect the caller's output format.
func detectOutputFormat(args []string) string {
	out := "text"
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if a == "--output" || a == "-output" || a == "-o" {
			if i+1 < len(args) {
				out = args[i+1]
				i++
			}
			continue
		}
		for _, pref := range []string{"--output=", "-output=", "-o="} {
			if strings.HasPrefix(a, pref) {
				out = strings.TrimPrefix(a, pref)
				break
			}
		}
	}
	if strings.EqualFold(out, "json") {
		return "json"
	}
	return "text"
}

func resolveHelmNamespace(explicit string, getenv func(string) string) (string, error) {
	if explicit != "" {
		if !helmcheck.IsValidDNS1123Label(explicit) {
			return "", errors.New("namespace must be a valid DNS-1123 label (1..63 lowercase alphanumeric or '-')")
		}
		return explicit, nil
	}
	if envNS := getenv("HELM_NAMESPACE"); envNS != "" {
		if !helmcheck.IsValidDNS1123Label(envNS) {
			return "", errors.New("HELM_NAMESPACE must be a valid DNS-1123 label (1..63 lowercase alphanumeric or '-')")
		}
		return envNS, nil
	}
	return "", nil
}

func runVerifyWebhook(args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) int {
	preOutput := detectOutputFormat(args)
	if hasForbiddenSecretArgvFlag(args) {
		return writeFailure(stdout, stderr, preOutput, http.StatusBadRequest,
			"secret_cli_flag_forbidden",
			"Secret CLI Flag Forbidden",
			"Webhook signing secrets must not be passed via CLI flags; use --secret-file, --previous-secret-file, PAYMOS_WEBHOOK_SECRET, or PAYMOS_WEBHOOK_SECRET_PREVIOUS.",
		)
	}

	fs := flag.NewFlagSet("verify-webhook", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		signature          string
		httpHeaders        stringSliceFlag
		contentEncoding    string
		bodyFile           string
		secretFile         string
		previousSecretFile string
		tolerance          int64
		maxFutureSkew      int64
		nowUnix            int64
		maxBodyBytes       int64
		allowedEventsCSV   string
		parseEvent         bool
		outputFmt          string
	)

	fs.StringVar(&signature, "signature", "", "X-Webhook-Signature header value (t={unix},v1={64-lower-hex})")
	fs.Var(&httpHeaders, "http-header", "Repeatable HTTP header line 'Name: Value' (enforces canonical X-Webhook-Signature and Content-Encoding)")
	fs.StringVar(&contentEncoding, "content-encoding", "", "HTTP Content-Encoding header value (must be empty or identity)")
	fs.StringVar(&bodyFile, "body-file", "-", "Path to raw webhook body bytes, or '-' for stdin")
	fs.StringVar(&secretFile, "secret-file", "", "Path to file containing primary whsec_* webhook signing secret")
	fs.StringVar(&previousSecretFile, "previous-secret-file", "", "Path to file containing optional rotating previous whsec_* secret")
	fs.Int64Var(&tolerance, "tolerance", paymos.DefaultMaxAgeSeconds, "Maximum timestamp age in seconds (0..86400)")
	fs.Int64Var(&maxFutureSkew, "max-future-skew", paymos.DefaultMaxFutureSkewSeconds, "Maximum future clock skew in seconds (0..86400; defaults to --tolerance)")
	fs.Int64Var(&nowUnix, "now", 0, "Optional reference Unix epoch second for deterministic offline verification")
	fs.Int64Var(&maxBodyBytes, "max-body-bytes", paymos.MaxWebhookPayloadBytes, "Maximum accepted body size in bytes (1..1048576)")
	fs.StringVar(&allowedEventsCSV, "allowed-events", "", "Optional comma-separated allowlist of canonical Paymos webhook event types")
	fs.BoolVar(&parseEvent, "parse-event", true, "Parse and validate the Paymos JSON webhook event envelope")
	fs.StringVar(&outputFmt, "output", "text", "Output format: text or json")
	fs.StringVar(&outputFmt, "o", "text", "Output format: text or json")

	if err := fs.Parse(args); err != nil {
		return writeFailure(stdout, stderr, preOutput, http.StatusBadRequest,
			"invalid_arguments", "Invalid Arguments", paymos.SanitizeForDisplay(err.Error()))
	}
	if outputFmt != "text" && outputFmt != "json" {
		return writeFailure(stdout, stderr, "text", http.StatusBadRequest,
			"invalid_arguments", "Invalid Arguments", "output format must be 'text' or 'json'")
	}
	if fs.NArg() != 0 {
		return writeFailure(stdout, stderr, outputFmt, http.StatusBadRequest,
			"invalid_arguments", "Invalid Arguments", "verify-webhook does not accept positional arguments")
	}

	var (
		nowFlagSet           bool
		maxFutureSkewFlagSet bool
	)
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "now":
			nowFlagSet = true
		case "max-future-skew":
			maxFutureSkewFlagSet = true
		}
	})

	if strings.TrimSpace(allowedEventsCSV) != "" && !parseEvent {
		return writeFailure(stdout, stderr, outputFmt, http.StatusBadRequest,
			"invalid_arguments", "Invalid Arguments", "--allowed-events cannot be combined with --parse-event=false")
	}

	if err := paymos.ValidateContentEncoding(contentEncoding); err != nil {
		return writeFailure(stdout, stderr, outputFmt, http.StatusUnsupportedMediaType,
			"invalid_content_encoding", "Unsupported Content-Encoding",
			"Webhook Content-Encoding must be empty or identity; compressed payloads are rejected fail-closed.")
	}

	// Strict HTTP header parsing: NEVER trim header name k (so "X-Webhook-Signature : ..."
	// fails RFC 9110 token syntax), and trim v ONLY with ASCII OWS (" \t").
	if len(httpHeaders) > 0 {
		hdr := make(http.Header)
		for _, rawLine := range httpHeaders {
			colon := strings.IndexByte(rawLine, ':')
			if colon <= 0 {
				return writeFailure(stdout, stderr, outputFmt, http.StatusBadRequest,
					"invalid_header", "Invalid HTTP Header", "Each --http-header must be formatted as 'Name: Value'.")
			}
			k := rawLine[:colon]
			v := strings.Trim(rawLine[colon+1:], " \t")
			hdr[k] = append(hdr[k], v)
		}
		if signature != "" {
			hdr[paymos.WebhookSignatureHeader] = append(hdr[paymos.WebhookSignatureHeader], signature)
		}
		extracted, reason, err := paymos.ExtractWebhookSignatureHeader(hdr)
		if err != nil {
			status := http.StatusUnauthorized
			if reason == "invalid_content_encoding" {
				status = http.StatusUnsupportedMediaType
			} else if reason == "invalid_header" || reason == "forbidden_header_alias" || reason == "duplicate_signature_header" {
				status = http.StatusBadRequest
			}
			return writeFailure(stdout, stderr, outputFmt, status, reason, "Webhook Header Rejected", err.Error())
		}
		signature = extracted
	}

	// Load primary & optional previous webhook secrets strictly from files or env vars.
	// When --secret-file is specified, isolate it from ambient PAYMOS_WEBHOOK_SECRET_PREVIOUS.
	var primarySecret []byte
	var err error
	usedSecretFile := secretFile != ""
	if usedSecretFile {
		primarySecret, err = helmcheck.ReadSecretFile(secretFile)
		if err != nil {
			return writeFailure(stdout, stderr, outputFmt, http.StatusBadRequest,
				"invalid_secret", "Invalid Webhook Secret", "Primary secret file failed validation: "+err.Error())
		}
	} else if envSec := getenv("PAYMOS_WEBHOOK_SECRET"); envSec != "" {
		primarySecret = []byte(envSec)
		if err := paymos.ValidateWebhookSecretBytes(primarySecret); err != nil {
			paymos.ZeroBytes(primarySecret)
			return writeFailure(stdout, stderr, outputFmt, http.StatusBadRequest,
				"invalid_secret", "Invalid Webhook Secret", "PAYMOS_WEBHOOK_SECRET failed validation: "+err.Error())
		}
	} else {
		return writeFailure(stdout, stderr, outputFmt, http.StatusBadRequest,
			"missing_secret", "Missing Webhook Secret",
			"Provide primary webhook secret via --secret-file or PAYMOS_WEBHOOK_SECRET.")
	}
	defer paymos.ZeroBytes(primarySecret)

	var previousSecret []byte
	if previousSecretFile != "" {
		previousSecret, err = helmcheck.ReadSecretFile(previousSecretFile)
		if err != nil {
			return writeFailure(stdout, stderr, outputFmt, http.StatusBadRequest,
				"invalid_previous_secret", "Invalid Previous Webhook Secret",
				"Previous secret file failed validation: "+err.Error())
		}
		defer paymos.ZeroBytes(previousSecret)
	} else if !usedSecretFile {
		if envPrev := getenv("PAYMOS_WEBHOOK_SECRET_PREVIOUS"); envPrev != "" {
			previousSecret = []byte(envPrev)
			if err := paymos.ValidateWebhookSecretBytes(previousSecret); err != nil {
				paymos.ZeroBytes(previousSecret)
				return writeFailure(stdout, stderr, outputFmt, http.StatusBadRequest,
					"invalid_previous_secret", "Invalid Previous Webhook Secret",
					"PAYMOS_WEBHOOK_SECRET_PREVIOUS failed validation: "+err.Error())
			}
			defer paymos.ZeroBytes(previousSecret)
		}
	}

	var allowedSet map[string]struct{}
	if strings.TrimSpace(allowedEventsCSV) != "" {
		allowedSet = make(map[string]struct{})
		for _, item := range strings.Split(allowedEventsCSV, ",") {
			ev := strings.TrimSpace(item)
			if ev == "" {
				continue
			}
			if !paymos.IsWebhookEventType(ev) {
				return writeFailure(stdout, stderr, outputFmt, http.StatusBadRequest,
					"invalid_webhook_event", "Invalid Allowed Event Type",
					fmt.Sprintf("Unknown Paymos webhook event type %q.", paymos.SanitizeForDisplay(ev)))
			}
			allowedSet[ev] = struct{}{}
		}
	}

	if maxBodyBytes < 1 || maxBodyBytes > paymos.MaxWebhookPayloadBytes {
		return writeFailure(stdout, stderr, outputFmt, http.StatusBadRequest,
			"invalid_max_payload", "Invalid Max Body Limit",
			"max-body-bytes must be between 1 and 1048576 (1 MiB).")
	}

	var bodyReader io.Reader
	if bodyFile == "" || bodyFile == "-" {
		bodyReader = stdin
	} else {
		f, openErr := os.Open(bodyFile)
		if openErr != nil {
			return writeFailure(stdout, stderr, outputFmt, http.StatusBadRequest,
				"invalid_request_body", "Unable to Read Body File",
				fmt.Sprintf("Could not open body file %q.", paymos.SanitizeForDisplay(bodyFile)))
		}
		defer f.Close()
		bodyReader = f
	}

	rawBody, readErr := paymos.ReadBoundedBody(bodyReader, maxBodyBytes)
	if readErr != nil {
		if errors.Is(readErr, paymos.ErrPayloadTooLarge) {
			return writeFailure(stdout, stderr, outputFmt, http.StatusRequestEntityTooLarge,
				"payload_too_large", "Payload Too Large",
				"Webhook body exceeds maximum allowed size (1 MiB).")
		}
		return writeFailure(stdout, stderr, outputFmt, http.StatusBadRequest,
			"invalid_request_body", "Invalid Request Body",
			"Failed to read webhook body.")
	}

	futureSkew := tolerance
	if maxFutureSkewFlagSet {
		futureSkew = maxFutureSkew
	}
	opts := paymos.VerifyOptions{
		MaxAgeSeconds:        paymos.Int64Ptr(tolerance),
		MaxFutureSkewSeconds: paymos.Int64Ptr(futureSkew),
		MaxPayloadBytes:      paymos.Int64Ptr(maxBodyBytes),
	}
	if nowFlagSet {
		opts.NowUnix = paymos.Int64Ptr(nowUnix)
	}

	res := paymos.VerifyWebhookSignatureDetailedBytes(rawBody, signature, primarySecret, previousSecret, opts)
	if !res.Valid {
		status := http.StatusUnauthorized
		if res.Reason == "payload_too_large" {
			status = http.StatusRequestEntityTooLarge
		} else if res.Reason == "invalid_max_age" || res.Reason == "invalid_future_skew" || res.Reason == "invalid_timestamp" {
			status = http.StatusBadRequest
		}
		return writeFailure(stdout, stderr, outputFmt, status, res.Reason, "Webhook Verification Failed", res.Message)
	}

	var evt *paymos.WebhookEvent
	if parseEvent {
		var parseErr error
		evt, parseErr = paymos.ConstructWebhookEventBytes(rawBody, signature, primarySecret, previousSecret, opts)
		if parseErr != nil {
			code := "invalid_payload"
			if pe, ok := parseErr.(*paymos.WebhookPayloadError); ok && pe.Reason != "" {
				code = pe.Reason
			}
			return writeFailure(stdout, stderr, outputFmt, http.StatusBadRequest,
				code, "Invalid Webhook Payload", parseErr.Error())
		}
		if len(allowedSet) > 0 {
			if _, ok := allowedSet[evt.EventType]; !ok {
				return writeFailure(stdout, stderr, outputFmt, http.StatusBadRequest,
					"event_type_not_allowed", "Event Type Not Allowed",
					fmt.Sprintf("Verified event type %q is not in --allowed-events.", paymos.SanitizeForDisplay(evt.EventType)))
			}
		}
	}

	if outputFmt == "json" {
		out := map[string]any{
			"valid":           true,
			"timestamp":       res.Timestamp,
			"matched_secret":  res.MatchedSecret,
			"matched_index":   res.MatchedIndex,
			"signature_count": res.SignatureCount,
			"skew_seconds":    res.SkewSeconds,
		}
		if evt != nil {
			out["event_id"] = paymos.SanitizeForDisplay(evt.EventID)
			out["event_type"] = paymos.SanitizeForDisplay(evt.EventType)
			out["version"] = evt.Version
			out["occurred_at"] = evt.OccurredAt
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return 0
	}

	if evt != nil {
		fmt.Fprintf(stdout, "OK: verified Paymos webhook event_id=%s event_type=%s version=%d matched=%s timestamp=%d skew=%ds\n",
			paymos.SanitizeForDisplay(evt.EventID),
			paymos.SanitizeForDisplay(evt.EventType),
			evt.Version,
			res.MatchedSecret,
			res.Timestamp,
			res.SkewSeconds,
		)
	} else {
		fmt.Fprintf(stdout, "OK: verified Paymos webhook signature matched=%s index=%d timestamp=%d skew=%ds\n",
			res.MatchedSecret, res.MatchedIndex, res.Timestamp, res.SkewSeconds)
	}
	return 0
}

func runLint(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	preOutput := detectOutputFormat(args)
	fs := flag.NewFlagSet("lint", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		outputFmt     string
		allowLoopback bool
		strict        bool
	)
	fs.StringVar(&outputFmt, "output", "text", "Output format: text or json")
	fs.StringVar(&outputFmt, "o", "text", "Output format: text or json")
	fs.BoolVar(&allowLoopback, "allow-loopback", false, "Explicitly permit http://127.0.0.1:<port>, http://localhost:<port>, or http://[::1]:<port> as Paymos API base URL")
	fs.BoolVar(&strict, "strict", true, "Treat security warnings (such as missing non-root securityContext) as lint failures")

	reordered := reorderFlagsBeforePositional(args, map[string]bool{"--output": true, "-output": true, "-o": true})
	if err := fs.Parse(reordered); err != nil {
		return writeFailure(stdout, stderr, preOutput, http.StatusBadRequest,
			"invalid_arguments", "Invalid Arguments", paymos.SanitizeForDisplay(err.Error()))
	}
	if outputFmt != "text" && outputFmt != "json" {
		return writeFailure(stdout, stderr, "text", http.StatusBadRequest,
			"invalid_arguments", "Invalid Arguments", "output format must be 'text' or 'json'")
	}
	if fs.NArg() != 1 {
		return writeFailure(stdout, stderr, outputFmt, http.StatusBadRequest,
			"invalid_arguments", "Invalid Arguments", "usage: helm paymos lint [flags] <manifests-or-values-path|->")
	}

	target := fs.Arg(0)
	report, err := helmcheck.LintPath(target, stdin, helmcheck.LintOptions{
		AllowLoopback: allowLoopback,
		Strict:        strict,
	})
	if err != nil {
		return writeFailure(stdout, stderr, outputFmt, http.StatusBadRequest,
			"lint_io_error", "Unable to Audit Target", err.Error())
	}

	if !report.Passed {
		if outputFmt == "json" {
			_, _ = stdout.Write(paymos.MarshalProblemJSON(report.ToProblemDetails()))
			return 1
		}
		for _, f := range report.Findings {
			fmt.Fprintf(stderr, "%s [%s] %s: %s\n", strings.ToUpper(string(f.Severity)), f.Code, f.FormatLocation(), f.Message)
		}
		fmt.Fprintf(stderr, "FAIL: %d error(s), %d warning(s) across %d document(s)\n", report.Errors, report.Warnings, report.Documents)
		return 1
	}

	if outputFmt == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
		return 0
	}

	for _, f := range report.Findings {
		fmt.Fprintf(stderr, "%s [%s] %s: %s\n", strings.ToUpper(string(f.Severity)), f.Code, f.FormatLocation(), f.Message)
	}
	fmt.Fprintf(stdout, "OK: audited %d YAML document(s) with 0 errors and %d warning(s)\n", report.Documents, report.Warnings)
	return 0
}

func reorderFlagsBeforePositional(args []string, valueFlags map[string]bool) []string {
	var flagsOut, posOut []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posOut = append(posOut, args[i:]...)
			break
		}
		if a != "-" && strings.HasPrefix(a, "-") {
			flagsOut = append(flagsOut, a)
			if !strings.Contains(a, "=") && valueFlags[a] && i+1 < len(args) {
				i++
				flagsOut = append(flagsOut, args[i])
			}
			continue
		}
		posOut = append(posOut, a)
	}
	return append(flagsOut, posOut...)
}

func runScaffold(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	fs := flag.NewFlagSet("scaffold", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	defaults := helmcheck.DefaultScaffoldOptions()
	opts := defaults
	var (
		eventsCSV string
		outPath   string
	)
	fs.StringVar(&opts.Kind, "kind", "all", "Template to generate: all, endpoint, or values")
	fs.StringVar(&opts.Name, "name", defaults.Name, "PaymosWebhookEndpoint metadata.name (DNS-1123)")
	fs.StringVar(&opts.Namespace, "namespace", "", "Optional Kubernetes namespace (defaults to HELM_NAMESPACE when set)")
	fs.StringVar(&opts.SecretName, "secret-name", defaults.SecretName, "Same-namespace Kubernetes Secret name")
	fs.StringVar(&opts.SecretKey, "secret-key", defaults.SecretKey, "Primary secret key inside Secret.data")
	fs.StringVar(&opts.PreviousSecretKey, "previous-secret-key", defaults.PreviousSecretKey, "Optional rotating previous secret key inside Secret.data")
	fs.Int64Var(&opts.MaxAgeSeconds, "max-age", defaults.MaxAgeSeconds, "Maximum webhook timestamp age in seconds (0..86400)")
	fs.Int64Var(&opts.MaxFutureSkewSeconds, "max-future-skew", defaults.MaxFutureSkewSeconds, "Maximum future clock skew in seconds (0..86400)")
	fs.Int64Var(&opts.MaxBodyBytes, "max-body-bytes", defaults.MaxBodyBytes, "Maximum raw webhook payload size in bytes (1..1048576)")
	fs.StringVar(&eventsCSV, "events", "", "Comma-separated Paymos webhook event types (defaults to recommended canonical subset)")
	fs.StringVar(&outPath, "out", "", "Optional file path to write scaffold YAML (defaults to stdout)")

	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(stderr, "error [invalid_arguments]: %s\n", paymos.SanitizeForDisplay(err.Error()))
		return 1
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "error [invalid_arguments]: scaffold does not accept positional arguments\n")
		return 1
	}

	ns, nsErr := resolveHelmNamespace(opts.Namespace, getenv)
	if nsErr != nil {
		fmt.Fprintf(stderr, "error [invalid_scaffold]: %s\n", paymos.SanitizeForDisplay(nsErr.Error()))
		return 1
	}
	opts.Namespace = ns

	if strings.TrimSpace(eventsCSV) != "" {
		var list []string
		for _, item := range strings.Split(eventsCSV, ",") {
			if ev := strings.TrimSpace(item); ev != "" {
				list = append(list, ev)
			}
		}
		opts.AllowedEventTypes = list
	}

	rendered, err := helmcheck.RenderScaffold(opts)
	if err != nil {
		fmt.Fprintf(stderr, "error [invalid_scaffold]: %s\n", paymos.SanitizeForDisplay(err.Error()))
		return 1
	}

	if outPath != "" {
		if err := helmcheck.WriteScaffoldFile(outPath, []byte(rendered)); err != nil {
			fmt.Fprintf(stderr, "error [write_failed]: unable to write scaffold file %q: %s\n", paymos.SanitizeForDisplay(outPath), paymos.SanitizeForDisplay(err.Error()))
			return 1
		}
		fmt.Fprintf(stdout, "Wrote Paymos scaffold to %s\n", paymos.SanitizeForDisplay(outPath))
		return 0
	}

	_, _ = io.WriteString(stdout, rendered)
	return 0
}

func runRotateManifest(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	preOutput := detectOutputFormat(args)
	if hasForbiddenSecretArgvFlag(args) {
		return writeFailure(stdout, stderr, preOutput, http.StatusBadRequest,
			"secret_cli_flag_forbidden",
			"Secret CLI Flag Forbidden",
			"Webhook signing secrets must never be passed as CLI flags; use --secret-file and --previous-secret-file.",
		)
	}

	fs := flag.NewFlagSet("rotate-manifest", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		opts      helmcheck.RotateManifestOptions
		outPath   string
		outputFmt string
	)
	fs.StringVar(&opts.Name, "name", "paymos-webhook-secret", "Kubernetes Secret metadata.name (DNS-1123)")
	fs.StringVar(&opts.Namespace, "namespace", "", "Optional Kubernetes namespace (defaults to HELM_NAMESPACE when set)")
	fs.StringVar(&opts.SecretKey, "secret-key", "webhook-secret", "Primary secret data key")
	fs.StringVar(&opts.PreviousSecretKey, "previous-secret-key", "previous-webhook-secret", "Rotating previous secret data key")
	fs.StringVar(&opts.SecretFile, "secret-file", "", "Path to file containing primary whsec_* webhook signing secret (required)")
	fs.StringVar(&opts.PreviousSecretFile, "previous-secret-file", "", "Path to file containing optional rotating previous whsec_* secret")
	fs.StringVar(&outPath, "out", "", "Optional output path written atomically with mode 0600 (defaults to stdout)")
	fs.StringVar(&outputFmt, "output", "text", "Error/status output format: text or json")
	fs.StringVar(&outputFmt, "o", "text", "Error/status output format: text or json")

	if err := fs.Parse(args); err != nil {
		return writeFailure(stdout, stderr, preOutput, http.StatusBadRequest,
			"invalid_arguments", "Invalid Arguments", paymos.SanitizeForDisplay(err.Error()))
	}
	if outputFmt != "text" && outputFmt != "json" {
		return writeFailure(stdout, stderr, "text", http.StatusBadRequest,
			"invalid_arguments", "Invalid Arguments", "output format must be 'text' or 'json'")
	}
	if fs.NArg() != 0 {
		return writeFailure(stdout, stderr, outputFmt, http.StatusBadRequest,
			"invalid_arguments", "Invalid Arguments", "rotate-manifest does not accept positional arguments")
	}

	ns, nsErr := resolveHelmNamespace(opts.Namespace, getenv)
	if nsErr != nil {
		return writeFailure(stdout, stderr, outputFmt, http.StatusBadRequest,
			"invalid_rotate_manifest", "Secret Manifest Generation Failed", nsErr.Error())
	}
	opts.Namespace = ns

	manifest, err := helmcheck.BuildRotateSecretManifest(opts)
	if err != nil {
		return writeFailure(stdout, stderr, outputFmt, http.StatusBadRequest,
			"invalid_rotate_manifest", "Secret Manifest Generation Failed", err.Error())
	}
	defer paymos.ZeroBytes(manifest)

	if outPath != "" {
		if writeErr := helmcheck.WriteSecretManifestFile(outPath, manifest); writeErr != nil {
			return writeFailure(stdout, stderr, outputFmt, http.StatusInternalServerError,
				"write_failed", "Secret Manifest Write Failed", writeErr.Error())
		}
		if outputFmt == "json" {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(map[string]any{
				"written":             true,
				"path":                paymos.SanitizeForDisplay(outPath),
				"mode":                "0600",
				"name":                opts.Name,
				"has_previous_secret": opts.PreviousSecretFile != "",
			})
			return 0
		}
		fmt.Fprintf(stdout, "Wrote Kubernetes Secret manifest %q to %s (mode 0600)\n", opts.Name, paymos.SanitizeForDisplay(outPath))
		return 0
	}

	_, _ = stdout.Write(manifest)
	return 0
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	preOutput := detectOutputFormat(args)
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var outputFmt string
	fs.StringVar(&outputFmt, "output", "text", "Output format: text or json")
	fs.StringVar(&outputFmt, "o", "text", "Output format: text or json")
	if err := fs.Parse(args); err != nil {
		return writeFailure(stdout, stderr, preOutput, http.StatusBadRequest,
			"invalid_arguments", "Invalid Arguments", paymos.SanitizeForDisplay(err.Error()))
	}
	if outputFmt != "text" && outputFmt != "json" {
		return writeFailure(stdout, stderr, "text", http.StatusBadRequest,
			"invalid_arguments", "Invalid Arguments", "output format must be 'text' or 'json'")
	}
	if fs.NArg() != 0 {
		return writeFailure(stdout, stderr, outputFmt, http.StatusBadRequest,
			"invalid_arguments", "Invalid Arguments", "version does not accept positional arguments")
	}
	if outputFmt == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]string{
			"name":       "helm-paymos",
			"version":    pluginVersion,
			"docs":       paymos.DocsWebhookVerifyURL,
			"overview":   paymos.DocsOverviewURL,
			"repository": "https://github.com/Paymos-labs/helm-paymos",
		})
		return 0
	}
	fmt.Fprintf(stdout, "helm-paymos %s (%s)\n", pluginVersion, paymos.DocsWebhookVerifyURL)
	return 0
}
