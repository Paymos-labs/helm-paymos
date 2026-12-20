package helmcheck

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/Paymos-labs/helm-paymos/internal/paymos"
)

// ScaffoldOptions configures PaymosWebhookEndpoint and hardened values.yaml generation.
type ScaffoldOptions struct {
	Kind                 string // "endpoint", "values", or "all" (default "endpoint")
	Name                 string
	Namespace            string
	SecretName           string
	SecretKey            string
	PreviousSecretKey    string
	MaxAgeSeconds        int64
	MaxFutureSkewSeconds int64
	MaxBodyBytes         int64
	AllowedEventTypes    []string
}

// DefaultScaffoldOptions returns hardened defaults aligned with the
// payments.paymos.io/v1alpha1 PaymosWebhookEndpoint CRD.
func DefaultScaffoldOptions() ScaffoldOptions {
	return ScaffoldOptions{
		Kind:                 "endpoint",
		Name:                 "paymos-webhook-default",
		SecretName:           "paymos-webhook-secret",
		SecretKey:            "webhook-secret",
		PreviousSecretKey:    "previous-webhook-secret",
		MaxAgeSeconds:        paymos.DefaultMaxAgeSeconds,
		MaxFutureSkewSeconds: paymos.DefaultMaxFutureSkewSeconds,
		MaxBodyBytes:         paymos.MaxWebhookPayloadBytes,
		AllowedEventTypes: []string{
			"invoice.paid",
			"invoice.paid_over",
			"invoice.expired",
			"withdrawal.completed",
			"payment_channel.deposit.confirmed",
		},
	}
}

// Validate checks all scaffold parameters fail-closed before rendering YAML.
func (o ScaffoldOptions) Validate() error {
	switch strings.ToLower(strings.TrimSpace(o.Kind)) {
	case "", "endpoint", "values", "all":
	default:
		return errors.New("scaffold kind must be 'endpoint', 'values', or 'all'")
	}
	if !IsValidDNS1123Subdomain(o.Name) {
		return errors.New("name must be a valid DNS-1123 subdomain (1..253 lowercase alphanumeric, '-', or '.')")
	}
	if o.Namespace != "" && !IsValidDNS1123Label(o.Namespace) {
		return errors.New("namespace must be a valid DNS-1123 label (1..63 lowercase alphanumeric or '-')")
	}
	if !IsValidDNS1123Subdomain(o.SecretName) {
		return errors.New("secret-name must be a valid DNS-1123 subdomain")
	}
	if !IsValidSecretKeyName(o.SecretKey) {
		return errors.New("secret-key must match ^[-._a-zA-Z0-9]+$ (1..253 chars, excluding '.' and '..')")
	}
	if !IsValidSecretKeyName(o.PreviousSecretKey) {
		return errors.New("previous-secret-key must match ^[-._a-zA-Z0-9]+$ (1..253 chars, excluding '.' and '..')")
	}
	if o.SecretKey == o.PreviousSecretKey {
		return errors.New("secret-key and previous-secret-key must be distinct")
	}
	if o.MaxAgeSeconds < paymos.MinWebhookWindowSeconds || o.MaxAgeSeconds > paymos.MaxWebhookWindowSeconds {
		return errors.New("max-age must be between 0 and 86400 seconds")
	}
	if o.MaxFutureSkewSeconds < paymos.MinWebhookWindowSeconds || o.MaxFutureSkewSeconds > paymos.MaxWebhookWindowSeconds {
		return errors.New("max-future-skew must be between 0 and 86400 seconds")
	}
	if o.MaxBodyBytes < 1 || o.MaxBodyBytes > paymos.MaxWebhookPayloadBytes {
		return errors.New("max-body-bytes must be between 1 and 1048576 (1 MiB)")
	}
	seen := make(map[string]struct{}, len(o.AllowedEventTypes))
	for _, ev := range o.AllowedEventTypes {
		if !paymos.IsWebhookEventType(ev) {
			return fmt.Errorf("unknown Paymos webhook event type %q", paymos.SanitizeForDisplay(ev))
		}
		if _, dup := seen[ev]; dup {
			return fmt.Errorf("duplicate webhook event type %q", ev)
		}
		seen[ev] = struct{}{}
	}
	return nil
}

// RenderScaffold generates clean, secret-free YAML for PaymosWebhookEndpoint
// and/or hardened Helm values.yaml with quoted scalar values.
func RenderScaffold(opts ScaffoldOptions) (string, error) {
	if err := opts.Validate(); err != nil {
		return "", err
	}
	kind := strings.ToLower(strings.TrimSpace(opts.Kind))
	if kind == "" {
		kind = "endpoint"
	}

	switch kind {
	case "endpoint":
		return renderEndpointManifest(opts), nil
	case "values":
		return renderHardenedValues(opts), nil
	case "all":
		return renderEndpointManifest(opts) + "---\n" + renderHardenedValues(opts), nil
	default:
		return "", errors.New("unsupported scaffold kind")
	}
}

// WriteScaffoldFile atomically writes scaffold YAML while rejecting symlinks/non-regular targets.
func WriteScaffoldFile(outPath string, data []byte) error {
	return WriteFileAtomicSafe(outPath, data, 0o644)
}

func renderEndpointManifest(opts ScaffoldOptions) string {
	var b strings.Builder
	b.WriteString("apiVersion: payments.paymos.io/v1alpha1\n")
	b.WriteString("kind: PaymosWebhookEndpoint\n")
	b.WriteString("metadata:\n")
	fmt.Fprintf(&b, "  name: %s\n", strconv.Quote(opts.Name))
	if opts.Namespace != "" {
		fmt.Fprintf(&b, "  namespace: %s\n", strconv.Quote(opts.Namespace))
	}
	b.WriteString("  labels:\n")
	b.WriteString("    app.kubernetes.io/part-of: \"paymos-webhook-receiver\"\n")
	b.WriteString("spec:\n")
	b.WriteString("  secretRef:\n")
	fmt.Fprintf(&b, "    name: %s\n", strconv.Quote(opts.SecretName))
	fmt.Fprintf(&b, "    secretKey: %s\n", strconv.Quote(opts.SecretKey))
	fmt.Fprintf(&b, "    previousSecretKey: %s\n", strconv.Quote(opts.PreviousSecretKey))
	fmt.Fprintf(&b, "  maxAgeSeconds: %d\n", opts.MaxAgeSeconds)
	fmt.Fprintf(&b, "  maxFutureSkewSeconds: %d\n", opts.MaxFutureSkewSeconds)
	fmt.Fprintf(&b, "  maxBodyBytes: %d\n", opts.MaxBodyBytes)
	b.WriteString("  verifyEndpointEnabled: true\n")
	if len(opts.AllowedEventTypes) > 0 {
		b.WriteString("  allowedEventTypes:\n")
		for _, ev := range opts.AllowedEventTypes {
			fmt.Fprintf(&b, "    - %s\n", strconv.Quote(ev))
		}
	}
	return b.String()
}

func renderHardenedValues(opts ScaffoldOptions) string {
	var b strings.Builder
	b.WriteString("# Hardened Helm values for charts/paymos-webhook-receiver\n")
	b.WriteString("# Create the referenced Secret with: helm paymos rotate-manifest --secret-file ./webhook.secret\n")
	b.WriteString("replicaCount: 1\n")
	b.WriteString("image:\n")
	b.WriteString("  repository: \"quay.io/paymoslabs/paymos-webhook-operator\"\n")
	b.WriteString("  pullPolicy: \"IfNotPresent\"\n")
	b.WriteString("  tag: \"1.0.0\"\n")
	b.WriteString("podSecurityContext:\n")
	b.WriteString("  runAsNonRoot: true\n")
	b.WriteString("  seccompProfile:\n")
	b.WriteString("    type: \"RuntimeDefault\"\n")
	b.WriteString("securityContext:\n")
	b.WriteString("  allowPrivilegeEscalation: false\n")
	b.WriteString("  readOnlyRootFilesystem: true\n")
	b.WriteString("  runAsNonRoot: true\n")
	b.WriteString("  capabilities:\n")
	b.WriteString("    drop:\n")
	b.WriteString("      - \"ALL\"\n")
	b.WriteString("paymos:\n")
	b.WriteString("  apiBaseUrl: \"https://api.paymos.io\"\n")
	b.WriteString("webhookEndpoint:\n")
	b.WriteString("  enabled: true\n")
	fmt.Fprintf(&b, "  name: %s\n", strconv.Quote(opts.Name))
	b.WriteString("  secretRef:\n")
	fmt.Fprintf(&b, "    name: %s\n", strconv.Quote(opts.SecretName))
	fmt.Fprintf(&b, "    secretKey: %s\n", strconv.Quote(opts.SecretKey))
	fmt.Fprintf(&b, "    previousSecretKey: %s\n", strconv.Quote(opts.PreviousSecretKey))
	fmt.Fprintf(&b, "  maxAgeSeconds: %d\n", opts.MaxAgeSeconds)
	fmt.Fprintf(&b, "  maxFutureSkewSeconds: %d\n", opts.MaxFutureSkewSeconds)
	fmt.Fprintf(&b, "  maxBodyBytes: %d\n", opts.MaxBodyBytes)
	b.WriteString("  verifyEndpointEnabled: true\n")
	if len(opts.AllowedEventTypes) > 0 {
		b.WriteString("  allowedEventTypes:\n")
		for _, ev := range opts.AllowedEventTypes {
			fmt.Fprintf(&b, "    - %s\n", strconv.Quote(ev))
		}
	}
	return b.String()
}
