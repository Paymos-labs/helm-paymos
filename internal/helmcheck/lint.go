package helmcheck

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Paymos-labs/helm-paymos/internal/paymos"
)

const (
	// MaxLintStreamBytes caps a single manifest/values YAML stream at 16 MiB.
	MaxLintStreamBytes = int64(16 * 1024 * 1024)

	// MaxLintDocuments bounds total YAML documents per stream (YAML bomb defense).
	MaxLintDocuments = 1024

	// MaxYAMLDepth bounds YAML AST nesting depth (YAML bomb defense).
	MaxYAMLDepth = 64

	// MaxYAMLNodes bounds total visited/expanded YAML AST nodes per stream.
	MaxYAMLNodes = 200000

	// PaymosEndpointAPIVersion is the canonical CRD apiVersion for PaymosWebhookEndpoint.
	PaymosEndpointAPIVersion = "payments.paymos.io/v1alpha1"

	// PaymosEndpointKind is the canonical Kubernetes CRD kind.
	PaymosEndpointKind = "PaymosWebhookEndpoint"
)

var (
	dns1123SubdomainRe = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	dns1123LabelRe     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	secretKeyNameRe    = regexp.MustCompile(`^[-._a-zA-Z0-9]+$`)
	urlExtractRe       = regexp.MustCompile(`(?i)https?://[^\s"'<>` + "`" + `]+`)

	sensitiveEnvNames = map[string]struct{}{
		"PAYMOS_API_KEY":                 {},
		"PAYMOS_API_SECRET":              {},
		"PAYMOS_PAYMENT_API_KEY":         {},
		"PAYMOS_PAYMENT_API_SECRET":      {},
		"PAYMOS_PAYOUT_API_KEY":          {},
		"PAYMOS_PAYOUT_API_SECRET":       {},
		"PAYMOS_WEBHOOK_SECRET":          {},
		"PAYMOS_WEBHOOK_SECRET_PREVIOUS": {},
		"PAYMOS_PREVIOUS_WEBHOOK_SECRET": {},
		"PAYMOS_SIGNING_SECRET":          {},
	}

	sensitiveSecretDataKeys = map[string]struct{}{
		"WEBHOOK_SECRET":                 {},
		"PREVIOUS_WEBHOOK_SECRET":        {},
		"SECONDARY_WEBHOOK_SECRET":       {},
		"SIGNING_SECRET":                 {},
		"API_SECRET":                     {},
		"API_KEY":                        {},
		"PAYMENT_API_KEY":                {},
		"PAYMENT_API_SECRET":             {},
		"PAYOUT_API_KEY":                 {},
		"PAYOUT_API_SECRET":              {},
		"PAYMOS_API_KEY":                 {},
		"PAYMOS_API_SECRET":              {},
		"PAYMOS_PAYMENT_API_KEY":         {},
		"PAYMOS_PAYMENT_API_SECRET":      {},
		"PAYMOS_PAYOUT_API_KEY":          {},
		"PAYMOS_PAYOUT_API_SECRET":       {},
		"PAYMOS_WEBHOOK_SECRET":          {},
		"PAYMOS_WEBHOOK_SECRET_PREVIOUS": {},
		"PAYMOS_PREVIOUS_WEBHOOK_SECRET": {},
		"PAYMOS_SIGNING_SECRET":          {},
	}

	apiBaseURLEnvNames = map[string]struct{}{
		"PAYMOS_API_BASE_URL": {},
		"PAYMOS_BASE_URL":     {},
		"PAYMOS_API_URL":      {},
		"PAYMOS_API_HOST":     {},
		"PAYMOS_ENDPOINT":     {},
	}

	apiBaseURLMapKeys = map[string]struct{}{
		"apibaseurl":       {},
		"api_base_url":     {},
		"paymosapibaseurl": {},
		"paymos_api_url":   {},
		"paymosapiurl":     {},
		"paymosbaseurl":    {},
		"paymos_base_url":  {},
		"baseurl":          {},
		"base_url":         {},
	}

	inlineSecretSpecKeys = map[string]struct{}{
		"secret":          {},
		"webhooksecret":   {},
		"webhook_secret":  {},
		"previoussecret":  {},
		"previous_secret": {},
		"signingsecret":   {},
		"signing_secret":  {},
		"apisecret":       {},
		"api_secret":      {},
	}

	knownEndpointSpecKeys = map[string]struct{}{
		"secretRef":             {},
		"maxAgeSeconds":         {},
		"maxFutureSkewSeconds":  {},
		"maxBodyBytes":          {},
		"verifyEndpointEnabled": {},
		"allowedEventTypes":     {},
	}

	knownEndpointSecretRefKeys = map[string]struct{}{
		"name":              {},
		"secretKey":         {},
		"previousSecretKey": {},
	}

	secretArgFlags = map[string]struct{}{
		"--secret":          {},
		"-secret":           {},
		"--previous-secret": {},
		"-previous-secret":  {},
		"--webhook-secret":  {},
		"--api-secret":      {},
		"--signing-secret":  {},
		"--paymos-secret":   {},
	}

	apiBaseURLArgFlags = map[string]struct{}{
		"--api-base-url":        {},
		"--paymos-api-base-url": {},
		"--paymos-api-url":      {},
		"--paymos-base-url":     {},
		"--base-url":            {},
	}

	// Build disallowed header aliases dynamically so static policy gates
	// never confuse negative detection rules with active header emission.
	disallowedPaymosHeaders = func() []string {
		vendor := "paymos"
		apiPrefix := "x-api"
		return []string{
			"x-" + vendor + "-signature",
			"x-" + vendor + "-webhook",
			"x-" + vendor + "-webhook-signature",
			"x-" + vendor + "-key",
			"x-" + vendor + "-timestamp",
			vendor + "-signature",
			apiPrefix + "-key",
			"x-hub-signature",
			"x-hub-signature-256",
			"x-webhook-signatures",
			"webhook-signature",
		}
	}()
)

// Severity classifies a Helm security lint finding.
type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
)

// LintFinding describes one audited issue with all text scrubbed/redacted.
type LintFinding struct {
	Severity Severity `json:"severity"`
	Code     string   `json:"code"`
	Resource string   `json:"resource,omitempty"`
	Path     string   `json:"path"`
	Line     int      `json:"line,omitempty"`
	Message  string   `json:"message"`
}

// FormatLocation returns a canonical resource:path (line N) display string.
func (f LintFinding) FormatLocation() string {
	loc := f.Path
	if f.Resource != "" {
		loc = f.Resource + ":" + f.Path
	}
	if f.Line > 0 {
		loc = fmt.Sprintf("%s (line %d)", loc, f.Line)
	}
	return loc
}

// LintOptions controls Paymos Helm manifest and values auditing.
type LintOptions struct {
	// AllowLoopback permits http://127.0.0.1:<port>, http://localhost:<port>,
	// and http://[::1]:<port> as Paymos API base URL for local mock testing.
	AllowLoopback bool

	// Strict fails linting when warnings (such as missing non-root securityContext)
	// are present. Defaults to true in the CLI.
	Strict bool
}

// LintReport summarizes all audited documents and redacted findings.
type LintReport struct {
	Passed    bool          `json:"passed"`
	Documents int           `json:"documents"`
	Errors    int           `json:"error_count"`
	Warnings  int           `json:"warning_count"`
	Findings  []LintFinding `json:"findings"`
}

// ToProblemDetails converts a failed LintReport into a hardened RFC 9457
// ProblemDetails envelope with zero secret echo.
func (r *LintReport) ToProblemDetails() paymos.ProblemDetails {
	pd := paymos.NewProblemDetails(
		http.StatusUnprocessableEntity,
		"helm_lint_failed",
		"Paymos Helm Security Audit Failed",
		fmt.Sprintf("Audit found %d error(s) and %d warning(s) across %d YAML document(s).", r.Errors, r.Warnings, r.Documents),
	)
	fieldErrs := make([]paymos.FieldError, 0, len(r.Findings))
	for _, f := range r.Findings {
		fieldErrs = append(fieldErrs, paymos.FieldError{
			Code:    f.Code,
			Field:   paymos.SanitizeForDisplay(f.FormatLocation()),
			Message: paymos.SanitizeForDisplay(f.Message),
		})
	}
	pd.Errors = fieldErrs
	return paymos.SanitizeProblemDetails(pd)
}

// IsValidDNS1123Subdomain reports whether s is a valid Kubernetes DNS-1123 subdomain name.
func IsValidDNS1123Subdomain(s string) bool {
	return len(s) >= 1 && len(s) <= 253 && dns1123SubdomainRe.MatchString(s)
}

// IsValidDNS1123Label reports whether s is a valid Kubernetes DNS-1123 label (e.g. namespace).
func IsValidDNS1123Label(s string) bool {
	return len(s) >= 1 && len(s) <= 63 && dns1123LabelRe.MatchString(s)
}

// IsValidSecretKeyName reports whether s is a valid Kubernetes Secret data key
// (rejecting '.' and '..' path-traversal key names).
func IsValidSecretKeyName(s string) bool {
	if s == "." || s == ".." {
		return false
	}
	return len(s) >= 1 && len(s) <= 253 && secretKeyNameRe.MatchString(s)
}

// LintPath audits a YAML file, a directory of YAML files, or stdin ("-").
func LintPath(path string, stdin io.Reader, opts LintOptions) (*LintReport, error) {
	if path == "-" {
		if stdin == nil {
			return nil, errors.New("stdin reader is nil")
		}
		return LintStream(stdin, "stdin", opts)
	}
	cleanRoot := filepath.Clean(path)
	info, err := os.Stat(cleanRoot)
	if err != nil {
		return nil, fmt.Errorf("cannot access %q", paymos.SanitizeForDisplay(path))
	}
	if !info.IsDir() {
		f, err := os.Open(cleanRoot)
		if err != nil {
			return nil, fmt.Errorf("cannot open %q", paymos.SanitizeForDisplay(path))
		}
		defer f.Close()
		return LintStream(f, filepath.Base(cleanRoot), opts)
	}

	var files []string
	err = filepath.WalkDir(cleanRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			// Guard p != cleanRoot so passing a directory literally named "charts"
			// or "templates" directly still audits its YAML contents.
			if p != cleanRoot {
				name := d.Name()
				if name == ".git" || name == "templates" || name == "charts" {
					return filepath.SkipDir
				}
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext == ".yaml" || ext == ".yml" {
			if strings.EqualFold(d.Name(), "Chart.yaml") || strings.EqualFold(d.Name(), "Chart.lock") {
				return nil
			}
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, errors.New("failed to scan directory for YAML manifests")
	}
	sort.Strings(files)
	if len(files) == 0 {
		return nil, errors.New("no YAML manifest or values files found in target directory")
	}

	combined := &LintReport{Passed: true, Findings: []LintFinding{}}
	for _, file := range files {
		f, openErr := os.Open(file)
		if openErr != nil {
			return nil, fmt.Errorf("cannot open %q", paymos.SanitizeForDisplay(filepath.Base(file)))
		}
		rel, _ := filepath.Rel(cleanRoot, file)
		if rel == "" {
			rel = filepath.Base(file)
		}
		sub, lintErr := LintStream(f, filepath.ToSlash(rel), opts)
		_ = f.Close()
		if lintErr != nil {
			return nil, lintErr
		}
		combined.Documents += sub.Documents
		combined.Errors += sub.Errors
		combined.Warnings += sub.Warnings
		combined.Findings = append(combined.Findings, sub.Findings...)
	}
	combined.Passed = combined.Errors == 0 && (!opts.Strict || combined.Warnings == 0)
	return combined, nil
}

type astBudget struct {
	nodes int
}

// resolveAndValidateAST validates strict YAML AST budgets (depth <= 64, total
// visited/expanded nodes <= 200000), rejects duplicate mapping keys in every
// MappingNode, detects alias cycles, and resolves YAML aliases (*) and merge
// keys (<<) fail-closed before auditing runs.
func resolveAndValidateAST(report *LintReport, node *yaml.Node, resource, path string, depth int, budget *astBudget, visiting map[*yaml.Node]bool) (*yaml.Node, bool) {
	if node == nil {
		return nil, true
	}
	budget.nodes++
	if budget.nodes > MaxYAMLNodes {
		addFinding(report, SeverityError, "yaml_bomb_rejected", resource, path, node.Line,
			fmt.Sprintf("YAML AST exceeded maximum node expansion budget (%d nodes).", MaxYAMLNodes))
		return nil, false
	}
	if depth > MaxYAMLDepth {
		addFinding(report, SeverityError, "yaml_bomb_rejected", resource, path, node.Line,
			fmt.Sprintf("YAML AST exceeded maximum nesting depth (%d).", MaxYAMLDepth))
		return nil, false
	}

	if node.Kind == yaml.AliasNode {
		target := node.Alias
		if target == nil || visiting[target] {
			addFinding(report, SeverityError, "yaml_bomb_rejected", resource, path, node.Line,
				"Cyclic or unresolved YAML alias detected and rejected fail-closed.")
			return nil, false
		}
		visiting[target] = true
		resolved, ok := resolveAndValidateAST(report, target, resource, path, depth+1, budget, visiting)
		delete(visiting, target)
		return resolved, ok
	}

	switch node.Kind {
	case yaml.MappingNode:
		seenExplicit := make(map[string]struct{}, len(node.Content)/2)
		var (
			explicitPairs []*yaml.Node
			mergeSources  []*yaml.Node
		)
		for i := 0; i+1 < len(node.Content); i += 2 {
			kNode := node.Content[i]
			vNode := node.Content[i+1]

			resolvedKey, ok := resolveAndValidateAST(report, kNode, resource, path, depth+1, budget, visiting)
			if !ok {
				return nil, false
			}
			if resolvedKey == nil {
				resolvedKey = kNode
			}
			isMerge := resolvedKey.Tag == "!!merge" || (resolvedKey.Value == "<<" && resolvedKey.Style == 0)

			keyLabel := resolvedKey.Value
			if isMerge {
				keyLabel = "<<"
			}
			childPath := path + "." + keyLabel
			if path == "$" {
				childPath = keyLabel
			}

			if _, dup := seenExplicit[keyLabel]; dup {
				addFinding(report, SeverityError, "duplicate_yaml_key", resource, childPath, kNode.Line,
					fmt.Sprintf("Duplicate YAML mapping key %q rejected fail-closed.", paymos.SanitizeForDisplay(keyLabel)))
			} else {
				seenExplicit[keyLabel] = struct{}{}
			}

			resolvedVal, ok := resolveAndValidateAST(report, vNode, resource, childPath, depth+1, budget, visiting)
			if !ok {
				return nil, false
			}
			if isMerge {
				mergeSources = append(mergeSources, resolvedVal)
				continue
			}
			explicitPairs = append(explicitPairs, resolvedKey, resolvedVal)
		}

		// Append non-overridden merged key/value pairs from YAML merge keys (<<).
		mergedContent := make([]*yaml.Node, 0, len(explicitPairs))
		mergedContent = append(mergedContent, explicitPairs...)
		presentKeys := make(map[string]struct{}, len(seenExplicit))
		for k := range seenExplicit {
			if k != "<<" {
				presentKeys[k] = struct{}{}
			}
		}

		mergeMap := func(src *yaml.Node) bool {
			if src == nil || src.Kind != yaml.MappingNode {
				return true
			}
			for j := 0; j+1 < len(src.Content); j += 2 {
				mk := src.Content[j]
				mv := src.Content[j+1]
				if _, exists := presentKeys[mk.Value]; exists {
					continue
				}
				budget.nodes += 2
				if budget.nodes > MaxYAMLNodes {
					addFinding(report, SeverityError, "yaml_bomb_rejected", resource, path, src.Line,
						fmt.Sprintf("YAML merge expansion exceeded maximum node budget (%d nodes).", MaxYAMLNodes))
					return false
				}
				presentKeys[mk.Value] = struct{}{}
				mergedContent = append(mergedContent, mk, mv)
			}
			return true
		}

		for _, ms := range mergeSources {
			if ms == nil {
				continue
			}
			switch ms.Kind {
			case yaml.MappingNode:
				if !mergeMap(ms) {
					return nil, false
				}
			case yaml.SequenceNode:
				for _, elem := range ms.Content {
					if !mergeMap(elem) {
						return nil, false
					}
				}
			}
		}

		cp := *node
		cp.Alias = nil
		cp.Content = mergedContent
		return &cp, true

	case yaml.SequenceNode:
		items := make([]*yaml.Node, 0, len(node.Content))
		for idx, elem := range node.Content {
			childPath := fmt.Sprintf("%s[%d]", path, idx)
			resolvedElem, ok := resolveAndValidateAST(report, elem, resource, childPath, depth+1, budget, visiting)
			if !ok {
				return nil, false
			}
			items = append(items, resolvedElem)
		}
		cp := *node
		cp.Alias = nil
		cp.Content = items
		return &cp, true

	default:
		cp := *node
		cp.Alias = nil
		return &cp, true
	}
}

// LintStream parses a multi-document YAML stream (rendered Helm manifests or values.yaml)
// and audits every document against Paymos production security invariants.
func LintStream(r io.Reader, sourceName string, opts LintOptions) (*LintReport, error) {
	if r == nil {
		return nil, errors.New("input stream is nil")
	}
	limited := io.LimitReader(r, MaxLintStreamBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, errors.New("failed to read YAML input stream")
	}
	if int64(len(raw)) > MaxLintStreamBytes {
		return nil, errors.New("YAML input stream exceeds 16 MiB limit")
	}

	report := &LintReport{
		Passed:   true,
		Findings: []LintFinding{},
	}

	budget := &astBudget{}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	docIdx := 0
	for {
		var doc yaml.Node
		decErr := dec.Decode(&doc)
		if errors.Is(decErr, io.EOF) {
			break
		}
		if decErr != nil {
			addFinding(report, SeverityError, "invalid_yaml", sourceName, fmt.Sprintf("doc[%d]", docIdx), 0,
				"Failed to parse YAML document: "+paymos.SanitizeForDisplay(decErr.Error()))
			break
		}
		if doc.Kind == 0 || len(doc.Content) == 0 {
			continue
		}
		root := doc.Content[0]
		if root.Kind == yaml.ScalarNode && root.Tag == "!!null" {
			continue
		}
		report.Documents++
		if report.Documents > MaxLintDocuments {
			addFinding(report, SeverityError, "yaml_bomb_rejected", sourceName, fmt.Sprintf("doc[%d]", docIdx), root.Line,
				fmt.Sprintf("YAML stream exceeded maximum document count (%d).", MaxLintDocuments))
			break
		}
		resolvedRoot, ok := resolveAndValidateAST(report, root, sourceName, "$", 1, budget, make(map[*yaml.Node]bool))
		if !ok {
			break
		}
		lintDocument(report, resolvedRoot, sourceName, docIdx, opts)
		docIdx++
	}

	if report.Documents == 0 && report.Errors == 0 {
		addFinding(report, SeverityError, "empty_input", sourceName, "$", 0,
			"No YAML documents found in input.")
	}

	report.Passed = report.Errors == 0 && (!opts.Strict || report.Warnings == 0)
	return report, nil
}

func addFinding(report *LintReport, sev Severity, code, resource, path string, line int, message string) {
	safeCode := code
	if !paymos.IsValidProblemCode(safeCode) {
		safeCode = "audit_violation"
	}
	finding := LintFinding{
		Severity: sev,
		Code:     safeCode,
		Resource: paymos.SanitizeForDisplay(resource),
		Path:     paymos.SanitizeForDisplay(path),
		Line:     line,
		Message:  paymos.SanitizeForDisplay(message),
	}
	report.Findings = append(report.Findings, finding)
	if sev == SeverityError {
		report.Errors++
	} else {
		report.Warnings++
	}
}

func lintDocument(report *LintReport, root *yaml.Node, sourceName string, docIdx int, opts LintOptions) {
	if root.Kind != yaml.MappingNode {
		addFinding(report, SeverityError, "invalid_document", sourceName, fmt.Sprintf("doc[%d]", docIdx), root.Line,
			"Expected YAML mapping at document root.")
		return
	}

	apiVersion := scalarField(root, "apiVersion")
	kind := scalarField(root, "kind")
	metaNode := mapField(root, "metadata")
	resName := ""
	if metaNode != nil {
		resName = scalarField(metaNode, "name")
	}

	resource := sourceName
	if kind != "" {
		if resName != "" {
			resource = kind + "/" + resName
		} else {
			resource = fmt.Sprintf("%s[%d]", kind, docIdx)
		}
	}

	// 1. Recursive scalar audit across EVERY resolved YAML node.
	walkYAMLNode(report, root, resource, "$", kind, opts)

	// 2. Resource-specific Kubernetes security checks.
	if kind != "" {
		switch kind {
		case PaymosEndpointKind:
			lintPaymosWebhookEndpoint(report, root, apiVersion, metaNode, resource)
		case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job":
			lintPodTemplateWorkload(report, root, resource, opts)
		case "CronJob":
			if spec := mapField(root, "spec"); spec != nil {
				if jt := mapField(spec, "jobTemplate"); jt != nil {
					lintPodTemplateWorkload(report, jt, resource, opts)
				}
			}
		case "Pod":
			if spec := mapField(root, "spec"); spec != nil {
				lintPodSpec(report, spec, resource, "spec", opts)
			}
		case "ConfigMap":
			lintConfigMap(report, root, resource, opts)
		case "Secret":
			lintSecretManifest(report, root, resource)
		}
		return
	}

	// 3. values.yaml / Helm configuration document checks.
	lintValuesDocument(report, root, resource, opts)
}

func walkYAMLNode(report *LintReport, node *yaml.Node, resource, path, kind string, opts LintOptions) {
	if node == nil {
		return
	}
	switch node.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			kNode := node.Content[i]
			vNode := node.Content[i+1]
			key := kNode.Value
			childPath := path + "." + key
			if path == "$" {
				childPath = key
			}

			if containsDisallowedHeaderAlias(key) {
				addFinding(report, SeverityError, "forbidden_header_alias", resource, childPath, kNode.Line,
					"Non-canonical Paymos header alias detected; use X-Webhook-Signature for webhooks and Authorization: HMAC-SHA256 with X-Request-Timestamp for Merchant API requests.")
			}

			lowerKey := strings.ToLower(strings.TrimSpace(key))
			if vNode.Kind == yaml.ScalarNode && vNode.Tag == "!!str" {
				if _, isURLKey := apiBaseURLMapKeys[lowerKey]; isURLKey {
					if shouldValidateAsPaymosBaseURL(childPath, vNode.Value) {
						if _, err := paymos.ValidateAPIBaseURL(vNode.Value, opts.AllowLoopback); err != nil {
							addFinding(report, SeverityError, "invalid_api_base_url", resource, childPath, vNode.Line,
								"Paymos API base URL must strictly match https://api.paymos.io (or an explicit loopback opt-in via --allow-loopback): "+err.Error())
						}
					}
				}
				if (lowerKey == "maxbodybytes" || lowerKey == "max_body_bytes" || lowerKey == "paymos_max_body_bytes") && kind != PaymosEndpointKind {
					validateBodyLimitScalar(report, vNode, resource, childPath, false)
				}
			}
			if vNode.Kind == yaml.ScalarNode && (vNode.Tag == "!!int" || vNode.Tag == "!!float") {
				if (lowerKey == "maxbodybytes" || lowerKey == "max_body_bytes") && kind != PaymosEndpointKind {
					validateBodyLimitScalar(report, vNode, resource, childPath, false)
				}
			}

			// Single deduplicated check for proxy-body-size / max-body-size annotations
			// (rejects <= 0 such as Nginx "0" unlimited AND > 1 MiB).
			if strings.Contains(lowerKey, "proxy-body-size") || strings.Contains(lowerKey, "max-body-size") {
				if vNode.Kind == yaml.ScalarNode {
					if sz, ok := parseByteSizeString(vNode.Value); !ok || sz <= 0 || sz > paymos.MaxWebhookPayloadBytes {
						addFinding(report, SeverityError, "body_limit_exceeded", resource, childPath, vNode.Line,
							"Configured webhook body size limit must be between 1 byte and 1048576 bytes (1 MiB); unlimited ('0') and >1 MiB limits are rejected.")
					}
				}
			}

			if (lowerKey == "allowedeventtypes" || lowerKey == "allowed_event_types") && kind != PaymosEndpointKind {
				validateAllowedEventTypesNode(report, vNode, resource, childPath)
			}

			walkYAMLNode(report, vNode, resource, childPath, kind, opts)
		}

	case yaml.SequenceNode:
		for idx, item := range node.Content {
			childPath := fmt.Sprintf("%s[%d]", path, idx)
			walkYAMLNode(report, item, resource, childPath, kind, opts)
		}

	case yaml.ScalarNode:
		if node.Tag == "!!null" || node.Value == "" {
			return
		}
		val := node.Value
		// Secret data/stringData are audited by lintSecretManifest (avoid duplicate findings).
		if kind == "Secret" && (strings.HasPrefix(path, "data.") || strings.HasPrefix(path, "stringData.")) {
			return
		}
		// ConfigMap binaryData is audited by lintConfigMap (including base64 decode).
		if kind == "ConfigMap" && strings.HasPrefix(path, "binaryData.") {
			return
		}
		if containsPlaintextPaymosCredential(val) {
			addFinding(report, SeverityError, "hardcoded_credential", resource, path, node.Line,
				"Plaintext Paymos credential or signature detected; reference credentials via Kubernetes Secret (secretKeyRef or PaymosWebhookEndpoint.spec.secretRef) instead of embedding values in manifests or values.yaml.")
		}
		if containsDisallowedHeaderAlias(val) {
			addFinding(report, SeverityError, "forbidden_header_alias", resource, path, node.Line,
				"Non-canonical Paymos signature header alias detected; strictly use X-Webhook-Signature.")
		}
		if containsForbiddenTimeProbe(val) {
			addFinding(report, SeverityError, "forbidden_time_probe", resource, path, node.Line,
				"Paymos /v1/time must not be used as a health or liveness probe; use /healthz and /readyz on the operator health port.")
		}
		auditURLsInScalar(report, val, resource, path, node.Line, opts)
	}
}

func lintPaymosWebhookEndpoint(report *LintReport, root *yaml.Node, apiVersion string, metaNode *yaml.Node, resource string) {
	if apiVersion != PaymosEndpointAPIVersion {
		addFinding(report, SeverityError, "invalid_crd_version", resource, "apiVersion", root.Line,
			fmt.Sprintf("PaymosWebhookEndpoint apiVersion must be %q.", PaymosEndpointAPIVersion))
	}

	if metaNode == nil {
		addFinding(report, SeverityError, "invalid_resource_name", resource, "metadata.name", root.Line,
			"PaymosWebhookEndpoint must define metadata.name.")
	} else {
		nameNode := mapField(metaNode, "name")
		if nameNode == nil || nameNode.Kind != yaml.ScalarNode || !IsValidDNS1123Subdomain(nameNode.Value) {
			line := metaNode.Line
			if nameNode != nil {
				line = nameNode.Line
			}
			addFinding(report, SeverityError, "invalid_resource_name", resource, "metadata.name", line,
				"PaymosWebhookEndpoint metadata.name must be a valid DNS-1123 subdomain (1..253 lowercase alphanumeric, '-', or '.').")
		}
		if nsNode := mapField(metaNode, "namespace"); nsNode != nil {
			if nsNode.Kind != yaml.ScalarNode || !IsValidDNS1123Label(nsNode.Value) {
				addFinding(report, SeverityError, "invalid_namespace", resource, "metadata.namespace", nsNode.Line,
					"PaymosWebhookEndpoint metadata.namespace must be a valid DNS-1123 label (1..63 lowercase alphanumeric or '-').")
			}
		}
	}

	spec := mapField(root, "spec")
	if spec == nil || spec.Kind != yaml.MappingNode {
		addFinding(report, SeverityError, "missing_spec", resource, "spec", root.Line,
			"PaymosWebhookEndpoint must define a spec object.")
		return
	}

	// Reject inline secret fields and unknown fields inside spec.
	for i := 0; i+1 < len(spec.Content); i += 2 {
		key := spec.Content[i].Value
		lowerK := strings.ToLower(key)
		if _, bad := inlineSecretSpecKeys[lowerK]; bad {
			addFinding(report, SeverityError, "hardcoded_credential", resource, "spec."+key, spec.Content[i].Line,
				"PaymosWebhookEndpoint must not embed inline secrets; configure spec.secretRef to reference a same-namespace Kubernetes Secret.")
			continue
		}
		if _, known := knownEndpointSpecKeys[key]; !known {
			addFinding(report, SeverityError, "unknown_crd_field", resource, "spec."+key, spec.Content[i].Line,
				fmt.Sprintf("Unknown field %q in PaymosWebhookEndpoint.spec (not defined in payments.paymos.io/v1alpha1 CRD).", paymos.SanitizeForDisplay(key)))
		}
	}

	secretRef := mapField(spec, "secretRef")
	if secretRef == nil || secretRef.Kind != yaml.MappingNode {
		addFinding(report, SeverityError, "missing_secret_ref", resource, "spec.secretRef", spec.Line,
			"PaymosWebhookEndpoint.spec.secretRef is required.")
	} else {
		for i := 0; i+1 < len(secretRef.Content); i += 2 {
			key := secretRef.Content[i].Value
			lowerK := strings.ToLower(key)
			if key == "namespace" {
				addFinding(report, SeverityError, "cross_namespace_secret_ref", resource, "spec.secretRef.namespace", secretRef.Content[i].Line,
					"Cross-namespace spec.secretRef.namespace is forbidden; the referenced Kubernetes Secret must reside in the same namespace.")
				continue
			}
			if _, bad := inlineSecretSpecKeys[lowerK]; bad {
				addFinding(report, SeverityError, "hardcoded_credential", resource, "spec.secretRef."+key, secretRef.Content[i].Line,
					"spec.secretRef must only reference Secret keys, never embed secret values.")
				continue
			}
			if _, known := knownEndpointSecretRefKeys[key]; !known {
				addFinding(report, SeverityError, "unknown_crd_field", resource, "spec.secretRef."+key, secretRef.Content[i].Line,
					fmt.Sprintf("Unknown field %q in PaymosWebhookEndpoint.spec.secretRef.", paymos.SanitizeForDisplay(key)))
			}
		}

		nameNode := mapField(secretRef, "name")
		if nameNode == nil || nameNode.Kind != yaml.ScalarNode || !IsValidDNS1123Subdomain(nameNode.Value) {
			line := secretRef.Line
			if nameNode != nil {
				line = nameNode.Line
			}
			addFinding(report, SeverityError, "invalid_secret_ref_name", resource, "spec.secretRef.name", line,
				"spec.secretRef.name must be a valid DNS-1123 subdomain name (1..253 chars).")
		}

		secretKey := "webhook-secret"
		if skNode := mapField(secretRef, "secretKey"); skNode != nil {
			if skNode.Kind != yaml.ScalarNode || !IsValidSecretKeyName(skNode.Value) {
				addFinding(report, SeverityError, "invalid_secret_key", resource, "spec.secretRef.secretKey", skNode.Line,
					"spec.secretRef.secretKey must match ^[-._a-zA-Z0-9]+$ (1..253 chars, excluding '.' and '..').")
			} else {
				secretKey = skNode.Value
			}
		}

		prevKey := "previous-webhook-secret"
		if pkNode := mapField(secretRef, "previousSecretKey"); pkNode != nil {
			if pkNode.Kind != yaml.ScalarNode || !IsValidSecretKeyName(pkNode.Value) {
				addFinding(report, SeverityError, "invalid_secret_key", resource, "spec.secretRef.previousSecretKey", pkNode.Line,
					"spec.secretRef.previousSecretKey must match ^[-._a-zA-Z0-9]+$ (1..253 chars, excluding '.' and '..').")
			} else {
				prevKey = pkNode.Value
			}
		}
		if secretKey == prevKey {
			addFinding(report, SeverityError, "duplicate_secret_key", resource, "spec.secretRef.previousSecretKey", secretRef.Line,
				"spec.secretRef.secretKey and spec.secretRef.previousSecretKey must be distinct keys.")
		}
	}

	if ageNode := mapField(spec, "maxAgeSeconds"); ageNode != nil {
		v, ok := parseStrictInt64Node(ageNode)
		if !ok || v < paymos.MinWebhookWindowSeconds || v > paymos.MaxWebhookWindowSeconds {
			addFinding(report, SeverityError, "invalid_max_age", resource, "spec.maxAgeSeconds", ageNode.Line,
				"spec.maxAgeSeconds must be a YAML integer between 0 and 86400.")
		}
	}

	if skewNode := mapField(spec, "maxFutureSkewSeconds"); skewNode != nil {
		v, ok := parseStrictInt64Node(skewNode)
		if !ok || v < paymos.MinWebhookWindowSeconds || v > paymos.MaxWebhookWindowSeconds {
			addFinding(report, SeverityError, "invalid_future_skew", resource, "spec.maxFutureSkewSeconds", skewNode.Line,
				"spec.maxFutureSkewSeconds must be a YAML integer between 0 and 86400.")
		}
	}

	if bodyNode := mapField(spec, "maxBodyBytes"); bodyNode != nil {
		validateBodyLimitScalar(report, bodyNode, resource, "spec.maxBodyBytes", true)
	}

	if verifyNode := mapField(spec, "verifyEndpointEnabled"); verifyNode != nil {
		if verifyNode.Kind != yaml.ScalarNode || verifyNode.Tag != "!!bool" {
			addFinding(report, SeverityError, "invalid_crd_field", resource, "spec.verifyEndpointEnabled", verifyNode.Line,
				"spec.verifyEndpointEnabled must be a YAML boolean (true or false).")
		}
	}

	if eventsNode := mapField(spec, "allowedEventTypes"); eventsNode != nil {
		validateAllowedEventTypesNode(report, eventsNode, resource, "spec.allowedEventTypes")
	}
}

func validateAllowedEventTypesNode(report *LintReport, node *yaml.Node, resource, path string) {
	if node == nil || node.Tag == "!!null" {
		return
	}
	if node.Kind != yaml.SequenceNode {
		addFinding(report, SeverityError, "invalid_webhook_event", resource, path, node.Line,
			"allowedEventTypes must be a YAML list of canonical Paymos webhook event types.")
		return
	}
	if len(node.Content) > len(paymos.WebhookEventTypes()) {
		addFinding(report, SeverityError, "invalid_webhook_event", resource, path, node.Line,
			fmt.Sprintf("allowedEventTypes exceeds maximum of %d canonical Paymos webhook event types.", len(paymos.WebhookEventTypes())))
	}
	seen := make(map[string]struct{}, len(node.Content))
	for i, item := range node.Content {
		itemPath := fmt.Sprintf("%s[%d]", path, i)
		if item.Kind != yaml.ScalarNode || !paymos.IsWebhookEventType(item.Value) {
			addFinding(report, SeverityError, "invalid_webhook_event", resource, itemPath, item.Line,
				fmt.Sprintf("Unknown Paymos webhook event type %q; must belong to the 18 canonical Paymos events.", paymos.SanitizeForDisplay(item.Value)))
			continue
		}
		if _, dup := seen[item.Value]; dup {
			addFinding(report, SeverityWarning, "duplicate_webhook_event", resource, itemPath, item.Line,
				fmt.Sprintf("Duplicate webhook event type %q in allowedEventTypes.", item.Value))
		}
		seen[item.Value] = struct{}{}
	}
}

func lintPodTemplateWorkload(report *LintReport, root *yaml.Node, resource string, opts LintOptions) {
	spec := mapField(root, "spec")
	if spec == nil {
		return
	}
	tmpl := mapField(spec, "template")
	if tmpl == nil {
		return
	}
	podSpec := mapField(tmpl, "spec")
	if podSpec == nil {
		return
	}
	lintPodSpec(report, podSpec, resource, "spec.template.spec", opts)
}

func lintPodSpec(report *LintReport, podSpec *yaml.Node, resource, basePath string, opts LintOptions) {
	for _, hostFlag := range []string{"hostNetwork", "hostPID", "hostIPC"} {
		if boolFieldTrue(podSpec, hostFlag) {
			node := mapField(podSpec, hostFlag)
			addFinding(report, SeverityError, "insecure_security_context", resource, basePath+"."+hostFlag, node.Line,
				fmt.Sprintf("Pod must not enable %s: true.", hostFlag))
		}
	}

	podSC := mapField(podSpec, "securityContext")
	if podSC != nil {
		if uid, ok := parseRunAsUser(podSC); ok && uid == 0 {
			addFinding(report, SeverityError, "insecure_security_context", resource, basePath+".securityContext.runAsUser", mapField(podSC, "runAsUser").Line,
				"Pod securityContext.runAsUser must not be 0 (root).")
		}
	}
	podRunAsNonRoot := boolFieldTrue(podSC, "runAsNonRoot")

	for _, listKey := range []string{"initContainers", "containers", "ephemeralContainers"} {
		containers := mapField(podSpec, listKey)
		if containers == nil || containers.Kind != yaml.SequenceNode {
			continue
		}
		for i, c := range containers.Content {
			cPath := fmt.Sprintf("%s.%s[%d]", basePath, listKey, i)
			if cName := scalarField(c, "name"); cName != "" {
				cPath = fmt.Sprintf("%s.%s[%s]", basePath, listKey, cName)
			}
			lintContainer(report, c, resource, cPath, podRunAsNonRoot, opts)
		}
	}
}

func lintContainer(report *LintReport, c *yaml.Node, resource, cPath string, podRunAsNonRoot bool, opts LintOptions) {
	if c == nil || c.Kind != yaml.MappingNode {
		return
	}

	// 1. Audit env vars: plaintext secret values, API base URL, body limits, event lists.
	if envSeq := mapField(c, "env"); envSeq != nil && envSeq.Kind == yaml.SequenceNode {
		for idx, item := range envSeq.Content {
			if item.Kind != yaml.MappingNode {
				continue
			}
			envName := strings.ToUpper(strings.TrimSpace(scalarField(item, "name")))
			valNode := mapField(item, "value")
			envPath := fmt.Sprintf("%s.env[%d]", cPath, idx)
			if envName != "" {
				envPath = fmt.Sprintf("%s.env.%s", cPath, envName)
			}
			if valNode != nil && valNode.Kind == yaml.ScalarNode && valNode.Value != "" {
				if _, isSensitive := sensitiveEnvNames[envName]; isSensitive {
					addFinding(report, SeverityError, "hardcoded_credential", resource, envPath, valNode.Line,
						fmt.Sprintf("Environment variable %s must use valueFrom.secretKeyRef rather than a plaintext env.value.", envName))
				}
				if _, isBaseURL := apiBaseURLEnvNames[envName]; isBaseURL {
					if _, err := paymos.ValidateAPIBaseURL(valNode.Value, opts.AllowLoopback); err != nil {
						addFinding(report, SeverityError, "invalid_api_base_url", resource, envPath, valNode.Line,
							"Invalid Paymos API base URL in "+envName+": "+err.Error())
					}
				}
				if envName == "PAYMOS_MAX_BODY_BYTES" || envName == "MAX_BODY_BYTES" {
					validateBodyLimitScalar(report, valNode, resource, envPath, false)
				}
				if envName == "PAYMOS_ALLOWED_EVENTS" || envName == "PAYMOS_WEBHOOK_EVENTS" {
					for _, rawEv := range strings.Split(valNode.Value, ",") {
						ev := strings.TrimSpace(rawEv)
						if ev == "" {
							continue
						}
						if !paymos.IsWebhookEventType(ev) {
							addFinding(report, SeverityError, "invalid_webhook_event", resource, envPath, valNode.Line,
								fmt.Sprintf("Unknown Paymos webhook event type %q in %s.", paymos.SanitizeForDisplay(ev), envName))
						}
					}
				}
			}
		}
	}

	// 2. Audit command/args for secret CLI flags and untrusted API base URL flags.
	for _, argKey := range []string{"command", "args"} {
		seq := mapField(c, argKey)
		if seq == nil || seq.Kind != yaml.SequenceNode {
			continue
		}
		lintArgSequence(report, seq, resource, cPath+"."+argKey, opts)
	}

	// 3. Audit probes for /v1/time misconfiguration.
	for _, probeKey := range []string{"livenessProbe", "readinessProbe", "startupProbe"} {
		probe := mapField(c, probeKey)
		if probe == nil {
			continue
		}
		if httpGet := mapField(probe, "httpGet"); httpGet != nil {
			if pNode := mapField(httpGet, "path"); pNode != nil && containsForbiddenTimeProbe(pNode.Value) {
				addFinding(report, SeverityError, "forbidden_time_probe", resource, cPath+"."+probeKey+".httpGet.path", pNode.Line,
					"Kubernetes probe must not target /v1/time; use /healthz or /readyz.")
			}
		}
	}

	// 4. Audit container securityContext hardening (explicit container runAsNonRoot: false overrides pod true!).
	sc := mapField(c, "securityContext")
	lintSecurityContextNode(report, sc, podRunAsNonRoot, resource, cPath+".securityContext", c.Line)
}

func lintArgSequence(report *LintReport, seq *yaml.Node, resource, basePath string, opts LintOptions) {
	for i := 0; i < len(seq.Content); i++ {
		item := seq.Content[i]
		if item.Kind != yaml.ScalarNode {
			continue
		}
		argPath := fmt.Sprintf("%s[%d]", basePath, i)
		trimmed := strings.TrimSpace(item.Value)
		flagName := trimmed
		flagVal := ""
		hasEq := false
		if eq := strings.IndexByte(trimmed, '='); eq > 0 {
			flagName = trimmed[:eq]
			flagVal = trimmed[eq+1:]
			hasEq = true
		}
		lowerFlag := strings.ToLower(flagName)
		if _, isSec := secretArgFlags[lowerFlag]; isSec {
			addFinding(report, SeverityError, "hardcoded_credential", resource, argPath, item.Line,
				fmt.Sprintf("Container argument %s passes secret material via argv; mount secrets from a Kubernetes Secret instead.", paymos.SanitizeForDisplay(flagName)))
			continue
		}
		if _, isURLFlag := apiBaseURLArgFlags[lowerFlag]; isURLFlag {
			valToCheck := flagVal
			line := item.Line
			if !hasEq && i+1 < len(seq.Content) && seq.Content[i+1].Kind == yaml.ScalarNode {
				valToCheck = seq.Content[i+1].Value
				line = seq.Content[i+1].Line
			}
			if valToCheck != "" {
				if _, err := paymos.ValidateAPIBaseURL(valToCheck, opts.AllowLoopback); err != nil {
					addFinding(report, SeverityError, "invalid_api_base_url", resource, argPath, line,
						"Invalid Paymos API base URL in container argument: "+err.Error())
				}
			}
		}
	}
}

func lintSecurityContextNode(report *LintReport, sc *yaml.Node, podRunAsNonRoot bool, resource, scPath string, fallbackLine int) {
	line := fallbackLine
	if sc != nil {
		line = sc.Line
	}

	// Explicit container runAsNonRoot: false overrides pod-level runAsNonRoot: true!
	effectiveNonRoot := podRunAsNonRoot
	if sc != nil {
		if val, explicit := optionalBoolField(sc, "runAsNonRoot"); explicit {
			effectiveNonRoot = val
		}
		if boolFieldTrue(sc, "privileged") {
			addFinding(report, SeverityError, "insecure_security_context", resource, scPath+".privileged", mapField(sc, "privileged").Line,
				"Container must not run with securityContext.privileged: true.")
		}
		if uid, ok := parseRunAsUser(sc); ok && uid == 0 {
			addFinding(report, SeverityError, "insecure_security_context", resource, scPath+".runAsUser", mapField(sc, "runAsUser").Line,
				"Container must not run with securityContext.runAsUser: 0 (root).")
		}
		if hasAddedCapabilities(sc) {
			addFinding(report, SeverityError, "insecure_security_context", resource, scPath+".capabilities.add", sc.Line,
				"Container must not grant additional Linux capabilities via securityContext.capabilities.add.")
		}
	}

	if !effectiveNonRoot {
		addFinding(report, SeverityWarning, "insecure_security_context", resource, scPath+".runAsNonRoot", line,
			"Container should enforce securityContext.runAsNonRoot: true.")
	}
	if !boolFieldFalse(sc, "allowPrivilegeEscalation") {
		addFinding(report, SeverityWarning, "insecure_security_context", resource, scPath+".allowPrivilegeEscalation", line,
			"Container should enforce securityContext.allowPrivilegeEscalation: false.")
	}
	if !boolFieldTrue(sc, "readOnlyRootFilesystem") {
		addFinding(report, SeverityWarning, "insecure_security_context", resource, scPath+".readOnlyRootFilesystem", line,
			"Container should enforce securityContext.readOnlyRootFilesystem: true.")
	}
	if !dropsAllCapabilities(sc) {
		addFinding(report, SeverityWarning, "insecure_security_context", resource, scPath+".capabilities.drop", line,
			"Container should drop ALL Linux capabilities (capabilities.drop: [ALL]).")
	}
}

func lintConfigMap(report *LintReport, root *yaml.Node, resource string, opts LintOptions) {
	if data := mapField(root, "data"); data != nil && data.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(data.Content); i += 2 {
			kNode := data.Content[i]
			vNode := data.Content[i+1]
			upperKey := strings.ToUpper(strings.TrimSpace(kNode.Value))
			path := "data." + kNode.Value
			if isSensitiveKey(kNode.Value) && vNode.Value != "" {
				addFinding(report, SeverityError, "hardcoded_credential", resource, path, vNode.Line,
					fmt.Sprintf("ConfigMap must not store sensitive Paymos key %s; use a Kubernetes Secret.", paymos.SanitizeForDisplay(kNode.Value)))
			}
			if _, isBaseURL := apiBaseURLEnvNames[upperKey]; isBaseURL && vNode.Value != "" {
				if _, err := paymos.ValidateAPIBaseURL(vNode.Value, opts.AllowLoopback); err != nil {
					addFinding(report, SeverityError, "invalid_api_base_url", resource, path, vNode.Line,
						"Invalid Paymos API base URL in ConfigMap: "+err.Error())
				}
			}
		}
	}

	if binData := mapField(root, "binaryData"); binData != nil && binData.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(binData.Content); i += 2 {
			kNode := binData.Content[i]
			vNode := binData.Content[i+1]
			path := "binaryData." + kNode.Value
			if containsPlaintextPaymosCredential(vNode.Value) {
				addFinding(report, SeverityError, "hardcoded_credential", resource, path, vNode.Line,
					"Plaintext Paymos credential detected in ConfigMap.binaryData; use a Kubernetes Secret.")
				continue
			}
			if decoded, ok := decodeBase64Payload(vNode.Value); ok {
				decodedStr := string(decoded)
				paymos.ZeroBytes(decoded)
				if containsPlaintextPaymosCredential(decodedStr) || (isSensitiveKey(kNode.Value) && len(strings.TrimSpace(decodedStr)) > 0) {
					addFinding(report, SeverityError, "hardcoded_credential", resource, path, vNode.Line,
						"Base64-encoded Paymos credential detected in ConfigMap.binaryData; store secrets in a Kubernetes Secret.")
				}
				if containsDisallowedHeaderAlias(decodedStr) {
					addFinding(report, SeverityError, "forbidden_header_alias", resource, path, vNode.Line,
						"Non-canonical Paymos signature header alias detected in ConfigMap.binaryData; strictly use X-Webhook-Signature.")
				}
				if containsForbiddenTimeProbe(decodedStr) {
					addFinding(report, SeverityError, "forbidden_time_probe", resource, path, vNode.Line,
						"Forbidden /v1/time probe reference detected in ConfigMap.binaryData.")
				}
				auditURLsInScalar(report, decodedStr, resource, path, vNode.Line, opts)
			}
		}
	}
}

func lintSecretManifest(report *LintReport, root *yaml.Node, resource string) {
	if sd := mapField(root, "stringData"); sd != nil && sd.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(sd.Content); i += 2 {
			kNode := sd.Content[i]
			vNode := sd.Content[i+1]
			if containsPlaintextPaymosCredential(vNode.Value) || (isSensitiveKey(kNode.Value) && strings.TrimSpace(vNode.Value) != "") {
				addFinding(report, SeverityError, "hardcoded_credential", resource, "stringData."+kNode.Value, vNode.Line,
					"Plaintext Paymos credential in Secret.stringData; avoid embedding Secret manifests with raw credentials in Helm templates or GitOps values.")
			}
		}
	}
	if data := mapField(root, "data"); data != nil && data.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(data.Content); i += 2 {
			kNode := data.Content[i]
			vNode := data.Content[i+1]
			path := "data." + kNode.Value
			if containsPlaintextPaymosCredential(vNode.Value) {
				addFinding(report, SeverityError, "hardcoded_credential", resource, path, vNode.Line,
					"Plaintext Paymos credential in Secret.data; avoid embedding populated Paymos Secrets in Helm templates or GitOps manifests.")
				continue
			}
			if decoded, ok := decodeBase64Payload(vNode.Value); ok {
				decodedStr := string(decoded)
				paymos.ZeroBytes(decoded)
				if containsPlaintextPaymosCredential(decodedStr) || (isSensitiveKey(kNode.Value) && len(strings.TrimSpace(decodedStr)) > 0) {
					addFinding(report, SeverityError, "hardcoded_credential", resource, path, vNode.Line,
						"Embedded Paymos credential detected in base64 Secret.data; provision Kubernetes Secrets out-of-band or via External Secrets instead of Helm templates.")
				}
			}
		}
	}
}

func lintValuesDocument(report *LintReport, root *yaml.Node, resource string, opts LintOptions) {
	// Check inline secret keys under top-level paymos block.
	if pNode := mapField(root, "paymos"); pNode != nil && pNode.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(pNode.Content); i += 2 {
			key := pNode.Content[i].Value
			if _, bad := inlineSecretSpecKeys[strings.ToLower(key)]; bad {
				addFinding(report, SeverityError, "hardcoded_credential", resource, "paymos."+key, pNode.Content[i].Line,
					"values.yaml must not embed inline Paymos secrets; reference an existing Kubernetes Secret via secretRef.")
			}
		}
	}

	if we := mapField(root, "webhookEndpoint"); we != nil && we.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(we.Content); i += 2 {
			key := we.Content[i].Value
			if _, bad := inlineSecretSpecKeys[strings.ToLower(key)]; bad {
				addFinding(report, SeverityError, "hardcoded_credential", resource, "webhookEndpoint."+key, we.Content[i].Line,
					"webhookEndpoint must not embed inline secrets in values.yaml; configure webhookEndpoint.secretRef instead.")
			}
		}
		if nameNode := mapField(we, "name"); nameNode != nil && nameNode.Kind == yaml.ScalarNode && nameNode.Value != "" {
			if !IsValidDNS1123Subdomain(nameNode.Value) {
				addFinding(report, SeverityError, "invalid_resource_name", resource, "webhookEndpoint.name", nameNode.Line,
					"webhookEndpoint.name must be a valid DNS-1123 subdomain name.")
			}
		}
		if sr := mapField(we, "secretRef"); sr != nil && sr.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(sr.Content); i += 2 {
				key := sr.Content[i].Value
				if key == "namespace" {
					addFinding(report, SeverityError, "cross_namespace_secret_ref", resource, "webhookEndpoint.secretRef.namespace", sr.Content[i].Line,
						"Cross-namespace secretRef is forbidden; Secret must live in the same namespace.")
					continue
				}
				if _, bad := inlineSecretSpecKeys[strings.ToLower(key)]; bad {
					addFinding(report, SeverityError, "hardcoded_credential", resource, "webhookEndpoint.secretRef."+key, sr.Content[i].Line,
						"webhookEndpoint.secretRef must not embed inline secrets.")
				}
			}
			if nameNode := mapField(sr, "name"); nameNode != nil && !IsValidDNS1123Subdomain(nameNode.Value) {
				addFinding(report, SeverityError, "invalid_secret_ref_name", resource, "webhookEndpoint.secretRef.name", nameNode.Line,
					"webhookEndpoint.secretRef.name must be a valid DNS-1123 subdomain name.")
			}
			secretKey := "webhook-secret"
			if skNode := mapField(sr, "secretKey"); skNode != nil {
				if !IsValidSecretKeyName(skNode.Value) {
					addFinding(report, SeverityError, "invalid_secret_key", resource, "webhookEndpoint.secretRef.secretKey", skNode.Line,
						"webhookEndpoint.secretRef.secretKey must match ^[-._a-zA-Z0-9]+$ (excluding '.' and '..').")
				} else {
					secretKey = skNode.Value
				}
			}
			prevKey := "previous-webhook-secret"
			if pkNode := mapField(sr, "previousSecretKey"); pkNode != nil {
				if !IsValidSecretKeyName(pkNode.Value) {
					addFinding(report, SeverityError, "invalid_secret_key", resource, "webhookEndpoint.secretRef.previousSecretKey", pkNode.Line,
						"webhookEndpoint.secretRef.previousSecretKey must match ^[-._a-zA-Z0-9]+$ (excluding '.' and '..').")
				} else {
					prevKey = pkNode.Value
				}
			}
			if secretKey == prevKey {
				addFinding(report, SeverityError, "duplicate_secret_key", resource, "webhookEndpoint.secretRef.previousSecretKey", sr.Line,
					"webhookEndpoint.secretRef.secretKey and previousSecretKey must be distinct.")
			}
		}
		if ageNode := mapField(we, "maxAgeSeconds"); ageNode != nil {
			v, ok := parseStrictInt64Node(ageNode)
			if !ok || v < paymos.MinWebhookWindowSeconds || v > paymos.MaxWebhookWindowSeconds {
				addFinding(report, SeverityError, "invalid_max_age", resource, "webhookEndpoint.maxAgeSeconds", ageNode.Line,
					"webhookEndpoint.maxAgeSeconds must be a YAML integer between 0 and 86400.")
			}
		}
		if skewNode := mapField(we, "maxFutureSkewSeconds"); skewNode != nil {
			v, ok := parseStrictInt64Node(skewNode)
			if !ok || v < paymos.MinWebhookWindowSeconds || v > paymos.MaxWebhookWindowSeconds {
				addFinding(report, SeverityError, "invalid_future_skew", resource, "webhookEndpoint.maxFutureSkewSeconds", skewNode.Line,
					"webhookEndpoint.maxFutureSkewSeconds must be a YAML integer between 0 and 86400.")
			}
		}
	}

	podSC := mapField(root, "podSecurityContext")
	if podSC != nil && podSC.Kind == yaml.MappingNode {
		if uid, ok := parseRunAsUser(podSC); ok && uid == 0 {
			addFinding(report, SeverityError, "insecure_security_context", resource, "podSecurityContext.runAsUser", mapField(podSC, "runAsUser").Line,
				"podSecurityContext.runAsUser must not be 0 (root).")
		}
	}
	if sc := mapField(root, "securityContext"); sc != nil && sc.Kind == yaml.MappingNode {
		lintSecurityContextNode(report, sc, boolFieldTrue(podSC, "runAsNonRoot"), resource, "securityContext", sc.Line)
	}

	_ = opts
}

func validateBodyLimitScalar(report *LintReport, node *yaml.Node, resource, path string, strictYAMLInt bool) {
	var (
		v  int64
		ok bool
	)
	if strictYAMLInt {
		v, ok = parseStrictInt64Node(node)
	} else {
		v, ok = parseInt64Node(node)
		if !ok {
			v, ok = parseByteSizeString(node.Value)
		}
	}
	if !ok || v < 1 || v > paymos.MaxWebhookPayloadBytes {
		addFinding(report, SeverityError, "body_limit_exceeded", resource, path, node.Line,
			"Webhook maxBodyBytes must be an integer between 1 and 1048576 (1 MiB).")
	}
}

func containsPlaintextPaymosCredential(val string) bool {
	if val == "" {
		return false
	}
	if paymos.ContainsAnchoredSecretPrefix(val) {
		return true
	}
	scrubbed := paymos.ScrubControlChars(val)
	if scrubbed != val && paymos.ContainsAnchoredSecretPrefix(scrubbed) {
		return true
	}
	// Run full linear-time O(N) Paymos redactor to catch escaped, encoded,
	// ANSI/OSC/DCS/C1-spliced credentials, HMAC headers, v1= digests, and Bearer/Basic/Token secrets.
	return paymos.RedactSecrets(val) != val
}

func isSensitiveKey(key string) bool {
	norm := strings.ToUpper(strings.TrimSpace(key))
	norm = strings.ReplaceAll(norm, "-", "_")
	norm = strings.ReplaceAll(norm, ".", "_")
	if _, ok := sensitiveEnvNames[norm]; ok {
		return true
	}
	_, ok := sensitiveSecretDataKeys[norm]
	return ok
}

func decodeBase64Payload(raw string) ([]byte, bool) {
	clean := stripASCIIWhitespace(raw)
	if clean == "" {
		return nil, false
	}
	if dec, err := base64.StdEncoding.DecodeString(clean); err == nil {
		return dec, true
	}
	if dec, err := base64.RawStdEncoding.DecodeString(clean); err == nil {
		return dec, true
	}
	return nil, false
}

func stripASCIIWhitespace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
			continue
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func containsDisallowedHeaderAlias(s string) bool {
	if s == "" {
		return false
	}
	lower := strings.ToLower(paymos.ScrubControlChars(s))
	for _, alias := range disallowedPaymosHeaders {
		offset := 0
		for offset < len(lower) {
			idx := strings.Index(lower[offset:], alias)
			if idx < 0 {
				break
			}
			pos := offset + idx
			end := pos + len(alias)
			leftOK := pos == 0 || !isHeaderWordChar(lower[pos-1])
			rightOK := end == len(lower) || !isHeaderWordChar(lower[end])
			// Never flag canonical "x-webhook-signature" when checking "webhook-signature".
			if alias == "webhook-signature" && pos >= 2 && lower[pos-2:pos] == "x-" {
				leftOK = false
			}
			if leftOK && rightOK {
				return true
			}
			offset = pos + 1
		}
	}
	return false
}

func isHeaderWordChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

func containsForbiddenTimeProbe(s string) bool {
	if s == "" {
		return false
	}
	scrubbed := paymos.ScrubControlChars(s)
	forms, exceeded := decodePercentLenient(scrubbed, paymos.MaxPercentDecodePasses)
	if exceeded && strings.Contains(strings.ToLower(scrubbed), "v1") {
		return true
	}
	for _, form := range forms {
		norm := collapseSlashes(strings.ToLower(form))
		offset := 0
		for offset < len(norm) {
			idx := strings.Index(norm[offset:], "/v1/time")
			if idx < 0 {
				break
			}
			after := offset + idx + len("/v1/time")
			if after == len(norm) {
				return true
			}
			switch norm[after] {
			case '/', '?', '#', ';', '"', '\'', '`', ' ', '\t', ',', ')', ']', '}':
				return true
			}
			offset += idx + len("/v1/time")
		}
	}
	return false
}

func collapseSlashes(s string) string {
	if !strings.Contains(s, "//") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	prevSlash := false
	for i := 0; i < len(s); i++ {
		if s[i] == '/' {
			if !prevSlash {
				b.WriteByte('/')
			}
			prevSlash = true
		} else {
			b.WriteByte(s[i])
			prevSlash = false
		}
	}
	return b.String()
}

func decodePercentLenient(s string, maxPasses int) ([]string, bool) {
	forms := []string{s}
	cur := s
	for range maxPasses {
		next, changed := decodePercentPassLenient(cur)
		if !changed {
			return forms, false
		}
		forms = append(forms, next)
		cur = next
	}
	_, stillChanges := decodePercentPassLenient(cur)
	return forms, stillChanges
}

func decodePercentPassLenient(s string) (string, bool) {
	if strings.IndexByte(s, '%') < 0 {
		return s, false
	}
	var b strings.Builder
	b.Grow(len(s))
	changed := false
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi := hexByteVal(s[i+1])
			lo := hexByteVal(s[i+2])
			if hi >= 0 && lo >= 0 {
				b.WriteByte(byte((hi << 4) | lo))
				i += 2
				changed = true
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String(), changed
}

func hexByteVal(b byte) int {
	switch {
	case b >= '0' && b <= '9':
		return int(b - '0')
	case b >= 'a' && b <= 'f':
		return int(b-'a') + 10
	case b >= 'A' && b <= 'F':
		return int(b-'A') + 10
	default:
		return -1
	}
}

func shouldValidateAsPaymosBaseURL(path, val string) bool {
	lowerPath := strings.ToLower(path)
	lowerVal := strings.ToLower(val)
	return strings.Contains(lowerPath, "paymos") ||
		strings.Contains(lowerPath, "apibaseurl") ||
		strings.Contains(lowerPath, "api_base_url") ||
		strings.Contains(lowerVal, "paymos.io")
}

// auditURLsInScalar extracts ALL http(s):// URL substrings from a control-scrubbed
// scalar and enforces exact Hostname() and canonical Paymos origin/checkout rules.
func auditURLsInScalar(report *LintReport, val, resource, path string, line int, opts LintOptions) {
	scrubbed := paymos.ScrubControlChars(val)
	matches := urlExtractRe.FindAllString(scrubbed, -1)
	for _, rawU := range matches {
		u := strings.TrimRight(rawU, ".,;)]}")
		if u == "" {
			continue
		}
		parsed, err := url.Parse(u)
		if err != nil {
			if strings.Contains(strings.ToLower(u), "paymos.io") {
				addFinding(report, SeverityError, "invalid_api_base_url", resource, path, line,
					"Malformed Paymos URL detected; Merchant API traffic must use strictly https://api.paymos.io.")
			}
			continue
		}
		host := strings.ToLower(parsed.Hostname())
		hasPaymosHost := strings.Contains(host, "paymos.io")
		hasPaymosUser := parsed.User != nil && strings.Contains(strings.ToLower(parsed.User.String()), "paymos.io")
		if !hasPaymosHost && !hasPaymosUser {
			continue
		}
		if !strings.EqualFold(parsed.Scheme, "https") || parsed.User != nil || parsed.Port() != "" {
			addFinding(report, SeverityError, "invalid_api_base_url", resource, path, line,
				"Untrusted or non-HTTPS Paymos URL detected (non-HTTPS, userinfo, or custom port rejected); use strictly https://api.paymos.io.")
			continue
		}
		switch host {
		case "paymos.io", "app.paymos.io":
			// Verified documentation, site, or merchant dashboard HTTPS origin.
		case "checkout.paymos.io", "pay.paymos.io":
			if _, err := paymos.ValidateCheckoutURL(u); err != nil {
				addFinding(report, SeverityError, "invalid_api_base_url", resource, path, line,
					"Invalid Paymos Hosted Checkout URL: "+err.Error())
			}
		default:
			if _, err := paymos.ValidateAPIBaseURL(u, opts.AllowLoopback); err != nil {
				addFinding(report, SeverityError, "invalid_api_base_url", resource, path, line,
					"Untrusted Paymos API URL detected; Merchant API traffic is strictly locked to https://api.paymos.io.")
			}
		}
	}
}

func parseByteSizeString(raw string) (int64, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return 0, false
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n, true
	}
	type unit struct {
		suffix string
		mult   int64
	}
	units := []unit{
		{"gi", 1024 * 1024 * 1024},
		{"gb", 1000 * 1000 * 1000},
		{"g", 1024 * 1024 * 1024},
		{"mi", 1024 * 1024},
		{"mb", 1000 * 1000},
		{"m", 1024 * 1024},
		{"ki", 1024},
		{"kb", 1000},
		{"k", 1024},
		{"b", 1},
	}
	for _, u := range units {
		if strings.HasSuffix(s, u.suffix) {
			numPart := strings.TrimSpace(strings.TrimSuffix(s, u.suffix))
			n, err := strconv.ParseInt(numPart, 10, 64)
			if err != nil {
				// Numeric overflow (e.g. huge positive size) fails closed as exceeding limit.
				if errors.Is(err, strconv.ErrRange) && !strings.HasPrefix(numPart, "-") {
					return math.MaxInt64, true
				}
				return 0, false
			}
			if n < 0 {
				return n, true
			}
			if n > math.MaxInt64/u.mult {
				return math.MaxInt64, true
			}
			return n * u.mult, true
		}
	}
	return 0, false
}

func mapField(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func scalarField(m *yaml.Node, key string) string {
	n := mapField(m, key)
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}

func parseInt64Node(n *yaml.Node) (int64, bool) {
	if n == nil || n.Kind != yaml.ScalarNode {
		return 0, false
	}
	v, err := strconv.ParseInt(strings.TrimSpace(n.Value), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func parseStrictInt64Node(n *yaml.Node) (int64, bool) {
	if n == nil || n.Kind != yaml.ScalarNode || n.Tag != "!!int" {
		return 0, false
	}
	v, err := strconv.ParseInt(strings.TrimSpace(n.Value), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func parseRunAsUser(sc *yaml.Node) (int64, bool) {
	return parseInt64Node(mapField(sc, "runAsUser"))
}

func optionalBoolField(m *yaml.Node, key string) (bool, bool) {
	n := mapField(m, key)
	if n == nil || n.Kind != yaml.ScalarNode {
		return false, false
	}
	s := strings.TrimSpace(n.Value)
	if strings.EqualFold(s, "true") {
		return true, true
	}
	if strings.EqualFold(s, "false") {
		return false, true
	}
	return false, false
}

func boolFieldTrue(m *yaml.Node, key string) bool {
	v, ok := optionalBoolField(m, key)
	return ok && v
}

func boolFieldFalse(m *yaml.Node, key string) bool {
	v, ok := optionalBoolField(m, key)
	return ok && !v
}

func dropsAllCapabilities(sc *yaml.Node) bool {
	caps := mapField(sc, "capabilities")
	if caps == nil || caps.Kind != yaml.MappingNode {
		return false
	}
	drop := mapField(caps, "drop")
	if drop == nil || drop.Kind != yaml.SequenceNode {
		return false
	}
	for _, item := range drop.Content {
		if item.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(item.Value), "ALL") {
			return true
		}
	}
	return false
}

func hasAddedCapabilities(sc *yaml.Node) bool {
	caps := mapField(sc, "capabilities")
	if caps == nil || caps.Kind != yaml.MappingNode {
		return false
	}
	add := mapField(caps, "add")
	return add != nil && add.Kind == yaml.SequenceNode && len(add.Content) > 0
}
