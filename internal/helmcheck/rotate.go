package helmcheck

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"github.com/Paymos-labs/helm-paymos/internal/paymos"
)

const maxSecretFileBytes = int64(4096)

// RotateManifestOptions configures Kubernetes Secret generation for
// zero-downtime Paymos webhook signing secret rotation.
type RotateManifestOptions struct {
	Name               string
	Namespace          string
	SecretKey          string
	PreviousSecretKey  string
	SecretFile         string
	PreviousSecretFile string
}

// ReadSecretFile opens path once, verifies it is a regular non-directory file
// via f.Stat(), reads at most maxSecretFileBytes+1 bytes via io.LimitReader,
// strips at most one trailing LF/CRLF, validates whsec_*, and zeroes buffers on error.
func ReadSecretFile(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("secret file path is required")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("unable to open secret file")
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, errors.New("unable to inspect secret file")
	}
	if info.IsDir() || !info.Mode().IsRegular() {
		return nil, errors.New("secret file path must point to a regular file")
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxSecretFileBytes+1))
	if err != nil {
		paymos.ZeroBytes(raw)
		return nil, errors.New("unable to read secret file")
	}
	if int64(len(raw)) > maxSecretFileBytes {
		paymos.ZeroBytes(raw)
		return nil, errors.New("secret file exceeds maximum allowed size")
	}

	trimmed := trimSingleTrailingNewline(raw)
	if err := paymos.ValidateWebhookSecretBytes(trimmed); err != nil {
		paymos.ZeroBytes(raw)
		return nil, err
	}
	out := make([]byte, len(trimmed))
	copy(out, trimmed)
	paymos.ZeroBytes(raw)
	return out, nil
}

func trimSingleTrailingNewline(b []byte) []byte {
	if bytes.HasSuffix(b, []byte("\r\n")) {
		return b[:len(b)-2]
	}
	if bytes.HasSuffix(b, []byte("\n")) {
		return b[:len(b)-1]
	}
	return b
}

// BuildRotateSecretManifest validates primary and optional previous webhook
// signing secrets from files and renders a Kubernetes Opaque Secret YAML
// (using base64 data:) while zeroing intermediate secret byte buffers.
func BuildRotateSecretManifest(opts RotateManifestOptions) ([]byte, error) {
	if opts.Name == "" {
		opts.Name = "paymos-webhook-secret"
	}
	if opts.SecretKey == "" {
		opts.SecretKey = "webhook-secret"
	}
	if opts.PreviousSecretKey == "" {
		opts.PreviousSecretKey = "previous-webhook-secret"
	}
	if opts.SecretFile == "" {
		return nil, errors.New("--secret-file is required (secrets are never accepted via CLI flags)")
	}

	primary, err := ReadSecretFile(opts.SecretFile)
	if err != nil {
		return nil, fmt.Errorf("primary secret invalid: %s", err.Error())
	}
	defer paymos.ZeroBytes(primary)

	var previous []byte
	if opts.PreviousSecretFile != "" {
		previous, err = ReadSecretFile(opts.PreviousSecretFile)
		if err != nil {
			return nil, fmt.Errorf("previous secret invalid: %s", err.Error())
		}
		defer paymos.ZeroBytes(previous)
	}

	return RenderSecretManifestBytes(opts.Name, opts.Namespace, opts.SecretKey, opts.PreviousSecretKey, primary, previous)
}

// RenderSecretManifestBytes validates all identifiers and secret material and
// renders a Kubernetes v1/Secret YAML with YAML-quoted keys/scalars and base64 data.
func RenderSecretManifestBytes(name, namespace, secretKey, previousSecretKey string, primary, previous []byte) ([]byte, error) {
	if !IsValidDNS1123Subdomain(name) {
		return nil, errors.New("secret name must be a valid DNS-1123 subdomain")
	}
	if namespace != "" && !IsValidDNS1123Label(namespace) {
		return nil, errors.New("namespace must be a valid DNS-1123 label")
	}
	if !IsValidSecretKeyName(secretKey) {
		return nil, errors.New("secret-key must match ^[-._a-zA-Z0-9]+$ (excluding '.' and '..')")
	}
	if !IsValidSecretKeyName(previousSecretKey) {
		return nil, errors.New("previous-secret-key must match ^[-._a-zA-Z0-9]+$ (excluding '.' and '..')")
	}
	if secretKey == previousSecretKey {
		return nil, errors.New("secret-key and previous-secret-key must be distinct")
	}
	if err := paymos.ValidateWebhookSecretBytes(primary); err != nil {
		return nil, err
	}
	if len(previous) > 0 {
		if err := paymos.ValidateWebhookSecretBytes(previous); err != nil {
			return nil, err
		}
	}

	var buf bytes.Buffer
	buf.WriteString("apiVersion: v1\n")
	buf.WriteString("kind: Secret\n")
	buf.WriteString("metadata:\n")
	fmt.Fprintf(&buf, "  name: %s\n", strconv.Quote(name))
	if namespace != "" {
		fmt.Fprintf(&buf, "  namespace: %s\n", strconv.Quote(namespace))
	}
	buf.WriteString("  labels:\n")
	buf.WriteString("    app.kubernetes.io/part-of: \"paymos-webhook-receiver\"\n")
	buf.WriteString("    app.kubernetes.io/managed-by: \"helm-paymos\"\n")
	buf.WriteString("type: Opaque\n")
	buf.WriteString("data:\n")

	primaryB64 := make([]byte, base64.StdEncoding.EncodedLen(len(primary)))
	base64.StdEncoding.Encode(primaryB64, primary)
	fmt.Fprintf(&buf, "  %s: \"", strconv.Quote(secretKey))
	buf.Write(primaryB64)
	buf.WriteString("\"\n")
	paymos.ZeroBytes(primaryB64)

	if len(previous) > 0 {
		prevB64 := make([]byte, base64.StdEncoding.EncodedLen(len(previous)))
		base64.StdEncoding.Encode(prevB64, previous)
		fmt.Fprintf(&buf, "  %s: \"", strconv.Quote(previousSecretKey))
		buf.Write(prevB64)
		buf.WriteString("\"\n")
		paymos.ZeroBytes(prevB64)
	}

	return buf.Bytes(), nil
}

// WriteFileAtomicSafe rejects existing symlinks or non-regular files via os.Lstat,
// writes to a temp file in the destination directory with the requested mode,
// fsyncs, closes, and atomically renames into place (cleaning up on any error).
func WriteFileAtomicSafe(outPath string, data []byte, mode os.FileMode) error {
	if outPath == "" {
		return errors.New("output path is required")
	}
	if st, err := os.Lstat(outPath); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			return errors.New("output path must not be a symlink or non-regular file")
		}
	} else if !os.IsNotExist(err) {
		return errors.New("unable to inspect output path")
	}

	dir := filepath.Dir(outPath)
	tmp, err := os.CreateTemp(dir, ".helm-paymos-*.tmp")
	if err != nil {
		return errors.New("failed to create temporary output file")
	}
	tmpName := tmp.Name()
	cleanupTmp := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}

	if err := tmp.Chmod(mode); err != nil {
		cleanupTmp()
		return errors.New("failed to enforce permissions on temporary output file")
	}
	if _, err := tmp.Write(data); err != nil {
		cleanupTmp()
		return errors.New("failed to write output data")
	}
	if err := tmp.Sync(); err != nil {
		cleanupTmp()
		return errors.New("failed to sync output file")
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return errors.New("failed to close temporary output file")
	}
	if err := os.Rename(tmpName, outPath); err != nil {
		_ = os.Remove(tmpName)
		return errors.New("failed to atomically replace output file")
	}
	return nil
}

// WriteSecretManifestFile atomically writes rendered Secret YAML to outPath
// with strict 0600 permissions while rejecting symlinks/non-regular targets.
func WriteSecretManifestFile(outPath string, data []byte) error {
	return WriteFileAtomicSafe(outPath, data, 0o600)
}
