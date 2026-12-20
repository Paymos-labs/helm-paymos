# Security Policy

## Reporting a Vulnerability

Please report security issues privately to **security@paymos.io**. Do not open public GitHub issues for suspected security vulnerabilities.

Include:
- Affected version (`helm paymos version`) and OS/architecture.
- Steps to reproduce and minimal sanitized input (never send live `whsec_*`, `sk_live_*`, `pk_live_*`, or `rk_live_*` credentials).
- Impact assessment.

We acknowledge vulnerability reports within 2 business days and coordinate disclosure once a fix is verified.

## Security Design Invariants

- **No secrets in process arguments (`argv`):** `helm paymos verify-webhook` and `helm paymos rotate-manifest` reject `--secret` and `--previous-secret` flags and read secrets strictly from files (`--secret-file` / `--previous-secret-file`) or environment variables (`PAYMOS_WEBHOOK_SECRET` / `PAYMOS_WEBHOOK_SECRET_PREVIOUS`).
- **In-memory buffer zeroing:** Secret byte buffers and rendered Secret manifests are overwritten with zeros (`clear`) immediately after use.
- **Strict `0600` file permissions:** `helm paymos rotate-manifest --out` creates and enforces `0600` permissions before writing Secret YAML.
- **Constant-time fail-closed webhook verification:** Evaluates `hmac.Equal` across all configured `(secret, v1)` pairs without early exit, enforces a streaming 1 MiB body cap before full buffering, rejects non-identity `Content-Encoding`, rejects duplicate or non-canonical signature headers, and enforces timestamp windows in `[0, 86400]` seconds.
- **Linear-time `O(N)` fail-closed redaction:** Every diagnostic, error message, and RFC 9457 `ProblemDetails` field is scrubbed and redacted before reaching `stdout` or `stderr`.
- **Verified release downloads:** `scripts/install-binary.sh` downloads artifacts over TLS 1.2+ (`curl -fsSL --proto '=https' --tlsv1.2`) and enforces SHA-256 verification against `checksums.txt` before installing the binary.

For general support, contact **support@paymos.io**.
