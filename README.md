# helm-paymos

Official Helm v3/v4 CLI plugin and companion Kubernetes Helm chart for [Paymos](https://paymos.io) — verifying `X-Webhook-Signature` deliveries offline, auditing Helm manifests and `values.yaml` against Paymos production security invariants, scaffolding `PaymosWebhookEndpoint` (`payments.paymos.io/v1alpha1`) custom resources, and generating zero-downtime secret rotation manifests.

Paymos is a custodial crypto payment processor with unified double-entry merchant balances per asset, accepting 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT` across 13 mainnet deposit networks and 11 withdrawal networks (`NEAR` and `SUI` are deposit-only).

## Installation

### Install as a Helm Plugin

```bash
helm plugin install https://github.com/Paymos-labs/helm-paymos
```

The install hook (`scripts/install-binary.sh`) downloads the matching release archive over TLS 1.2+ and verifies its SHA-256 digest against `checksums.txt` before installing `$HELM_PLUGIN_DIR/bin/helm-paymos`.

To build from local source during development:

```bash
HELM_PAYMOS_BUILD_FROM_SOURCE=1 ./scripts/install-binary.sh
```

## Subcommands

### 1. `helm paymos verify-webhook`

Verifies a Paymos `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}`) delivery offline in constant time across all configured `(secret, v1)` pairs with primary and optional previous `whsec_*` secrets:

```bash
helm paymos verify-webhook \
  --secret-file ./webhook.secret \
  --previous-secret-file ./previous-webhook.secret \
  --signature "t=1700000000,v1=<64-lower-hex>" \
  --body-file ./payload.json \
  --tolerance 300
```

Security properties:
- Reads signing secrets strictly from `--secret-file` / `--previous-secret-file` or `PAYMOS_WEBHOOK_SECRET` / `PAYMOS_WEBHOOK_SECRET_PREVIOUS` (CLI `--secret` flags are rejected to prevent process-list exposure) and zeroes secret byte buffers after use.
- Enforces a streaming 1 MiB (`1048576` bytes) body cap before full buffering.
- Rejects non-identity `Content-Encoding`, duplicate `X-Webhook-Signature` headers, non-canonical signature header aliases, leading-zero or non-positive timestamps, and uppercase hex digests.
- Supports `--tolerance 0..86400` (including exact-second `0`), `--now <unix>`, `--allowed-events <csv>`, repeatable `--http-header "Name: Value"`, and `--output json` (RFC 9457 `ProblemDetails` on failure).

### 2. `helm paymos lint`

Audits rendered Helm manifests (`helm template` piped via stdin `-` or saved to a file) and `values.yaml`:

```bash
helm template my-release ./charts/paymos-webhook-receiver | helm paymos lint -
helm paymos lint ./charts/paymos-webhook-receiver/values.yaml --output json
```

Checks enforced:
- Rejects plaintext Paymos credentials (`pk_live_`, `pk_test_`, `rk_live_`, `rk_test_`, `sk_live_`, `sk_test_`, `rs_live_`, `rs_test_`, `whsec_`, `wgt_`, HMAC headers, `v1=` digests) in `values.yaml`, `ConfigMap`, `Deployment` `env.value`, and annotations.
- Validates `PaymosWebhookEndpoint` (`payments.paymos.io/v1alpha1`) schema: DNS-1123 `metadata.name` and `spec.secretRef.name`, same-namespace `secretRef` (rejects cross-namespace `secretRef.namespace`), distinct `secretKey`/`previousSecretKey`, `maxAgeSeconds`/`maxFutureSkewSeconds` (`0..86400`), `maxBodyBytes` (`1..1048576`), and the canonical 18-event Paymos webhook catalog.
- Pins configured Paymos API base URLs to `https://api.paymos.io` (loopback `http://127.0.0.1:<port>`, `http://localhost:<port>`, `http://[::1]:<port>` requires explicit `--allow-loopback`) and rejects `/v1/time` probes.
- Rejects non-canonical signature header aliases and flags missing non-root container `securityContext` hardening (`runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`).
- Passes every diagnostic and RFC 9457 `ProblemDetails` field through a linear-time `O(N)` fail-closed secret redactor so misconfigured manifests never echo credentials back to `stdout` or `stderr`.

### 3. `helm paymos scaffold`

Generates a clean, secret-free `PaymosWebhookEndpoint` manifest and hardened `values.yaml` template using `secretRef`:

```bash
helm paymos scaffold --kind all --namespace payments --name paymos-webhook-prod
```

### 4. `helm paymos rotate-manifest`

Reads primary and optional rotating previous `whsec_*` secrets from files, validates prefixes and character safety, and writes a base64-encoded Kubernetes `Secret` YAML (enforcing mode `0600` when `--out` is provided):

```bash
helm paymos rotate-manifest \
  --name paymos-webhook-secret \
  --namespace payments \
  --secret-file ./new-webhook.secret \
  --previous-secret-file ./old-webhook.secret \
  --out ./paymos-webhook-secret.yaml
```

### 5. `helm paymos version`

Prints plugin version and official Paymos documentation links (`--output json` supported).

## Companion Helm Chart (`charts/paymos-webhook-receiver`)

The included Helm chart deploys `quay.io/paymoslabs/paymos-webhook-operator:1.0.0` with hardened pod/container `securityContext`, least-privilege RBAC, `Service`, `NetworkPolicy`, optional `PodDisruptionBudget`, `values.schema.json`, and a `PaymosWebhookEndpoint` (`payments.paymos.io/v1alpha1`) resource referencing an existing same-namespace Kubernetes `Secret`.

```bash
helm lint --strict charts/paymos-webhook-receiver
helm template paymos-webhook charts/paymos-webhook-receiver | helm paymos lint -
```

## Documentation

- [Paymos Overview](https://paymos.io/docs/overview)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Webhook Events Reference](https://paymos.io/docs/webhooks)
- [Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)

## License

MIT — Copyright (c) 2026 Paymos Labs. Maintainer: Alex Volkov (`alex@paymos.io`) / Paymos Labs (`support@paymos.io`).
