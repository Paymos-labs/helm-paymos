# Changelog

All notable changes to `helm-paymos` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): normalize LF contract SHA-256 across 38 plugins and dynamic POM JAR versions in 8 Java CIs

## [1.0.0] - 2026-04-01

### Added
- Helm v3/v4 CLI plugin manifest (`plugin.yaml`) and SHA-256 verified TLS installer (`scripts/install-binary.sh`).
- `helm paymos verify-webhook`: offline constant-time `X-Webhook-Signature` verifier supporting dual-secret rotation, `0..86400`s replay windows, streaming 1 MiB body cap, strict `Content-Encoding` and header hygiene, file/env-only secret loading, and RFC 9457 JSON output.
- `helm paymos lint`: multi-document YAML security auditor for rendered Helm manifests (`helm template ... | helm paymos lint -`) and `values.yaml`, checking plaintext credential leakage, `payments.paymos.io/v1alpha1` `PaymosWebhookEndpoint` CRD compliance, strict `https://api.paymos.io` base URL pinning, canonical 18-event webhook allowlists, `/v1/time` probe misuse, body size caps, and non-root `securityContext` hardening.
- `helm paymos scaffold`: secret-free generator for `PaymosWebhookEndpoint` manifests and hardened `values.yaml` templates.
- `helm paymos rotate-manifest`: file-backed Kubernetes `Secret` YAML generator with base64 `data:` encoding and mode `0600` file output.
- `helm paymos version`: version and canonical Paymos documentation output.
- Companion Helm chart `charts/paymos-webhook-receiver` aligned with `quay.io/paymoslabs/paymos-webhook-operator:1.0.0` and `payments.paymos.io/v1alpha1`.
- Complete 20/20 Paymos SDK conformance test suite pinned to `testdata/contract.json` and linear-time `O(N)` fail-closed secret redaction suite.
