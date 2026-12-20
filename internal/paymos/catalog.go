// Package paymos implements canonical Paymos Merchant API v1 request signing,
// fail-closed X-Webhook-Signature verification, RFC 9457 Problem Details,
// linear-time O(N) fail-closed secret redaction, strict URL validation, and
// domain catalogs using only the Go standard library.
//
// Paymos (https://paymos.io) is a custodial crypto payment processor with
// unified double-entry merchant balances per asset. Paymos accepts 4
// stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT across 13 mainnet
// deposit networks and 11 withdrawal networks (NEAR and SUI are deposit-only),
// with invoicing in 45 ISO 4217 fiat currencies or crypto.
//
// Documentation:
//   - Overview: https://paymos.io/docs/overview
//   - Webhook signature verification: https://paymos.io/docs/webhooks/verify
//   - Webhook events: https://paymos.io/docs/webhooks
//   - Supported assets and networks: https://paymos.io/docs/supported-currencies
//   - Sandbox testing: https://paymos.io/docs/testing
//   - Error codes (RFC 9457): https://paymos.io/docs/errors/codes
package paymos

import (
	"fmt"
	"strings"
)

const (
	// CanonicalAPIBaseURL is the single shared Paymos Merchant API origin used
	// for both Production (pk_live_* / rk_live_*) and Sandbox (pk_test_* / rk_test_*).
	CanonicalAPIBaseURL = "https://api.paymos.io"

	// CheckoutHost is the primary Paymos Hosted Checkout host.
	CheckoutHost = "checkout.paymos.io"

	// ShortCheckoutHost is the short Paymos Hosted Checkout host.
	ShortCheckoutHost = "pay.paymos.io"

	// DocsOverviewURL is the official Paymos overview documentation URL.
	DocsOverviewURL = "https://paymos.io/docs/overview"

	// DocsWebhookVerifyURL is the official Paymos webhook verification documentation URL.
	DocsWebhookVerifyURL = "https://paymos.io/docs/webhooks/verify"

	// RequestTimestampHeader is the canonical Paymos HMAC request timestamp header.
	RequestTimestampHeader = "X-Request-Timestamp"

	// AuthorizationScheme is the canonical Paymos HTTP Authorization scheme.
	AuthorizationScheme = "HMAC-SHA256"

	// WebhookSignatureHeader is the canonical Paymos webhook signature header.
	WebhookSignatureHeader = "X-Webhook-Signature"

	// DefaultMaxAgeSeconds is the default webhook replay window (5 minutes).
	DefaultMaxAgeSeconds = int64(300)

	// DefaultMaxFutureSkewSeconds is the default allowed future clock skew (5 minutes).
	DefaultMaxFutureSkewSeconds = int64(300)

	// MinWebhookWindowSeconds is the minimum allowed webhook replay/skew window (0 = exact second).
	MinWebhookWindowSeconds = int64(0)

	// MaxWebhookWindowSeconds is the maximum allowed webhook replay/skew window (24 hours).
	MaxWebhookWindowSeconds = int64(86400)

	// MaxUnixTimestamp is the upper bound for canonical Unix second timestamps.
	MaxUnixTimestamp = int64(999999999999)

	// MaxWebhookHeaderBytes is the strict maximum byte length of X-Webhook-Signature.
	MaxWebhookHeaderBytes = 4096

	// MaxWebhookSignatures is the strict maximum count of v1= digests in one header.
	MaxWebhookSignatures = 16

	// MaxWebhookPayloadBytes is the strict maximum webhook payload size (1 MiB).
	MaxWebhookPayloadBytes = int64(1048576)

	// MaxWebhookJSONDepth is the strict maximum nesting depth of a webhook JSON payload.
	MaxWebhookJSONDepth = 32

	// MaxURLLength is the upper bound for validated Paymos URLs.
	MaxURLLength = 2048

	// MaxPercentDecodePasses bounds iterative percent-decoding to prevent DoS/smuggling.
	MaxPercentDecodePasses = 6
)

// InvoiceStatus enumerates the exact 9 canonical Paymos invoice lifecycle states.
type InvoiceStatus string

const (
	InvoiceAwaitingClient   InvoiceStatus = "awaiting_client"
	InvoiceAwaitingPayment  InvoiceStatus = "awaiting_payment"
	InvoiceConfirming       InvoiceStatus = "confirming"
	InvoiceUnderpaidWaiting InvoiceStatus = "underpaid_waiting"
	InvoicePaid             InvoiceStatus = "paid"
	InvoicePaidOver         InvoiceStatus = "paid_over"
	InvoiceUnderpaid        InvoiceStatus = "underpaid"
	InvoiceExpired          InvoiceStatus = "expired"
	InvoiceCancelled        InvoiceStatus = "cancelled"
)

var (
	invoiceStatuses = []InvoiceStatus{
		InvoiceAwaitingClient,
		InvoiceAwaitingPayment,
		InvoiceConfirming,
		InvoiceUnderpaidWaiting,
		InvoicePaid,
		InvoicePaidOver,
		InvoiceUnderpaid,
		InvoiceExpired,
		InvoiceCancelled,
	}

	terminalInvoiceStatuses = []InvoiceStatus{
		InvoicePaid,
		InvoicePaidOver,
		InvoiceUnderpaid,
		InvoiceExpired,
		InvoiceCancelled,
	}

	// Exact closed set of 18 canonical Paymos webhook event types:
	// 9 invoice events + 3 payment channel deposit events + 6 withdrawal events.
	webhookEventTypes = []string{
		// Invoices (9)
		"invoice.awaiting_payment",
		"invoice.confirming",
		"invoice.paid",
		"invoice.paid_over",
		"invoice.underpaid_waiting",
		"invoice.underpaid",
		"invoice.expired",
		"invoice.cancelled",
		"invoice.paid_late",
		// Payment channels (3)
		"payment_channel.deposit.confirming",
		"payment_channel.deposit.confirmed",
		"payment_channel.deposit.reorged",
		// Withdrawals (6)
		"withdrawal.created",
		"withdrawal.processing",
		"withdrawal.completed",
		"withdrawal.failed",
		"withdrawal.cancelled",
		"withdrawal.completion_rewound",
	}

	// 4 supported stablecoins (2 invoice decimal places).
	stablecoins = []string{"USDT", "USDC", "USD1", "DAI"}

	// 1 supported gold-backed asset (6 invoice decimal places; strictly separate from stablecoins).
	goldBackedAssets = []string{"XAUT"}

	cryptoInvoiceDecimals = map[string]int{
		"USDT": 2,
		"USDC": 2,
		"USD1": 2,
		"DAI":  2,
		"XAUT": 6,
	}

	// 13 mainnet deposit networks.
	depositNetworks = []string{
		"TRC20",
		"ERC20",
		"BEP20",
		"POLYGON",
		"ARBITRUM",
		"OPTIMISM",
		"BASE",
		"TON",
		"AVAX",
		"SOL",
		"NEAR",
		"SUI",
		"PLASMA",
	}

	// 11 mainnet withdrawal networks (NEAR and SUI are deposit-only).
	withdrawalNetworks = []string{
		"TRC20",
		"ERC20",
		"BEP20",
		"POLYGON",
		"ARBITRUM",
		"OPTIMISM",
		"BASE",
		"TON",
		"AVAX",
		"SOL",
		"PLASMA",
	}

	depositOnlyNetworks = []string{"NEAR", "SUI"}

	networkToWireCode = map[string]string{
		"TRON":      "TRC20",
		"TRC20":     "TRC20",
		"ETH":       "ERC20",
		"ETHEREUM":  "ERC20",
		"ERC20":     "ERC20",
		"BSC":       "BEP20",
		"BEP20":     "BEP20",
		"POLYGON":   "POLYGON",
		"ARBITRUM":  "ARBITRUM",
		"OPTIMISM":  "OPTIMISM",
		"BASE":      "BASE",
		"TON":       "TON",
		"AVALANCHE": "AVAX",
		"AVAX":      "AVAX",
		"SOLANA":    "SOL",
		"SOL":       "SOL",
		"NEAR":      "NEAR",
		"SUI":       "SUI",
		"PLASMA":    "PLASMA",
	}

	// Exact 45 ISO 4217 fiat invoicing currencies mapped to minor-unit precision.
	fiatMinorUnits = map[string]int{
		// Zero-decimal currencies (4)
		"JPY": 0, "KRW": 0, "VND": 0, "CLP": 0,
		// Three-decimal currencies (2)
		"BHD": 3, "KWD": 3,
		// Two-decimal currencies (39)
		"USD": 2, "EUR": 2, "GBP": 2, "CHF": 2, "CAD": 2,
		"AUD": 2, "NZD": 2, "PLN": 2, "CZK": 2, "DKK": 2,
		"SEK": 2, "NOK": 2, "HUF": 2, "RUB": 2, "UAH": 2,
		"GEL": 2, "CNY": 2, "HKD": 2, "INR": 2, "IDR": 2,
		"MYR": 2, "PHP": 2, "THB": 2, "PKR": 2, "SGD": 2,
		"BRL": 2, "MXN": 2, "ARS": 2, "TRY": 2, "AED": 2,
		"ILS": 2, "NGN": 2, "ZAR": 2, "BDT": 2, "BMD": 2,
		"LKR": 2, "MMK": 2, "SAR": 2, "TWD": 2,
	}

	invoiceStatusSet         = toInvoiceStatusSet(invoiceStatuses)
	terminalInvoiceStatusSet = toInvoiceStatusSet(terminalInvoiceStatuses)
	webhookEventTypeSet      = toStringSet(webhookEventTypes)
	stablecoinSet            = toStringSet(stablecoins)
	goldBackedSet            = toStringSet(goldBackedAssets)
	withdrawalNetworkSet     = toStringSet(withdrawalNetworks)
	depositOnlyNetworkSet    = toStringSet(depositOnlyNetworks)
)

func toStringSet(items []string) map[string]struct{} {
	out := make(map[string]struct{}, len(items))
	for _, s := range items {
		out[s] = struct{}{}
	}
	return out
}

func toInvoiceStatusSet(items []InvoiceStatus) map[InvoiceStatus]struct{} {
	out := make(map[InvoiceStatus]struct{}, len(items))
	for _, s := range items {
		out[s] = struct{}{}
	}
	return out
}

// InvoiceStatuses returns a copy of all 9 canonical Paymos invoice statuses.
func InvoiceStatuses() []InvoiceStatus {
	out := make([]InvoiceStatus, len(invoiceStatuses))
	copy(out, invoiceStatuses)
	return out
}

// TerminalInvoiceStatuses returns a copy of the 5 terminal invoice statuses.
func TerminalInvoiceStatuses() []InvoiceStatus {
	out := make([]InvoiceStatus, len(terminalInvoiceStatuses))
	copy(out, terminalInvoiceStatuses)
	return out
}

// IsInvoiceStatus reports whether s is one of the 9 canonical Paymos invoice statuses.
func IsInvoiceStatus(s string) bool {
	_, ok := invoiceStatusSet[InvoiceStatus(s)]
	return ok
}

// IsTerminalInvoiceStatus reports whether s is a terminal invoice status.
func IsTerminalInvoiceStatus(s string) bool {
	_, ok := terminalInvoiceStatusSet[InvoiceStatus(s)]
	return ok
}

// WebhookEventTypes returns a copy of all 18 canonical Paymos webhook event types.
func WebhookEventTypes() []string {
	out := make([]string, len(webhookEventTypes))
	copy(out, webhookEventTypes)
	return out
}

// IsWebhookEventType reports whether s is one of the 18 canonical Paymos webhook event types.
func IsWebhookEventType(s string) bool {
	_, ok := webhookEventTypeSet[s]
	return ok
}

// Stablecoins returns a copy of the 4 Paymos stablecoins (USDT, USDC, USD1, DAI).
func Stablecoins() []string {
	out := make([]string, len(stablecoins))
	copy(out, stablecoins)
	return out
}

// GoldBackedAssets returns a copy of Paymos gold-backed assets (XAUT).
func GoldBackedAssets() []string {
	out := make([]string, len(goldBackedAssets))
	copy(out, goldBackedAssets)
	return out
}

// CryptoCurrencies returns a copy of all 5 supported crypto settlement assets
// (4 stablecoins and gold-backed XAUT).
func CryptoCurrencies() []string {
	out := make([]string, 0, len(stablecoins)+len(goldBackedAssets))
	out = append(out, stablecoins...)
	out = append(out, goldBackedAssets...)
	return out
}

// IsStablecoin reports whether code is one of the 4 Paymos stablecoins (never XAUT).
func IsStablecoin(code string) bool {
	_, ok := stablecoinSet[strings.ToUpper(strings.TrimSpace(code))]
	return ok
}

// IsGoldBackedAsset reports whether code is gold-backed XAUT.
func IsGoldBackedAsset(code string) bool {
	_, ok := goldBackedSet[strings.ToUpper(strings.TrimSpace(code))]
	return ok
}

// IsCryptoCurrency reports whether code is one of the 5 supported Paymos crypto assets.
func IsCryptoCurrency(code string) bool {
	_, ok := cryptoInvoiceDecimals[strings.ToUpper(strings.TrimSpace(code))]
	return ok
}

// CryptoInvoiceDecimals returns the invoice decimal precision for a Paymos crypto asset
// (2 for USDT/USDC/USD1/DAI; 6 for gold-backed XAUT).
func CryptoInvoiceDecimals(code string) (int, bool) {
	dec, ok := cryptoInvoiceDecimals[strings.ToUpper(strings.TrimSpace(code))]
	return dec, ok
}

// DepositNetworks returns a copy of all 13 mainnet Paymos deposit networks.
func DepositNetworks() []string {
	out := make([]string, len(depositNetworks))
	copy(out, depositNetworks)
	return out
}

// WithdrawalNetworks returns a copy of all 11 mainnet Paymos withdrawal networks
// (NEAR and SUI are deposit-only).
func WithdrawalNetworks() []string {
	out := make([]string, len(withdrawalNetworks))
	copy(out, withdrawalNetworks)
	return out
}

// DepositOnlyNetworks returns a copy of the 2 deposit-only networks (NEAR, SUI).
func DepositOnlyNetworks() []string {
	out := make([]string, len(depositOnlyNetworks))
	copy(out, depositOnlyNetworks)
	return out
}

// ToWireNetwork resolves a Paymos network name or wire code to its canonical API wire code.
func ToWireNetwork(network string) (string, error) {
	wire, ok := networkToWireCode[strings.ToUpper(strings.TrimSpace(network))]
	if !ok {
		return "", fmt.Errorf("unsupported Paymos network: %q", SanitizeForDisplay(network))
	}
	return wire, nil
}

// IsDepositNetwork reports whether network is one of the 13 mainnet deposit networks.
func IsDepositNetwork(network string) bool {
	_, ok := networkToWireCode[strings.ToUpper(strings.TrimSpace(network))]
	return ok
}

// IsWithdrawalNetwork reports whether network is one of the 11 mainnet withdrawal networks.
func IsWithdrawalNetwork(network string) bool {
	wire, ok := networkToWireCode[strings.ToUpper(strings.TrimSpace(network))]
	if !ok {
		return false
	}
	_, allowed := withdrawalNetworkSet[wire]
	return allowed
}

// IsDepositOnlyNetwork reports whether network is deposit-only (NEAR or SUI).
func IsDepositOnlyNetwork(network string) bool {
	wire, ok := networkToWireCode[strings.ToUpper(strings.TrimSpace(network))]
	if !ok {
		return false
	}
	_, depositOnly := depositOnlyNetworkSet[wire]
	return depositOnly
}

// FiatMinorUnitsMap returns a defensive copy of all 45 supported ISO 4217 fiat
// currencies and their exact minor-unit decimal places.
func FiatMinorUnitsMap() map[string]int {
	out := make(map[string]int, len(fiatMinorUnits))
	for k, v := range fiatMinorUnits {
		out[k] = v
	}
	return out
}

// FiatMinorUnits returns the ISO 4217 minor-unit decimal precision for a Paymos fiat currency.
func FiatMinorUnits(code string) (int, bool) {
	dec, ok := fiatMinorUnits[strings.ToUpper(strings.TrimSpace(code))]
	return dec, ok
}

// IsFiatCurrency reports whether code is one of the 45 supported ISO 4217 fiat currencies.
func IsFiatCurrency(code string) bool {
	_, ok := fiatMinorUnits[strings.ToUpper(strings.TrimSpace(code))]
	return ok
}

// IsSupportedCurrency reports whether code is one of the 50 Paymos invoicing currencies
// (4 stablecoins + gold-backed XAUT + 45 ISO 4217 fiat currencies).
func IsSupportedCurrency(code string) bool {
	return IsCryptoCurrency(code) || IsFiatCurrency(code)
}
