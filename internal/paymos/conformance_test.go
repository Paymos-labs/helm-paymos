package paymos_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/Paymos-labs/helm-paymos/internal/paymos"
)

const expectedContractLFSHA256 = "62d36acaef7026c1147fc65a0cc2e4ed6a407180c40c17141e6cda349de5d211"

type contractFile struct {
	Schema  int    `json:"schema"`
	BaseURL string `json:"base_url"`
	Vectors struct {
		PostSigning struct {
			APIKey        string `json:"api_key"`
			APISecret     string `json:"api_secret"`
			Timestamp     string `json:"timestamp"`
			Method        string `json:"method"`
			Path          string `json:"path"`
			Query         string `json:"query"`
			Body          string `json:"body"`
			BodySHA256    string `json:"body_sha256"`
			Signature     string `json:"signature"`
			Authorization string `json:"authorization"`
		} `json:"post_signing"`
		PostEmptyBodySigning struct {
			APIKey        string `json:"api_key"`
			APISecret     string `json:"api_secret"`
			Timestamp     string `json:"timestamp"`
			Method        string `json:"method"`
			Path          string `json:"path"`
			Query         string `json:"query"`
			Body          string `json:"body"`
			BodySHA256    string `json:"body_sha256"`
			Signature     string `json:"signature"`
			Authorization string `json:"authorization"`
		} `json:"post_empty_body_signing"`
		GetQuerySigning struct {
			APIKey    string `json:"api_key"`
			APISecret string `json:"api_secret"`
			Timestamp string `json:"timestamp"`
			Method    string `json:"method"`
			Path      string `json:"path"`
			Query     string `json:"query"`
			Body      string `json:"body"`
			Signature string `json:"signature"`
		} `json:"get_query_signing"`
		Webhook struct {
			Secret           string `json:"secret"`
			Timestamp        int64  `json:"timestamp"`
			Now              int64  `json:"now"`
			ToleranceSeconds int64  `json:"tolerance_seconds"`
			RawBody          string `json:"raw_body"`
			Signature        string `json:"signature"`
			Header           string `json:"header"`
		} `json:"webhook"`
		TonWebhooks struct {
			Secret  string `json:"secret"`
			Now     int64  `json:"now"`
			Vectors []struct {
				Name      string `json:"name"`
				EventID   string `json:"event_id"`
				EventType string `json:"event_type"`
				Version   int    `json:"version"`
				Header    string `json:"header"`
				RawBody   string `json:"raw_body"`
				Expect    []struct {
					Path  []string `json:"path"`
					Value any      `json:"value"`
				} `json:"expect"`
			} `json:"vectors"`
		} `json:"ton_webhooks"`
		ProblemDetails struct {
			Flat  json.RawMessage `json:"flat"`
			Multi json.RawMessage `json:"multi"`
		} `json:"problem_details"`
		Invoices struct {
			CreateSingleProduct struct {
				Response struct {
					Status     string `json:"status"`
					PaymentURL string `json:"payment_url"`
				} `json:"response"`
			} `json:"create_single_product"`
			CreateMultiProduct struct {
				Response struct {
					Status     string `json:"status"`
					PaymentURL string `json:"payment_url"`
				} `json:"response"`
			} `json:"create_multi_product"`
			LegacyWithoutProducts struct {
				Response struct {
					Status     string `json:"status"`
					PaymentURL string `json:"payment_url"`
				} `json:"response"`
			} `json:"legacy_without_products"`
			NullProducts struct {
				Response struct {
					Status     string `json:"status"`
					PaymentURL string `json:"payment_url"`
				} `json:"response"`
			} `json:"null_products"`
		} `json:"invoices"`
	} `json:"vectors"`
}

func loadContract(t *testing.T) contractFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "contract.json"))
	if err != nil {
		t.Fatalf("read testdata/contract.json: %v", err)
	}
	normalized := bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	sum := sha256.Sum256(normalized)
	gotHash := hex.EncodeToString(sum[:])
	if gotHash != expectedContractLFSHA256 {
		t.Fatalf("testdata/contract.json SHA-256 mismatch: got %s want %s", gotHash, expectedContractLFSHA256)
	}

	var c contractFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&c); err != nil {
		t.Fatalf("decode contract.json: %v", err)
	}
	return c
}

func TestConformanceAll20Vectors(t *testing.T) {
	c := loadContract(t)

	if c.BaseURL != paymos.CanonicalAPIBaseURL {
		t.Fatalf("unexpected base_url %q", c.BaseURL)
	}
	if _, err := paymos.ValidateAPIBaseURL(c.BaseURL, false); err != nil {
		t.Fatalf("ValidateAPIBaseURL(%q) failed: %v", c.BaseURL, err)
	}

	passedVectors := 0

	// Vector 1/20: post_signing
	t.Run("01_post_signing", func(t *testing.T) {
		v := c.Vectors.PostSigning
		ts, err := strconv.ParseInt(v.Timestamp, 10, 64)
		if err != nil {
			t.Fatalf("parse timestamp: %v", err)
		}
		signed, err := paymos.SignRequest(v.APIKey, v.APISecret, ts, v.Method, v.Path, v.Query, []byte(v.Body))
		if err != nil {
			t.Fatalf("SignRequest failed: %v", err)
		}
		if signed.BodySHA256 != v.BodySHA256 {
			t.Fatalf("body_sha256 got %q want %q", signed.BodySHA256, v.BodySHA256)
		}
		if signed.Signature != v.Signature {
			t.Fatalf("signature got %q want %q", signed.Signature, v.Signature)
		}
		if signed.Authorization != v.Authorization {
			t.Fatalf("authorization got %q want %q", signed.Authorization, v.Authorization)
		}
		if signed.Headers[paymos.RequestTimestampHeader] != v.Timestamp {
			t.Fatalf("timestamp header got %q want %q", signed.Headers[paymos.RequestTimestampHeader], v.Timestamp)
		}
		if strings.Contains(signed.String(), v.Signature) || strings.Contains(signed.String(), v.APIKey) {
			t.Fatalf("SignedRequest.String() leaked secret material: %s", signed.String())
		}
	})
	passedVectors++

	// Vector 2/20: post_empty_body_signing
	t.Run("02_post_empty_body_signing", func(t *testing.T) {
		v := c.Vectors.PostEmptyBodySigning
		ts, err := strconv.ParseInt(v.Timestamp, 10, 64)
		if err != nil {
			t.Fatalf("parse timestamp: %v", err)
		}
		signed, err := paymos.SignRequest(v.APIKey, v.APISecret, ts, v.Method, v.Path, v.Query, []byte(v.Body))
		if err != nil {
			t.Fatalf("SignRequest failed: %v", err)
		}
		if signed.BodySHA256 != "" {
			t.Fatalf("empty body must hash to empty string, got %q", signed.BodySHA256)
		}
		if !strings.HasSuffix(signed.StringToSign, "\n") {
			t.Fatalf("empty body string-to-sign must end with trailing newline")
		}
		if signed.Signature != v.Signature {
			t.Fatalf("signature got %q want %q", signed.Signature, v.Signature)
		}
		if signed.Authorization != v.Authorization {
			t.Fatalf("authorization got %q want %q", signed.Authorization, v.Authorization)
		}
	})
	passedVectors++

	// Vector 3/20: get_query_signing
	t.Run("03_get_query_signing", func(t *testing.T) {
		v := c.Vectors.GetQuerySigning
		ts, err := strconv.ParseInt(v.Timestamp, 10, 64)
		if err != nil {
			t.Fatalf("parse timestamp: %v", err)
		}
		unsorted := url.Values{
			"status":     []string{"paid_over", "paid"},
			"project_id": []string{"prj/a"},
			"limit":      []string{"50"},
		}
		canonicalQ, err := paymos.CanonicalQuery(unsorted)
		if err != nil {
			t.Fatalf("CanonicalQuery failed: %v", err)
		}
		if canonicalQ != v.Query {
			t.Fatalf("CanonicalQuery got %q want %q", canonicalQ, v.Query)
		}
		reCanonical, err := paymos.CanonicalQueryString("status=paid_over&limit=50&project_id=prj%2Fa&status=paid")
		if err != nil {
			t.Fatalf("CanonicalQueryString failed: %v", err)
		}
		if reCanonical != v.Query {
			t.Fatalf("CanonicalQueryString got %q want %q", reCanonical, v.Query)
		}

		signed, err := paymos.SignRequest(v.APIKey, v.APISecret, ts, v.Method, v.Path, canonicalQ, nil)
		if err != nil {
			t.Fatalf("SignRequest failed: %v", err)
		}
		if signed.Signature != v.Signature {
			t.Fatalf("signature got %q want %q", signed.Signature, v.Signature)
		}
		expectedAuth := "HMAC-SHA256 " + v.APIKey + ":" + v.Signature
		if signed.Authorization != expectedAuth {
			t.Fatalf("authorization got %q want %q", signed.Authorization, expectedAuth)
		}
	})
	passedVectors++

	// Vector 4/20: dual-v1 webhook vector
	t.Run("04_webhook_dual_v1", func(t *testing.T) {
		v := c.Vectors.Webhook
		sig, err := paymos.SignWebhookPayload(v.Secret, v.Timestamp, []byte(v.RawBody))
		if err != nil {
			t.Fatalf("SignWebhookPayload failed: %v", err)
		}
		if sig != v.Signature {
			t.Fatalf("webhook signature got %q want %q", sig, v.Signature)
		}

		res := paymos.VerifyWebhookSignatureDetailed([]byte(v.RawBody), v.Header, v.Secret, paymos.VerifyOptions{
			MaxAgeSeconds:        paymos.Int64Ptr(v.ToleranceSeconds),
			MaxFutureSkewSeconds: paymos.Int64Ptr(v.ToleranceSeconds),
			NowUnix:              paymos.Int64Ptr(v.Now),
		})
		if !res.Valid {
			t.Fatalf("expected valid webhook result, got reason=%q msg=%q", res.Reason, res.Message)
		}
		if res.MatchedIndex != 1 || res.MatchedSecret != "primary" || res.SignatureCount != 2 {
			t.Fatalf("unexpected match metadata: %+v", res)
		}

		evt, err := paymos.ConstructWebhookEvent([]byte(v.RawBody), v.Header, v.Secret, paymos.VerifyOptions{
			MaxAgeSeconds:        paymos.Int64Ptr(v.ToleranceSeconds),
			MaxFutureSkewSeconds: paymos.Int64Ptr(v.ToleranceSeconds),
			NowUnix:              paymos.Int64Ptr(v.Now),
		})
		if err != nil {
			t.Fatalf("ConstructWebhookEvent failed: %v", err)
		}
		if evt.EventID != "evt_123" || evt.EventType != "invoice.paid" || evt.Version != 1 {
			t.Fatalf("unexpected event envelope: %+v", evt)
		}
	})
	passedVectors++

	// Vectors 5..20: all 16 TON webhook vectors
	if len(c.Vectors.TonWebhooks.Vectors) != 16 {
		t.Fatalf("expected 16 ton_webhooks vectors, got %d", len(c.Vectors.TonWebhooks.Vectors))
	}
	for idx, tv := range c.Vectors.TonWebhooks.Vectors {
		vecNum := idx + 5
		t.Run("ton_"+tv.Name, func(t *testing.T) {
			evt, err := paymos.ConstructWebhookEvent([]byte(tv.RawBody), tv.Header, c.Vectors.TonWebhooks.Secret, paymos.VerifyOptions{
				NowUnix: paymos.Int64Ptr(c.Vectors.TonWebhooks.Now),
			})
			if err != nil {
				t.Fatalf("vector %d (%s) ConstructWebhookEvent failed: %v", vecNum, tv.Name, err)
			}
			if evt.EventID != tv.EventID || evt.EventType != tv.EventType || evt.Version != tv.Version {
				t.Fatalf("vector %d envelope mismatch: %+v", vecNum, evt)
			}
			if !paymos.IsWebhookEventType(evt.EventType) {
				t.Fatalf("event_type %q not in canonical 18 events", evt.EventType)
			}
			for _, exp := range tv.Expect {
				got, ok := lookupNestedPath(evt.Data, exp.Path)
				if !ok {
					t.Fatalf("vector %s missing data path %v", tv.Name, exp.Path)
				}
				if !reflect.DeepEqual(normalizeJSONValue(got), normalizeJSONValue(exp.Value)) {
					t.Fatalf("vector %s path %v got %#v want %#v", tv.Name, exp.Path, got, exp.Value)
				}
			}
		})
		passedVectors++
	}

	if passedVectors != 20 {
		t.Fatalf("expected exactly 20 conformance vectors verified, got %d", passedVectors)
	}

	// Verify RFC 9457 ProblemDetails fixtures decode cleanly.
	t.Run("problem_details_fixtures", func(t *testing.T) {
		var flat, multi paymos.ProblemDetails
		if err := json.Unmarshal(c.Vectors.ProblemDetails.Flat, &flat); err != nil {
			t.Fatalf("unmarshal flat problem details: %v", err)
		}
		if flat.Status != 409 || flat.Code != "conflict" || flat.Field != "client_request_id" {
			t.Fatalf("unexpected flat problem: %+v", flat)
		}
		if err := json.Unmarshal(c.Vectors.ProblemDetails.Multi, &multi); err != nil {
			t.Fatalf("unmarshal multi problem details: %v", err)
		}
		if multi.Status != 400 || multi.Code != "validation_failed" || len(multi.Errors) != 1 {
			t.Fatalf("unexpected multi problem: %+v", multi)
		}
		foundAddr := false
		for _, item := range multi.Errors {
			if item.Field == "address" && item.Code == "field_required" {
				foundAddr = true
			}
		}
		if !foundAddr {
			t.Fatalf("expected address field_required entry in multi problem: %+v", multi)
		}
	})

	// Verify invoice fixture payment_url and status values against canonical validators.
	t.Run("invoice_fixture_urls_and_statuses", func(t *testing.T) {
		urls := []string{
			c.Vectors.Invoices.CreateSingleProduct.Response.PaymentURL,
			c.Vectors.Invoices.CreateMultiProduct.Response.PaymentURL,
			c.Vectors.Invoices.LegacyWithoutProducts.Response.PaymentURL,
			c.Vectors.Invoices.NullProducts.Response.PaymentURL,
		}
		for _, u := range urls {
			if !paymos.IsValidCheckoutURL(u) {
				t.Fatalf("expected contract payment_url %q to be valid checkout URL", u)
			}
		}
		if !paymos.IsInvoiceStatus(c.Vectors.Invoices.CreateSingleProduct.Response.Status) {
			t.Fatalf("unexpected invoice status %q", c.Vectors.Invoices.CreateSingleProduct.Response.Status)
		}
	})
}

func TestCanonicalCatalogs(t *testing.T) {
	if got := len(paymos.WebhookEventTypes()); got != 18 {
		t.Fatalf("expected 18 canonical webhook events, got %d", got)
	}
	if got := len(paymos.InvoiceStatuses()); got != 9 {
		t.Fatalf("expected 9 invoice statuses, got %d", got)
	}
	if got := len(paymos.Stablecoins()); got != 4 {
		t.Fatalf("expected 4 stablecoins, got %d", got)
	}
	goldCode := "XAUT"
	if paymos.IsStablecoin(goldCode) || !paymos.IsGoldBackedAsset(goldCode) {
		t.Fatal("XAUT must be classified strictly as gold-backed, never a stablecoin")
	}
	if dec, ok := paymos.CryptoInvoiceDecimals("XAUT"); !ok || dec != 6 {
		t.Fatalf("expected XAUT decimals=6, got %d (%v)", dec, ok)
	}
	if got := len(paymos.DepositNetworks()); got != 13 {
		t.Fatalf("expected 13 deposit networks, got %d", got)
	}
	if got := len(paymos.WithdrawalNetworks()); got != 11 {
		t.Fatalf("expected 11 withdrawal networks, got %d", got)
	}
	if paymos.IsWithdrawalNetwork("NEAR") || paymos.IsWithdrawalNetwork("SUI") {
		t.Fatal("NEAR and SUI must be deposit-only networks")
	}
	if got := len(paymos.FiatMinorUnitsMap()); got != 45 {
		t.Fatalf("expected 45 fiat currencies, got %d", got)
	}
	for _, zero := range []string{"JPY", "KRW", "VND", "CLP"} {
		if dec, ok := paymos.FiatMinorUnits(zero); !ok || dec != 0 {
			t.Fatalf("expected %s decimals=0, got %d (%v)", zero, dec, ok)
		}
	}
	for _, three := range []string{"BHD", "KWD"} {
		if dec, ok := paymos.FiatMinorUnits(three); !ok || dec != 3 {
			t.Fatalf("expected %s decimals=3, got %d (%v)", three, dec, ok)
		}
	}
}

func lookupNestedPath(root map[string]any, path []string) (any, bool) {
	var cur any = root
	for _, key := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		next, exists := m[key]
		if !exists {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

func normalizeJSONValue(v any) any {
	if num, ok := v.(json.Number); ok {
		return num.String()
	}
	return v
}
