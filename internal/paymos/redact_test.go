package paymos_test

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Paymos-labs/helm-paymos/internal/paymos"
)

func TestWave51BRedactorHardening(t *testing.T) {
	// 1. Monotonic nextOscTerm watermark: pathological OSC spam MUST complete in < 0.1s!
	t.Run("monotonic_nextOscTerm_under_100ms", func(t *testing.T) {
		inputs := []struct {
			name string
			in   string
		}{
			{"unterminated_osc_25k", strings.Repeat("\x1b]", 25000)},
			{"bel_terminated_osc_25k", strings.Repeat("\x1b]", 25000) + "\x07"},
			{"st_terminated_osc_25k", strings.Repeat("\x1b]", 25000) + "\x1b\\"},
			{"c1_osc_25k_bel", strings.Repeat("\x9d", 25000) + "\x07"},
		}
		for _, tc := range inputs {
			t0 := time.Now()
			_ = paymos.ScrubControlChars(tc.in)
			if elapsed := time.Since(t0); elapsed > 100*time.Millisecond {
				t.Fatalf("%s ScrubControlChars exceeded 0.1s budget: %s", tc.name, elapsed)
			}
			t1 := time.Now()
			_ = paymos.RedactSecrets(tc.in)
			if elapsed := time.Since(t1); elapsed > 100*time.Millisecond {
				t.Fatalf("%s RedactSecrets exceeded 0.1s budget: %s", tc.name, elapsed)
			}
			t2 := time.Now()
			_ = paymos.SanitizeForDisplay(tc.in)
			if elapsed := time.Since(t2); elapsed > 100*time.Millisecond {
				t.Fatalf("%s SanitizeForDisplay exceeded 0.1s budget: %s", tc.name, elapsed)
			}
		}
	})

	// 2. Controls-only mapped view (stripOSC=false) redacts control-spliced secrets
	//    wrapped inside terminated OSC sequences (BEL, ST \x1b\\, C1 ST \x9c)!
	t.Run("terminated_osc_wrapping_control_spliced_secrets", func(t *testing.T) {
		hex64 := strings.Repeat("a", 64)
		bearer := "Bear" + "er"
		cases := []struct {
			name   string
			input  string
			needle string
		}{
			{"sk_bel", "err \x1b]0;sk\x00_test_IN_TERM_OSC\x07 end", "IN_TERM_OSC"},
			{"sk_st", "err \x1b]0;sk\x00_test_IN_TERM_ST\x1b\\ end", "IN_TERM_ST"},
			{"whsec_bel", "err \x1b]0;whsec\x00_term_osc_99\x07 end", "term_osc_99"},
			{"whsec_st", "err \x1b]0;whsec\x00_term_st_99\x1b\\ end", "term_st_99"},
			{"v1_bel", "err \x1b]0;v1=" + hex64[:16] + "\x00" + hex64[16:] + "\x07 end", hex64[20:]},
			{"basic_bel", "err \x1b]0;Basic dXNlcj\x00pwYXNzMTIz\x07 end", "pwYXNzMTIz"},
			{"bearer_st", "err \x1b]0;" + bearer + " eyJhbG\x00ciOiJIUzI1NiJ9.p.s\x1b\\ end", "ciOiJIUzI1NiJ9"},
			{"c1_osc_utf8", "err \u009d0;sk\x00_test_C1_OSC\u009c end", "C1_OSC"},
			{"c1_osc_raw", "err \x9d0;sk\x00_test_RAW_C1\x9c end", "RAW_C1"},
		}
		for _, tc := range cases {
			outR := paymos.RedactSecrets(tc.input)
			if strings.Contains(outR, tc.needle) || !strings.Contains(outR, paymos.Redacted) {
				t.Fatalf("%s: RedactSecrets leaked secret inside terminated OSC: %q -> %q", tc.name, tc.input, outR)
			}
			outS := paymos.SanitizeForDisplay(tc.input)
			if strings.Contains(outS, tc.needle) || paymos.ContainsControlChar(outS) {
				t.Fatalf("%s: SanitizeForDisplay leaked secret or controls: %q -> %q", tc.name, tc.input, outS)
			}
		}
	})

	// 3. Raw single-byte 8-bit C1 CSI (\x9b0m and %9b0m) + combined prefix-gluing + mid-token splices!
	t.Run("raw_c1_bytes_and_combined_prefix_gluing_mid_token_splice", func(t *testing.T) {
		cases := []struct {
			input  string
			needle string
		}{
			{"sk_\x9b0mtest_C1RAW99", "C1RAW99"},
			{"sk_%9b0mtest_C1PCT99", "C1PCT99"},
			{"key\x00sk\x00_test_GLUE1", "GLUE1"},
			{"key\x1b[31msk\x1b[0m_test_GLUE2", "GLUE2"},
			{"key\x9b0msk\x9b0m_test_GLUE3", "GLUE3"},
			{"key\u009b0msk\u009b0m_test_GLUE3B", "GLUE3B"},
			{"key\x1b(Bsk\x1b(B_test_GLUE4", "GLUE4"},
			{"a\xed\xa0\x80sk\x00_test_GLUE5", "GLUE5"},
			{"x\x00whsec\x9b0m_GLUE6", "GLUE6"},
			{"x\x1b[31mv1=\x00" + strings.Repeat("b", 64), strings.Repeat("b", 16)},
			{"x\x9b0mBasic \x9b0mdXNlcjpwYXNzMTIz", "dXNlcjpw"},
		}
		for _, tc := range cases {
			outR := paymos.RedactSecrets(tc.input)
			if strings.Contains(outR, tc.needle) || !strings.Contains(outR, paymos.Redacted) {
				t.Fatalf("RedactSecrets leaked for %q -> %q", tc.input, outR)
			}
			outS := paymos.SanitizeForDisplay(tc.input)
			if strings.Contains(outS, tc.needle) || !strings.Contains(outS, paymos.Redacted) || paymos.ContainsControlChar(outS) {
				t.Fatalf("SanitizeForDisplay leaked for %q -> %q", tc.input, outS)
			}
		}
		if scrubbed := paymos.ScrubControlChars("ok\x9b0mclean\x1b(B!"); scrubbed != "okclean!" {
			t.Fatalf("ScrubControlChars did not strip raw 0x9B CSI / ECMA-48 nF: got %q", scrubbed)
		}
	})

	// 4. Bounded decode passes on ANSI/control-stripped views + fail-closed > MaxDecodePasses.
	t.Run("bounded_decode_passes_and_fail_closed", func(t *testing.T) {
		splicedEscapes := []struct {
			in, needle string
		}{
			{"err %7\x1b[0m3k_test_m2pct ok", "m2pct"},
			{"err \\u00\x1b[0m73k_test_m2uni ok", "m2uni"},
			{"err %7\x003k_test_m2nul ok", "m2nul"},
			{"err \\U0000\x000073k_test_m2u8 ok", "m2u8"},
		}
		for _, tc := range splicedEscapes {
			if out := paymos.RedactSecrets(tc.in); strings.Contains(out, tc.needle) || !strings.Contains(out, paymos.Redacted) {
				t.Fatalf("post-strip decode leaked %q -> %q", tc.in, out)
			}
		}
		deep := "prefix %2525252525252573k_test_deep99 suffix"
		if got := paymos.RedactSecrets(deep); got != paymos.Redacted {
			t.Fatalf("deep nesting (>6 passes) must fail closed to %q, got %q", paymos.Redacted, got)
		}
		deepSpliced := "err %25\x0025252525252573k_test_m2deep ok"
		if got := paymos.RedactSecrets(deepSpliced); got != paymos.Redacted {
			t.Fatalf("deep post-strip nesting must fail closed to %q, got %q", paymos.Redacted, got)
		}
	})

	// 5. KMP O(N+M) explicit-secret search including \r\n/\r -> \n & control-scrubbed variants!
	t.Run("kmp_explicit_secrets_crlf_and_control_variants", func(t *testing.T) {
		needle := strings.Repeat("a", 500) + "b"
		haystack := strings.Repeat("a", 50000) + needle
		t0 := time.Now()
		out := paymos.RedactSecrets(haystack, needle)
		if time.Since(t0) > 100*time.Millisecond {
			t.Fatalf("KMP explicit search exceeded budget: %s", time.Since(t0))
		}
		if strings.Contains(out, needle) || !strings.HasSuffix(out, paymos.Redacted) {
			t.Fatal("KMP failed to redact explicit secret")
		}

		// CRLF / CR secret matched even after LF normalization or control scrubbing!
		crlfSec := "opaqueLine1\r\nopaqueLine2"
		if got := paymos.RedactSecrets("err opaqueLine1\nopaqueLine2 ok", crlfSec); strings.Contains(got, "opaqueLine1") || !strings.Contains(got, paymos.Redacted) {
			t.Fatalf("CRLF->LF explicit secret leak: %q", got)
		}
		if got := paymos.SanitizeForDisplay("err opaqueLine1 opaqueLine2 ok", crlfSec); strings.Contains(got, "opaqueLine1") || !strings.Contains(got, paymos.Redacted) {
			t.Fatalf("control-scrubbed explicit secret leak: %q", got)
		}
		ctrlSec := "opaque\x00secret\x01val99"
		if got := paymos.SanitizeForDisplay("err "+ctrlSec+" and sk_\x1b[31mtest_spliced99 end", ctrlSec); strings.Contains(got, "opaque") || strings.Contains(got, "spliced99") || strings.Count(got, paymos.Redacted) != 2 {
			t.Fatalf("SanitizeForDisplay 3-step explicit+splice failed: %q", got)
		}
	})

	// 6. Quote parity: even/odd backslash runs, double-JSON-escaped challenges,
	//    raw-only newline reset, plural possessives, unclosed single quotes!
	t.Run("quote_parity_backslash_depths_raw_newlines_and_possessives", func(t *testing.T) {
		mustPreserve := []string{
			`WWW-Authenticate: Basic realm="Paymos"`,
			`Basic realm="Paymos", charset="UTF-8"`,
			`{"path":"C:\\"} Basic realm="Paymos"`,
			`{"msg":"line1\nline2"} Basic realm="Paymos"`,
			`{"h":"Basic realm=\"Paymos\""}`,
			`{"outer":"{\"h\":\"Basic realm=\\\"Paymos\\\"\"}"}`,
			`users' auth failed: Basic realm="Paymos"`,
			`users' auth failed: Basic realm='Paymos'`,
			`don't fail: Basic realm="Paymos"`,
			`log: 'unclosed Basic realm="Paymos"`,
			`task_live_1`,
			`orders_live_1`,
			`inv_orders_live_1`,
			`pk_test_****`,
		}
		for _, s := range mustPreserve {
			if got := paymos.RedactSecrets(s); got != s {
				t.Fatalf("false positive on %q -> %q", s, got)
			}
		}

		mustRedact := []struct {
			in, needle string
		}{
			{`path="C:\\" auth="Basic %72ealm="ok" end`, "%72ealm="},
			{`{"msg":"line1\nBasic realm=","status":"401"}`, "realm="},
			{`{"html":"<div auth=\"Basic realm=\">ok\"}"}`, "realm="},
			{`{"outer":"{\"h\":\"Basic realm=\\\"\"}"}`, "realm="},
			{`{"outer":"{\"log\":\"a=\\\"Basic realm=\\\"ok\\\"\\\"\"}"}`, "realm="},
			{`users' header="Basic realm=" status="401"`, "realm="},
			{`users' header='Basic realm=' status='401'`, "realm="},
			{`err sk_live_demo1 ok`, "sk_live_demo1"},
		}
		for _, tc := range mustRedact {
			out := paymos.RedactSecrets(tc.in)
			if strings.Contains(out, tc.needle) || !strings.Contains(out, paymos.Redacted) {
				t.Fatalf("quote-parity leak for %q -> %q", tc.in, out)
			}
			if paymos.RedactSecrets(out) != out {
				t.Fatalf("non-idempotent redaction for %q", out)
			}
		}

		// RedactAndTruncate never splits [REDACTED] or UTF-8.
		tr := paymos.RedactAndTruncate("hello sk_test_abc123 world", 12)
		if strings.Contains(tr, "[REDAC") && !strings.Contains(tr, paymos.Redacted) {
			t.Fatalf("RedactAndTruncate split [REDACTED]: %q", tr)
		}
		if len([]rune(tr)) > 12 || !utf8.ValidString(tr) {
			t.Fatalf("RedactAndTruncate violated limit/UTF-8: %q", tr)
		}
	})
}

func TestRound1AuditRedactorRegressionsC3H9M5(t *testing.T) {
	// C3: DCS (\x1bP), SOS (\x1bX), PM (\x1b^), APC (\x1b_), C1 0x90/0x98/0x9E/0x9F, 2-byte ESC (\x1b=).
	t.Run("C3_control_strings_and_2byte_esc", func(t *testing.T) {
		cases := []struct {
			name   string
			input  string
			needle string
		}{
			{"dcs_wrap", "err \x1bPsk_test_SECRET999\x1b\\ end", "SECRET999"},
			{"sos_wrap", "err \x1bXsk_test_SECRET999\x1b\\ end", "SECRET999"},
			{"pm_wrap", "err \x1b^sk_test_SECRET999\x1b\\ end", "SECRET999"},
			{"apc_wrap", "err \x1b_sk_test_SECRET999\x1b\\ end", "SECRET999"},
			{"dcs_with_csi_inside", "err \x1bPsk\x1b[0m_test_SECRET999\x1b\\ end", "SECRET999"},
			{"dcs_mid_token_splice", "sk\x1bPfoo\x1b\\_test_SECRET999", "SECRET999"},
			{"sos_mid_token_splice", "sk\x1bXfoo\x1b\\_test_SECRET999", "SECRET999"},
			{"two_byte_esc_splice", "sk_\x1b=test_SECRET999", "SECRET999"},
			{"two_byte_esc_reset_splice", "sk_\x1bctest_SECRET999", "SECRET999"},
			{"c1_dcs_raw", "err \x90sk_test_C1DCS99\x9c end", "C1DCS99"},
			{"c1_sos_utf8", "err \u0098sk_test_C1SOS99\u009c end", "C1SOS99"},
			{"c1_pm_pct", "err %9esk_test_C1PM99%9c end", "C1PM99"},
			{"c1_apc_raw", "err \x9fsk_test_C1APC99\x9c end", "C1APC99"},
			{"dcs_bel_not_terminator", "sk\x1bPfoo\x07bar\x1b\\_test_DCSBEL99", "DCSBEL99"},
		}
		for _, tc := range cases {
			outR := paymos.RedactSecrets(tc.input)
			if strings.Contains(outR, tc.needle) || !strings.Contains(outR, paymos.Redacted) {
				t.Fatalf("%s: RedactSecrets leaked %q -> %q", tc.name, tc.input, outR)
			}
			outS := paymos.SanitizeForDisplay(tc.input)
			if strings.Contains(outS, tc.needle) || paymos.ContainsControlChar(outS) {
				t.Fatalf("%s: SanitizeForDisplay leaked %q -> %q", tc.name, tc.input, outS)
			}
		}

		// DCS with BEL inside is terminated ONLY by ST (\x1b\\), NOT BEL.
		if got := paymos.ScrubControlChars("a\x1bPfoo\x07bar\x1b\\b"); got != "ab" {
			t.Fatalf("DCS must ignore BEL and terminate at ST: got %q", got)
		}
		if got := paymos.ScrubControlChars("a\x1b=b"); got != "ab" {
			t.Fatalf("2-byte ESC must be stripped: got %q", got)
		}

		// Strictly O(N) monotonic watermark on repeated DCS/SOS/PM/APC introducers.
		for _, tc := range []struct {
			name string
			in   string
		}{
			{"dcs_25k", strings.Repeat("\x1bP", 25000)},
			{"dcs_25k_st", strings.Repeat("\x1bP", 25000) + "\x1b\\"},
			{"sos_25k_st", strings.Repeat("\x1bX", 25000) + "\x1b\\"},
			{"c1_dcs_25k", strings.Repeat("\x90", 25000) + "\x9c"},
		} {
			t0 := time.Now()
			_ = paymos.ScrubControlChars(tc.in)
			if elapsed := time.Since(t0); elapsed > 100*time.Millisecond {
				t.Fatalf("%s ScrubControlChars exceeded 0.1s: %s", tc.name, elapsed)
			}
			t1 := time.Now()
			_ = paymos.RedactSecrets(tc.in)
			if elapsed := time.Since(t1); elapsed > 100*time.Millisecond {
				t.Fatalf("%s RedactSecrets exceeded 0.1s: %s", tc.name, elapsed)
			}
		}
	})

	// H9: Escaped quote tracking outside outer quote, challenge params only for Basic/Bearer,
	//     and strict RFC 9110 tchar-only unquoted values (no ':', '/', '=', '+', or JWT a.b.c).
	t.Run("H9_escaped_quotes_outside_outer_and_strict_challenges", func(t *testing.T) {
		bearer := "Bear" + "er"
		mustRedact := []struct {
			in, needle string
		}{
			{`log: a=\"Basic realm=\"ok\"`, "realm="},
			{`log: a=\\\"Basic realm=\\\"ok\\\"`, "realm="},
			{`HMAC-SHA256 realm=secretVal99`, "secretVal99"},
			{`Token realm="Paymos"`, "realm="},
			{`Basic realm=user:pass123`, "user:pass123"},
			{`Basic realm=dXNlcjpwYXNz+1/2=`, "dXNlcjpw"},
			{bearer + ` error=eyJhbGci.eyJzdWI.sig12345`, "eyJhbGci"},
		}
		for _, tc := range mustRedact {
			out := paymos.RedactSecrets(tc.in)
			if strings.Contains(out, tc.needle) || !strings.Contains(out, paymos.Redacted) {
				t.Fatalf("H9 leak for %q -> %q", tc.in, out)
			}
		}

		// Valid unquoted RFC 9110 challenges stay preserved.
		for _, ok := range []string{
			`Basic realm=Paymos`,
			`Basic charset=UTF-8`,
			bearer + ` error=invalid_token`,
		} {
			if got := paymos.RedactSecrets(ok); got != ok {
				t.Fatalf("H9 false positive on %q -> %q", ok, got)
			}
		}
	})

	// M5: LF explicit secret matched against CRLF input + single-space CRLF collapse.
	t.Run("M5_lf_explicit_secret_against_crlf_input", func(t *testing.T) {
		lfSecret := "lineAlpha\nlineBeta99"
		if got := paymos.RedactSecrets("err lineAlpha\r\nlineBeta99 ok", lfSecret); strings.Contains(got, "lineAlpha") || !strings.Contains(got, paymos.Redacted) {
			t.Fatalf("M5 LF secret leaked in CRLF input: %q", got)
		}
		if got := paymos.SanitizeForDisplay("err lineAlpha\r\nlineBeta99 ok", lfSecret); strings.Contains(got, "lineAlpha") || !strings.Contains(got, paymos.Redacted) {
			t.Fatalf("M5 SanitizeForDisplay leaked LF secret in CRLF input: %q", got)
		}
		if got := paymos.ScrubControlChars("a\r\nb"); got != "a b" {
			t.Fatalf("ScrubControlChars should collapse CRLF to single space: got %q", got)
		}
	})

	// R2-C1: Bare ESC spliced before a credential letter combined with CSI/C1-CSI/OSC
	//        must NOT swallow the following letter as a 2-byte ESC.
	t.Run("R2_C1_bare_esc_before_letter_with_csi_and_osc", func(t *testing.T) {
		for _, tc := range []struct {
			in, needle string
		}{
			{"s\x1bk\x1b[0m_test_SECRET99", "SECRET99"},
			{"s\x1bk\x9b0m_test_SECRET99", "SECRET99"},
			{"err \x1b]0;s\x1bk\x1b[0m_test_OSC\x07 end", "test_OSC"},
			{"s\x1bk_test_SECRET99", "SECRET99"},
			{"err \x1bPs\x1bk\x1b[0m_test_DCS99\x1b\\", "DCS99"},
		} {
			rOut := paymos.RedactSecrets(tc.in)
			if strings.Contains(rOut, tc.needle) || !strings.Contains(rOut, paymos.Redacted) {
				t.Fatalf("R2-C1 RedactSecrets leak for %q -> %q", tc.in, rOut)
			}
			sOut := paymos.SanitizeForDisplay(tc.in)
			if strings.Contains(sOut, tc.needle) || paymos.ContainsControlChar(sOut) {
				t.Fatalf("R2-C1 SanitizeForDisplay leak for %q -> %q", tc.in, sOut)
			}
		}
	})

	// R2-H1: Strict 1-2 letter English contraction tails so b'Basic realm='x' and
	//        msg="a'Basic realm='x'" redact realm= while preserving real contractions.
	t.Run("R2_H1_strict_english_contractions", func(t *testing.T) {
		for _, tc := range []struct {
			in, needle string
		}{
			{`b'Basic realm='x'`, "realm="},
			{`msg="a'Basic realm='x'"`, "realm="},
			{`don'T Basic realm='x'`, "realm="},
			{`A'Basic realm='x'`, "realm="},
		} {
			out := paymos.RedactSecrets(tc.in)
			if strings.Contains(out, tc.needle) || !strings.Contains(out, paymos.Redacted) {
				t.Fatalf("R2-H1 leak for %q -> %q", tc.in, out)
			}
		}

		for _, benign := range []string{
			`don't break Basic realm='Paymos'`,
			`user's Basic realm='Paymos'`,
			`I'm seeing Basic realm='Paymos'`,
			`WE'RE seeing Basic realm='Paymos'`,
			`they've sent Basic realm='Paymos'`,
			`we'll keep Basic realm='Paymos'`,
			`DON'T break Basic realm='Paymos'`,
		} {
			if got := paymos.RedactSecrets(benign); got != benign {
				t.Fatalf("R2-H1 false positive on %q -> %q", benign, got)
			}
		}
	})
}
