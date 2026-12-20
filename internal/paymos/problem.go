package paymos

import (
	"encoding/json"
	"net/http"
	"strings"
)

const (
	// ProblemMediaType is the canonical RFC 9457 content type.
	ProblemMediaType = "application/problem+json; charset=utf-8"

	// ErrorDocsBaseURL is the verified Paymos RFC 9457 error reference URL.
	ErrorDocsBaseURL = "https://paymos.io/docs/errors/codes"

	// DefaultProblemCode is the fail-closed fallback code when an invalid code is supplied.
	DefaultProblemCode = "internal_error"

	// MaxProblemFieldErrors caps the number of FieldError items serialized per response.
	MaxProblemFieldErrors = 64

	maxProblemCodeLen = 64
)

// FieldError describes an individual validation error in an RFC 9457 ProblemDetails payload.
type FieldError struct {
	Code    string `json:"code"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}

// ProblemDetails represents a strict RFC 9457 Problem Details envelope.
type ProblemDetails struct {
	Type   string       `json:"type"`
	Title  string       `json:"title"`
	Status int          `json:"status"`
	Detail string       `json:"detail"`
	Code   string       `json:"code"`
	Field  string       `json:"field,omitempty"`
	Errors []FieldError `json:"errors,omitempty"`
}

// IsValidProblemCode reports whether code matches ^[a-z0-9_.-]{1,64}$.
func IsValidProblemCode(code string) bool {
	if len(code) < 1 || len(code) > maxProblemCodeLen {
		return false
	}
	for i := 0; i < len(code); i++ {
		c := code[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func sanitizeProblemCode(code string) string {
	if IsValidProblemCode(code) {
		return code
	}
	return DefaultProblemCode
}

func sanitizeProblemType(rawType, safeCode string) string {
	if rawType == "about:blank" {
		return rawType
	}
	const prefix = ErrorDocsBaseURL + "#"
	if strings.HasPrefix(rawType, prefix) {
		frag := rawType[len(prefix):]
		if IsValidProblemCode(frag) {
			return rawType
		}
	}
	return ProblemTypeURL(safeCode)
}

// ProblemTypeURL builds the canonical Paymos RFC 9457 problem type URI for code.
func ProblemTypeURL(code string) string {
	return ErrorDocsBaseURL + "#" + sanitizeProblemCode(code)
}

// NewProblemDetails constructs a canonical RFC 9457 ProblemDetails envelope
// with fail-closed secret redaction and control-character scrubbing on all fields.
func NewProblemDetails(status int, code, title, detail string, extraSecrets ...string) ProblemDetails {
	if status < 400 || status > 599 {
		status = http.StatusInternalServerError
	}
	safeCode := sanitizeProblemCode(code)
	return SanitizeProblemDetails(ProblemDetails{
		Type:   ProblemTypeURL(safeCode),
		Title:  title,
		Status: status,
		Detail: detail,
		Code:   safeCode,
	}, extraSecrets...)
}

// SanitizeProblemDetails validates and hardens an arbitrary ProblemDetails
// envelope before serialization: validates status (400..599), restricts code
// and FieldError.Code to ^[a-z0-9_.-]{1,64}$, allowlists Type to "about:blank"
// or https://paymos.io/docs/errors/codes#<valid-code>, caps Errors to 64 items,
// and passes every text field through SanitizeForDisplay.
func SanitizeProblemDetails(p ProblemDetails, extraSecrets ...string) ProblemDetails {
	if p.Status < 400 || p.Status > 599 {
		p.Status = http.StatusInternalServerError
	}
	p.Code = sanitizeProblemCode(p.Code)
	p.Type = sanitizeProblemType(p.Type, p.Code)
	p.Title = SanitizeForDisplay(p.Title, extraSecrets...)
	if p.Title == "" {
		p.Title = http.StatusText(p.Status)
		if p.Title == "" {
			p.Title = "Error"
		}
	}
	p.Detail = SanitizeForDisplay(p.Detail, extraSecrets...)
	p.Field = SanitizeForDisplay(p.Field, extraSecrets...)

	if len(p.Errors) > 0 {
		limit := len(p.Errors)
		if limit > MaxProblemFieldErrors {
			limit = MaxProblemFieldErrors
		}
		sanitized := make([]FieldError, limit)
		for i := 0; i < limit; i++ {
			sanitized[i] = FieldError{
				Code:    sanitizeProblemCode(p.Errors[i].Code),
				Field:   SanitizeForDisplay(p.Errors[i].Field, extraSecrets...),
				Message: SanitizeForDisplay(p.Errors[i].Message, extraSecrets...),
			}
		}
		p.Errors = sanitized
	}
	return p
}

// MarshalProblemJSON serializes a hardened RFC 9457 ProblemDetails envelope to
// indented JSON bytes with fail-closed fallback on any marshaling error.
func MarshalProblemJSON(p ProblemDetails, extraSecrets ...string) []byte {
	safe := SanitizeProblemDetails(p, extraSecrets...)
	body, err := json.MarshalIndent(safe, "", "  ")
	if err != nil {
		return []byte("{\n  \"type\": \"https://paymos.io/docs/errors/codes#internal_error\",\n  \"title\": \"Internal Server Error\",\n  \"status\": 500,\n  \"detail\": \"An internal error occurred.\",\n  \"code\": \"internal_error\"\n}\n")
	}
	return append(body, '\n')
}
