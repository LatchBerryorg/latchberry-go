package latchberry

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ClockSkew is how far in the future a response's issued_at may be.
const ClockSkew = 5 * time.Minute

var isoRe = regexp.MustCompile(`^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:?\d{2})?$`)

// ParseTime parses an ISO-8601 timestamp as UTC. A missing zone means UTC.
func ParseTime(s string) (time.Time, error) {
	m := isoRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return time.Time{}, fmt.Errorf("latchberry: bad timestamp %q", s)
	}
	n := func(i int) int { v, _ := strconv.Atoi(m[i]); return v }
	nsec := 0
	if m[7] != "" {
		f := (m[7] + "000000000")[:9]
		nsec, _ = strconv.Atoi(f)
	}
	t := time.Date(n(1), time.Month(n(2)), n(3), n(4), n(5), n(6), nsec, time.UTC)
	if tz := m[8]; tz != "" && tz != "Z" {
		sign := 1
		if tz[0] == '-' {
			sign = -1
		}
		tz = strings.ReplaceAll(tz[1:], ":", "")
		h, _ := strconv.Atoi(tz[:2])
		mi, _ := strconv.Atoi(tz[2:])
		t = t.Add(-time.Duration(sign) * (time.Duration(h)*time.Hour + time.Duration(mi)*time.Minute))
	}
	return t, nil
}

// DecodePublicKey accepts the dashboard's standard-base64 key (44 chars).
func DecodePublicKey(b64 string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, &Error{Code: "INVALID_ARGUMENT", Message: "public key must be the 44-character base64 key from the dashboard"}
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, &Error{Code: "INVALID_ARGUMENT", Message: "public key must decode to exactly 32 bytes"}
	}
	return ed25519.PublicKey(raw), nil
}

type verifyOpts struct {
	nonce       string // "" = not checked
	fingerprint string // "" = not checked
	now         time.Time
	checkClock  bool
}

func toEnvelopeMap(envelope any) (map[string]any, error) {
	var raw []byte
	switch v := envelope.(type) {
	case string:
		raw = []byte(v)
	case []byte:
		raw = v
	case json.RawMessage:
		raw = v
	case map[string]any:
		return v, nil
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return nil, sigErr("BAD_SIGNATURE", "Envelope is not valid JSON.")
		}
		raw = b
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return nil, sigErr("BAD_SIGNATURE", "Envelope must be a JSON object.")
	}
	return m, nil
}

func b64Field(env map[string]any, name string) ([]byte, error) {
	s, ok := env[name].(string)
	if !ok {
		return nil, sigErr("BAD_SIGNATURE", "Envelope "+name+" is missing.")
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, sigErr("BAD_SIGNATURE", "Envelope "+name+" is not valid base64.")
	}
	return b, nil
}

// verifyEnvelope runs the contract's verification steps and returns the
// trusted payload. The envelope's "data" field is ignored on purpose.
func verifyEnvelope(envelope any, pub ed25519.PublicKey, product string, o verifyOpts) (map[string]any, error) {
	env, err := toEnvelopeMap(envelope)
	if err != nil {
		return nil, err
	}
	if alg, ok := env["alg"]; ok && alg != nil {
		if s, _ := alg.(string); strings.ToLower(s) != "ed25519" {
			return nil, sigErr("BAD_SIGNATURE", fmt.Sprintf("Unsupported algorithm %v.", alg))
		}
	}
	payload, err := b64Field(env, "payload")
	if err != nil {
		return nil, err
	}
	sig, err := b64Field(env, "signature")
	if err != nil {
		return nil, err
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, payload, sig) {
		return nil, sigErr("BAD_SIGNATURE", "Signature does not match the product public key.")
	}
	var p map[string]any
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	if err := dec.Decode(&p); err != nil || p == nil {
		return nil, sigErr("BAD_SIGNATURE", "Signed payload must be a JSON object.")
	}
	if o.nonce != "" {
		if n, _ := p["nonce"].(string); n != o.nonce {
			return nil, sigErr("NONCE_MISMATCH", "Response nonce does not match the request (possible replay).")
		}
	}
	if pr, _ := p["product"].(string); pr != product {
		return nil, sigErr("PRODUCT_MISMATCH", fmt.Sprintf("Response is for product %v, not %q.", p["product"], product))
	}
	if o.fingerprint != "" && p["fingerprint"] != nil {
		if fp, _ := p["fingerprint"].(string); fp != o.fingerprint {
			return nil, sigErr("FINGERPRINT_MISMATCH", "Response is bound to a different device.")
		}
	}
	if o.checkClock {
		if s, ok := p["issued_at"].(string); ok && s != "" {
			issued, err := ParseTime(s)
			if err == nil && issued.After(o.now.Add(ClockSkew)) {
				return nil, sigErr("CLOCK_SKEW", "Response was issued in the future; check the system clock.")
			}
		}
	}
	return p, nil
}

// Result is the outcome of a license call. License states (EXPIRED,
// SUSPENDED ...) are Results with Valid == false, not errors.
type Result struct {
	Valid    bool
	Code     string // VALID, TRIAL, EXPIRED, NOT_ACTIVATED, LEASE_EXPIRED ...
	Detail   string
	License  map[string]any // id, key, status, policy, expires_at, entitlements ... (nil if none)
	Machine  map[string]any // nil if none
	Payload  map[string]any // the full verified payload
	Offline  bool           // answered from the cached lease because the server was unreachable
	Cached   bool           // answered from the local cache
	Envelope string         // raw signed envelope JSON (what gets cached / saved)
}

func newResult(p map[string]any, envelope string) *Result {
	r := &Result{Payload: p, Envelope: envelope}
	r.Valid, _ = p["valid"].(bool)
	r.Code, _ = p["code"].(string)
	if r.Code == "" {
		if r.Valid {
			r.Code = "VALID"
		} else {
			r.Code = "UNKNOWN"
		}
	}
	r.Detail, _ = p["detail"].(string)
	r.License, _ = p["license"].(map[string]any)
	r.Machine, _ = p["machine"].(map[string]any)
	return r
}

// Type is the payload type: validation, activation, deactivation, heartbeat, lease or offline_license.
func (r *Result) Type() string { s, _ := r.Payload["type"].(string); return s }

// Entitlements granted by the license.
func (r *Result) Entitlements() []string {
	var out []string
	if r.License == nil {
		return out
	}
	if arr, ok := r.License["entitlements"].([]any); ok {
		for _, e := range arr {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

// Has reports whether the license grants the entitlement.
func (r *Result) Has(entitlement string) bool {
	for _, e := range r.Entitlements() {
		if e == entitlement {
			return true
		}
	}
	return false
}

func timeField(m map[string]any, k string) (time.Time, bool) {
	if m == nil {
		return time.Time{}, false
	}
	s, ok := m[k].(string)
	if !ok || s == "" {
		return time.Time{}, false
	}
	t, err := ParseTime(s)
	return t, err == nil
}

// LeaseExpiresAt: until when the answer may be trusted offline (ok=false = no expiry).
func (r *Result) LeaseExpiresAt() (time.Time, bool) { return timeField(r.Payload, "lease_expires_at") }

// RecheckAfter: no server call is needed before this time (ok=false = always recheck).
func (r *Result) RecheckAfter() (time.Time, bool) { return timeField(r.Payload, "recheck_after") }

// ExpiresAt is the license expiry (ok=false = perpetual).
func (r *Result) ExpiresAt() (time.Time, bool) { return timeField(r.License, "expires_at") }

func (r *Result) String() string {
	return fmt.Sprintf("Result(valid=%v, code=%s, offline=%v, cached=%v)", r.Valid, r.Code, r.Offline, r.Cached)
}

// stripData keeps only alg/kid/payload/signature (the untrusted "data" copy is dropped).
func stripData(text string) string {
	var env map[string]any
	if err := json.Unmarshal([]byte(text), &env); err != nil {
		return text
	}
	var b strings.Builder
	b.WriteByte('{')
	first := true
	for _, k := range []string{"alg", "kid", "payload", "signature"} {
		v, ok := env[k]
		if !ok {
			continue
		}
		if !first {
			b.WriteByte(',')
		}
		first = false
		kb, _ := json.Marshal(k)
		vb, _ := json.Marshal(v)
		b.Write(kb)
		b.WriteByte(':')
		b.Write(vb)
	}
	b.WriteByte('}')
	return b.String()
}
