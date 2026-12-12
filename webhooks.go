package latchberry

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// SignatureHeader is the header Latchberry signs outgoing webhooks with.
const SignatureHeader = "Latchberry-Signature"

// SignWebhook builds a Latchberry-Signature header value (useful in tests).
// t = 0 uses the current time.
func SignWebhook(secret string, rawBody []byte, t int64) string {
	if t == 0 {
		t = time.Now().Unix()
	}
	return "t=" + strconv.FormatInt(t, 10) + ",v1=" + webhookMAC(secret, t, rawBody)
}

func webhookMAC(secret string, t int64, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(strconv.FormatInt(t, 10) + "."))
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}

// WebhookOptions tunes VerifyWebhookWith.
type WebhookOptions struct {
	Tolerance time.Duration // max timestamp age; default 5 min, negative disables the check
	Now       time.Time     // clock override (tests)
}

// VerifyWebhook checks a webhook's Latchberry-Signature header against the
// RAW request body (do not re-serialize parsed JSON) and returns the event.
// Errors have code BAD_WEBHOOK_SIGNATURE.
func VerifyWebhook(secret, header string, rawBody []byte) (map[string]any, error) {
	return VerifyWebhookWith(secret, header, rawBody, WebhookOptions{})
}

// VerifyWebhookWith is VerifyWebhook with options.
func VerifyWebhookWith(secret, header string, rawBody []byte, o WebhookOptions) (map[string]any, error) {
	bad := func(msg string) error { return &Error{Code: "BAD_WEBHOOK_SIGNATURE", Message: msg} }
	if header == "" {
		return nil, bad("Missing Latchberry-Signature header.")
	}
	var t int64
	hasT := false
	var sigs []string
	for _, part := range strings.Split(header, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		switch k {
		case "t":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				t, hasT = n, true
			}
		case "v1":
			sigs = append(sigs, strings.ToLower(strings.TrimSpace(v)))
		}
	}
	if !hasT || len(sigs) == 0 {
		return nil, bad("Malformed Latchberry-Signature header.")
	}
	expected := []byte(webhookMAC(secret, t, rawBody))
	ok := false
	for _, s := range sigs {
		if hmac.Equal(expected, []byte(s)) {
			ok = true
		}
	}
	if !ok {
		return nil, bad("Webhook signature does not match.")
	}
	tol := o.Tolerance
	if tol == 0 {
		tol = 5 * time.Minute
	}
	if tol > 0 {
		now := o.Now
		if now.IsZero() {
			now = time.Now()
		}
		d := now.Unix() - t
		if d < 0 {
			d = -d
		}
		if time.Duration(d)*time.Second > tol {
			return nil, bad("Webhook timestamp is outside the tolerance window.")
		}
	}
	var ev map[string]any
	if err := json.Unmarshal(rawBody, &ev); err != nil {
		return nil, bad("Webhook body is not JSON.")
	}
	return ev, nil
}
