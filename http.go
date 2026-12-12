package latchberry

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Version of this SDK.
const Version = "1.0.1"

const userAgent = "latchberry-go/" + Version

func buildURL(base, path string, query url.Values) string {
	u := strings.TrimRight(base, "/") + "/" + strings.TrimLeft(path, "/")
	if len(query) > 0 {
		if strings.Contains(u, "?") {
			u += "&" + query.Encode()
		} else {
			u += "?" + query.Encode()
		}
	}
	return u
}

// doRequest sends a request and returns (status, body). It returns a
// NETWORK_ERROR *Error when the server cannot be reached; HTTP error
// statuses are returned, not raised.
func doRequest(ctx context.Context, hc *http.Client, method, u string, body any, headers map[string]string) (int, string, error) {
	var rd io.Reader
	if body != nil {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(body); err != nil {
			return 0, "", &Error{Code: "INVALID_ARGUMENT", Message: "request body is not JSON-encodable: " + err.Error()}
		}
		rd = bytes.NewReader(bytes.TrimRight(buf.Bytes(), "\n"))
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return 0, "", &Error{Code: "INVALID_ARGUMENT", Message: err.Error()}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, "", &Error{Code: "NETWORK_ERROR", Message: "Could not reach " + strings.SplitN(u, "?", 2)[0] + ": " + err.Error(), cause: err}
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return 0, "", &Error{Code: "NETWORK_ERROR", Message: "Reading the response failed: " + err.Error(), cause: err}
	}
	return resp.StatusCode, string(b), nil
}

// doRequestFallback sends the request to primary+path; on a network error,
// timeout, HTTP 429 or 5xx it repeats the same request once against
// fallback+path (when fallback is not empty). Any other answer is final.
func doRequestFallback(ctx context.Context, hc *http.Client, method, primary, fallback, path string, body any, headers map[string]string) (int, string, error) {
	status, text, err := doRequest(ctx, hc, method, primary+path, body, headers)
	if fallback == "" {
		return status, text, err
	}
	if err != nil {
		if e := AsError(err); e == nil || e.Code != "NETWORK_ERROR" {
			return status, text, err
		}
	} else if status != 429 && status < 500 {
		return status, text, nil
	}
	return doRequest(ctx, hc, method, fallback+path, body, headers)
}

// parseResponse parses JSON, returning an API *Error for non-2xx answers
// using the contract's {"error": {"code", "message", "field"}} shape.
func parseResponse(status int, text string) (any, error) {
	var parsed any
	perr := error(nil)
	if text != "" {
		dec := json.NewDecoder(strings.NewReader(text))
		dec.UseNumber()
		perr = dec.Decode(&parsed)
	}
	if status >= 200 && status < 300 {
		if perr != nil {
			return nil, &Error{Code: "BAD_RESPONSE", Message: "The API returned non-JSON content.", Status: status}
		}
		return parsed, nil
	}
	if m, ok := parsed.(map[string]any); ok {
		if e, ok := m["error"].(map[string]any); ok {
			code, _ := e["code"].(string)
			if code == "" {
				code = "server_error"
			}
			msg, _ := e["message"].(string)
			field, _ := e["field"].(string)
			return nil, &Error{Code: code, Message: msg, Status: status, Field: field, Body: parsed}
		}
	}
	def := map[int]string{400: "invalid_request", 401: "unauthorized", 402: "plan_limit", 403: "forbidden",
		404: "not_found", 409: "conflict", 429: "rate_limited"}[status]
	if def == "" {
		def = "server_error"
	}
	var b any = text
	if parsed != nil {
		b = parsed
	}
	return nil, &Error{Code: def, Message: http.StatusText(status), Status: status, Body: b}
}
