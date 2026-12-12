package latchberry

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type vectorCase struct {
	Name        string          `json:"name"`
	Envelope    json.RawMessage `json:"envelope"`
	Offline     string          `json:"offline"`
	Nonce       string          `json:"nonce"`
	Fingerprint string          `json:"fingerprint"`
	Expect      struct {
		Verified bool    `json:"verified"`
		Valid    bool    `json:"valid"`
		Code     string  `json:"code"`
		Error    string  `json:"error"`
		Detail   *string `json:"detail"`
	} `json:"expect"`
}

type vectors struct {
	PublicKey string       `json:"public_key"`
	Product   string       `json:"product"`
	Now       string       `json:"now"`
	Cases     []vectorCase `json:"cases"`
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "test-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func mustTime(s string) time.Time {
	t, err := ParseTime(s)
	if err != nil {
		panic(err)
	}
	return t
}

func TestVectors(t *testing.T) {
	v := loadVectors(t)
	now := mustTime(v.Now)
	lb, err := New(Options{Product: v.Product, PublicKey: v.PublicKey, MemoryCache: true, DisableAutoFingerprint: true,
		Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Cases {
		c := c
		t.Run(c.Name, func(t *testing.T) {
			var r *Result
			var err error
			if c.Offline != "" {
				var opts []CallOption
				if c.Fingerprint != "" {
					opts = append(opts, WithFingerprint(c.Fingerprint))
				}
				r, err = lb.VerifyOffline(c.Offline, opts...)
			} else {
				r, err = lb.VerifyEnvelope([]byte(c.Envelope), c.Nonce, c.Fingerprint)
			}
			if !c.Expect.Verified {
				if ErrorCode(err) != c.Expect.Error {
					t.Fatalf("got err=%v result=%v, want %s", err, r, c.Expect.Error)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error %v", err)
			}
			if r.Valid != c.Expect.Valid || r.Code != c.Expect.Code {
				t.Fatalf("got %v, want valid=%v code=%s", r, c.Expect.Valid, c.Expect.Code)
			}
			if c.Expect.Detail != nil && r.Detail != *c.Expect.Detail {
				t.Fatalf("detail %q != %q", r.Detail, *c.Expect.Detail)
			}
		})
	}
}

func TestRFC8032Test1(t *testing.T) {
	pk, _ := hex.DecodeString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	sig, _ := hex.DecodeString("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
	if !ed25519.Verify(pk, nil, sig) {
		t.Fatal("rfc8032 test 1 rejected")
	}
	if ed25519.Verify(pk, []byte("x"), sig) {
		t.Fatal("rfc8032 test 1 accepted a wrong message")
	}
}

func TestClockSkew(t *testing.T) {
	v := loadVectors(t)
	lb, _ := New(Options{Product: v.Product, PublicKey: v.PublicKey, MemoryCache: true, DisableAutoFingerprint: true,
		Now: func() time.Time { return mustTime("2026-12-11T11:50:00Z") }})
	_, err := lb.VerifyEnvelope([]byte(v.Cases[0].Envelope), "", "")
	if ErrorCode(err) != "CLOCK_SKEW" {
		t.Fatalf("got %v, want CLOCK_SKEW", err)
	}
}

type downTransport struct{}

func (downTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("simulated: server unreachable")
}

func TestLeaseCache(t *testing.T) {
	v := loadVectors(t)
	dir := t.TempDir()
	key := "ABCD-EFGH-JKLM-NPQR"
	var mu sync.Mutex
	now := mustTime("2026-12-11T12:01:00Z")
	set := func(s string) { mu.Lock(); now = mustTime(s); mu.Unlock() }
	lb, err := New(Options{Product: v.Product, PublicKey: v.PublicKey, APIBase: "http://127.0.0.1:9/v1", CacheDir: dir,
		DisableAutoFingerprint: true, HTTPClient: &http.Client{Transport: downTransport{}},
		Now: func() time.Time { mu.Lock(); defer mu.Unlock(); return now }})
	if err != nil {
		t.Fatal(err)
	}
	lb.writeSlots(key, map[string]string{"last": string(v.Cases[0].Envelope)})
	ctx := context.Background()
	fp := WithFingerprint("a3f1c2")

	t.Run("cached before recheck_after", func(t *testing.T) {
		r, err := lb.Validate(ctx, key, fp)
		if err != nil || !r.Valid || !r.Cached || r.Offline {
			t.Fatalf("got %v %v", r, err)
		}
	})
	t.Run("offline fallback within lease", func(t *testing.T) {
		set("2026-12-13T00:00:00Z")
		r, err := lb.Validate(ctx, key, fp)
		if err != nil || !r.Valid || !r.Offline {
			t.Fatalf("got %v %v", r, err)
		}
	})
	t.Run("LEASE_EXPIRED after lease", func(t *testing.T) {
		set("2026-12-15T00:00:00Z")
		r, err := lb.Validate(ctx, key, fp)
		if err != nil || r.Valid || r.Code != "LEASE_EXPIRED" || !r.Offline {
			t.Fatalf("got %v %v", r, err)
		}
	})
	t.Run("other fingerprint ignored", func(t *testing.T) {
		set("2026-12-13T00:00:00Z")
		r, err := lb.Validate(ctx, key, WithFingerprint("other-device"))
		if ErrorCode(err) != "NETWORK_ERROR" {
			t.Fatalf("got %v %v", r, err)
		}
	})
	t.Run("cache file shared name", func(t *testing.T) {
		if _, err := os.Stat(filepath.Join(dir, lb.cacheName(key))); err != nil {
			t.Fatal(err)
		}
		// Python SDK: "lb_" + sha256("prod_TEST01|ABCD-EFGH-JKLM-NPQR")[:40] + ".json"
		if !strings.HasPrefix(lb.cacheName(key), "lb_") || len(lb.cacheName(key)) != 48 {
			t.Fatal(lb.cacheName(key))
		}
	})
	t.Run("tampered cache ignored", func(t *testing.T) {
		set("2026-12-13T00:00:00Z")
		lb.writeSlots(key, map[string]string{"last": string(v.Cases[1].Envelope)})
		r, err := lb.Validate(ctx, key, fp)
		if ErrorCode(err) != "NETWORK_ERROR" {
			t.Fatalf("got %v %v", r, err)
		}
	})
}

func TestWebhooks(t *testing.T) {
	body := []byte(`{"id":"evt_1","type":"license.created","created_at":"2026-12-11T12:00:00.000Z","data":{}}`)
	hdr := SignWebhook("whsec_test", body, 1765454400)
	ev, err := VerifyWebhookWith("whsec_test", hdr, body, WebhookOptions{Now: time.Unix(1765454410, 0)})
	if err != nil || ev["type"] != "license.created" {
		t.Fatalf("valid: %v %v", ev, err)
	}
	cases := map[string]struct {
		h    string
		b    []byte
		when int64
	}{
		"tampered body":   {hdr, []byte(strings.Replace(string(body), "created", "revoked", 1)), 1765454410},
		"stale timestamp": {hdr, body, 1765454400 + 3600},
		"missing header":  {"", body, 1765454410},
	}
	for name, c := range cases {
		_, err := VerifyWebhookWith("whsec_test", c.h, c.b, WebhookOptions{Now: time.Unix(c.when, 0)})
		if ErrorCode(err) != "BAD_WEBHOOK_SIGNATURE" {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestFingerprintFormat(t *testing.T) {
	fp := Fingerprint("prod_x")
	if len(fp) != 64 || MachineID() == "" {
		t.Fatalf("bad fingerprint %q", fp)
	}
	if want := os.Getenv("LATCHBERRY_EXPECT_FP"); want != "" && want != fp {
		t.Fatalf("fingerprint %s != expected %s", fp, want)
	}
	t.Logf("fingerprint(prod_x) = %s", fp)
}

// ------------------------------------------------------- flow vs mock API

func startMock(t *testing.T) (string, string) {
	t.Helper()
	script := os.Getenv("LATCHBERRY_MOCK")
	if script == "" {
		script = filepath.Join("..", "js", "test", "mock-server.mjs")
	}
	if _, err := os.Stat(script); err != nil {
		t.Skip("mock server not found (set LATCHBERRY_MOCK)")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	cmd := exec.Command(node, script, "--port", "0")
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	sc := bufio.NewScanner(out)
	for sc.Scan() {
		if f := strings.Fields(sc.Text()); len(f) == 2 && f[0] == "LISTENING" {
			return "http://127.0.0.1:" + f[1] + "/v1", "http://127.0.0.1:" + f[1]
		}
	}
	t.Skip("mock server did not start")
	return "", ""
}

func TestFlowMock(t *testing.T) {
	v := loadVectors(t)
	api, root := startMock(t)
	ctx := context.Background()
	control := func(mode string) {
		resp, err := http.Post(root+"/__control", "application/json", strings.NewReader(`{"mode":"`+mode+`"}`))
		if err == nil {
			resp.Body.Close()
		}
	}
	hits := func() float64 {
		resp, err := http.Get(root + "/__state")
		if err != nil {
			return -1
		}
		defer resp.Body.Close()
		var s map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&s)
		h, _ := s["hits"].(float64)
		return h
	}
	var mu sync.Mutex
	var skew time.Duration
	setSkew := func(d time.Duration) { mu.Lock(); skew = d; mu.Unlock() }
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return time.Now().UTC().Add(skew) }
	dir := t.TempDir()
	admin, err := NewAdmin(AdminOptions{SecretKey: "lb_test_sk_mock", APIBase: api})
	if err != nil {
		t.Fatal(err)
	}
	lb, err := New(Options{Product: "prod_TEST01", PublicKey: v.PublicKey, APIBase: api, CacheDir: dir, Now: now, Version: "2.1.0"})
	if err != nil {
		t.Fatal(err)
	}
	var lic Object
	step := func(name string, fn func() string) {
		t.Run(name, func(t *testing.T) {
			if msg := fn(); msg != "" {
				t.Fatal(msg)
			}
		})
	}
	step("admin me", func() string {
		m, err := admin.Me(ctx)
		if err != nil || m["plan"] != "free" {
			return "bad me"
		}
		return ""
	})
	step("admin create license", func() string {
		lic, err = admin.Licenses.Create(ctx, LicenseCreate{Product: "prod_TEST01", CustomerEmail: "buyer@example.com", CustomerName: "Buyer", SendEmail: true, Metadata: map[string]any{"order_id": "A1"}})
		if err != nil || len(lic["key"].(string)) != 19 {
			return "create failed"
		}
		return ""
	})
	if lic == nil {
		t.FailNow()
	}
	key, id := lic["key"].(string), lic["id"].(string)
	step("admin get + list", func() string {
		g, err := admin.Licenses.Get(ctx, key)
		p, err2 := admin.Licenses.List(ctx, LicenseList{Product: "prod_TEST01"})
		if err != nil || err2 != nil || g["id"] != id || len(p.Data) != 1 || p.NextCursor != "" {
			return "mismatch"
		}
		return ""
	})
	step("admin bad secret -> unauthorized", func() string {
		bad, _ := NewAdmin(AdminOptions{SecretKey: "lb_test_sk_wrong", APIBase: api})
		_, err := bad.Me(ctx)
		if e := AsError(err); e == nil || e.Code != "unauthorized" || e.Status != 401 {
			return "got " + ErrorCode(err)
		}
		return ""
	})
	step("admin unknown license -> not_found", func() string {
		_, err := admin.Licenses.Get(ctx, "lic_nope")
		if ErrorCode(err) != "not_found" {
			return ErrorCode(err)
		}
		return ""
	})
	step("validate before activation -> NOT_ACTIVATED", func() string {
		r, err := lb.Validate(ctx, key)
		if err != nil || r.Valid || r.Code != "NOT_ACTIVATED" {
			return "got " + r.String()
		}
		return ""
	})
	step("activate -> VALID with entitlements", func() string {
		r, err := lb.Activate(ctx, key)
		if err != nil || !r.Valid || !r.Has("pro") || r.Machine["fingerprint"] != lb.Fingerprint() {
			return "bad activate"
		}
		return ""
	})
	step("cache file written", func() string {
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), "lb_") {
				return ""
			}
		}
		return "no cache file"
	})
	step("validate served from cache", func() string {
		before := hits()
		r, err := lb.Validate(ctx, key)
		if err != nil || !r.Valid || !r.Cached || hits() != before {
			return "not cached"
		}
		return ""
	})
	step("validate after recheck_after hits server", func() string {
		setSkew(7 * time.Hour)
		defer setSkew(0)
		before := hits()
		r, err := lb.Validate(ctx, key)
		if err != nil || !r.Valid || r.Cached || hits() != before+1 {
			return "no server call"
		}
		return ""
	})
	step("503 -> offline from lease", func() string {
		control("down")
		setSkew(48 * time.Hour)
		r, err := lb.Validate(ctx, key)
		if err != nil || !r.Valid || !r.Offline {
			return "not offline"
		}
		return ""
	})
	step("503 after lease -> LEASE_EXPIRED", func() string {
		setSkew(96 * time.Hour)
		r, err := lb.Validate(ctx, key)
		setSkew(0)
		control("normal")
		if err != nil || r.Valid || r.Code != "LEASE_EXPIRED" {
			return "not expired"
		}
		return ""
	})
	step("unreachable host -> offline from lease", func() string {
		off, _ := New(Options{Product: "prod_TEST01", PublicKey: v.PublicKey, APIBase: "http://127.0.0.1:9/v1", CacheDir: dir,
			Timeout: 3 * time.Second, Now: func() time.Time { return time.Now().Add(48 * time.Hour) }})
		r, err := off.Validate(ctx, key)
		if err != nil || !r.Valid || !r.Offline {
			return "not offline"
		}
		return ""
	})
	step("forged signature -> BAD_SIGNATURE", func() string {
		control("badsig")
		defer control("normal")
		_, err := lb.Validate(ctx, key, Force())
		if ErrorCode(err) != "BAD_SIGNATURE" {
			return "got " + ErrorCode(err)
		}
		return ""
	})
	step("replayed nonce -> NONCE_MISMATCH", func() string {
		control("replay")
		defer control("normal")
		_, err := lb.Validate(ctx, key, Force())
		if ErrorCode(err) != "NONCE_MISMATCH" {
			return "got " + ErrorCode(err)
		}
		return ""
	})
	step("suspend -> SUSPENDED and cache cleared", func() string {
		if _, err := admin.Licenses.Suspend(ctx, id); err != nil {
			return err.Error()
		}
		r, err := lb.Validate(ctx, key, Force())
		if err != nil || r.Valid || r.Code != "SUSPENDED" || len(lb.Cached(key)) != 0 {
			return "bad suspend"
		}
		return ""
	})
	step("reinstate -> VALID", func() string {
		_, _ = admin.Licenses.Reinstate(ctx, id)
		r, err := lb.Validate(ctx, key)
		if err != nil || !r.Valid {
			return "not valid"
		}
		return ""
	})
	step("checkout lease 1h", func() string {
		r, err := lb.Checkout(ctx, key, WithTTL(3600))
		if err != nil {
			return err.Error()
		}
		exp, _ := r.LeaseExpiresAt()
		d := time.Until(exp)
		if !r.Valid || r.Type() != "lease" || d < 3500*time.Second || d > 3600*time.Second {
			return "bad lease"
		}
		return ""
	})
	step("heartbeat", func() string {
		r, err := lb.Heartbeat(ctx, key)
		if err != nil || r.Type() != "heartbeat" {
			return "bad heartbeat"
		}
		return ""
	})
	step("seats: second ok, third refused", func() string {
		a, err1 := lb.Activate(ctx, key, WithFingerprint("device-2"))
		b, err2 := lb.Activate(ctx, key, WithFingerprint("device-3"))
		if err1 != nil || err2 != nil || !a.Valid || b.Valid || b.Code != "TOO_MANY_MACHINES" {
			return "bad seats"
		}
		return ""
	})
	step("deactivate frees seat", func() string {
		r, err1 := lb.Deactivate(ctx, key, WithFingerprint("device-2"))
		a, err2 := lb.Activate(ctx, key, WithFingerprint("device-3"))
		if err1 != nil || err2 != nil || !r.Valid || !a.Valid {
			return "bad deactivate"
		}
		return ""
	})
	step("machines + reset", func() string {
		p1, _ := admin.Licenses.Machines(ctx, id)
		_, _ = admin.Licenses.ResetMachines(ctx, id)
		p2, _ := admin.Licenses.Machines(ctx, id)
		if len(p1.Data) != 2 || len(p2.Data) != 0 {
			return "bad reset"
		}
		return ""
	})
	step("offline file verifies", func() string {
		env, err := admin.Licenses.Offline(ctx, id, "", "2099-01-01T00:00:00.000Z")
		if err != nil {
			return err.Error()
		}
		b, _ := json.Marshal(env)
		r, err := lb.VerifyOffline(string(b))
		if err != nil || !r.Valid || r.Type() != "offline_license" {
			return "bad offline"
		}
		return ""
	})
	step("device-bound offline file rejected elsewhere", func() string {
		env, _ := admin.Licenses.Offline(ctx, id, "device-x", "")
		b, _ := json.Marshal(env)
		_, err := lb.VerifyOffline(string(b), WithFingerprint("device-y"))
		if ErrorCode(err) != "FINGERPRINT_MISMATCH" {
			return "got " + ErrorCode(err)
		}
		return ""
	})
	step("unknown key -> NOT_FOUND", func() string {
		r, err := lb.Validate(ctx, "NOPE-NOPE-NOPE-NOPE", Force())
		if err != nil || r.Valid || r.Code != "NOT_FOUND" {
			return "bad"
		}
		return ""
	})
	step("activate without fingerprint -> INVALID_ARGUMENT", func() string {
		_, err := lb.Activate(ctx, key, WithoutFingerprint())
		if ErrorCode(err) != "INVALID_ARGUMENT" {
			return "got " + ErrorCode(err)
		}
		return ""
	})
	step("fetch public key + ping", func() string {
		k, err := FetchPublicKey(ctx, "prod_TEST01", api)
		p, err2 := lb.Ping(ctx)
		if err != nil || err2 != nil || k != v.PublicKey || p["ok"] != true {
			return "bad"
		}
		return ""
	})
	step("webhook endpoint secret once", func() string {
		w, err := admin.WebhookEndpoints.Create(ctx, "https://example.com/hook", nil)
		l, _ := admin.WebhookEndpoints.List(ctx)
		if err != nil || w["secret"] == nil || l.Data[0]["secret"] != nil {
			return "bad"
		}
		return ""
	})
}

// ------------------------------------------------ edge -> origin fallback

func TestFallbackMock(t *testing.T) {
	v := loadVectors(t)
	primary, proot := startMock(t)
	fallback, froot := startMock(t)
	const closed = "http://127.0.0.1:9/v1" // nothing listens on the discard port -> connection refused
	const fp = "fallback-device-1"
	ctx := context.Background()
	control := func(root, body string) {
		resp, err := http.Post(root+"/__control", "application/json", strings.NewReader(body))
		if err == nil {
			resp.Body.Close()
		}
	}
	hits := func(root string) float64 {
		resp, err := http.Get(root + "/__state")
		if err != nil {
			return -1
		}
		defer resp.Body.Close()
		var s map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&s)
		h, _ := s["hits"].(float64)
		return h
	}
	reset := func(pmode, fmode string) {
		control(proot, `{"mode":"`+pmode+`","hits":0}`)
		control(froot, `{"mode":"`+fmode+`","hits":0}`)
	}
	client := func(o Options) *Client {
		o.Product, o.PublicKey, o.MemoryCache, o.Timeout = "prod_TEST01", v.PublicKey, true, 3*time.Second
		c, err := New(o)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	// The license and its device live on the fallback mock only.
	admin, _ := NewAdmin(AdminOptions{SecretKey: "lb_test_sk_mock", APIBase: fallback})
	lic, err := admin.Licenses.Create(ctx, LicenseCreate{Product: "prod_TEST01"})
	if err != nil {
		t.Fatal(err)
	}
	key := lic["key"].(string)
	if _, err := client(Options{APIBase: fallback}).Activate(ctx, key, WithFingerprint(fp)); err != nil {
		t.Fatal(err)
	}
	lb := client(Options{APIBase: primary, FallbackAPIBase: fallback})
	validate := func(c *Client) (*Result, error) { return c.Validate(ctx, key, WithFingerprint(fp), Force()) }

	t.Run("fallback_on_429", func(t *testing.T) {
		reset("ratelimit", "normal")
		r, err := validate(lb)
		if err != nil || !r.Valid || r.Offline || hits(proot) != 1 || hits(froot) != 1 {
			t.Fatalf("%v %v p=%v f=%v", r, err, hits(proot), hits(froot))
		}
	})
	t.Run("fallback_on_503", func(t *testing.T) {
		reset("down", "normal")
		r, err := validate(lb)
		if err != nil || !r.Valid || r.Offline || hits(froot) != 1 {
			t.Fatalf("%v %v f=%v", r, err, hits(froot))
		}
	})
	t.Run("fallback_on_refused", func(t *testing.T) {
		reset("normal", "normal")
		r, err := validate(client(Options{APIBase: closed, FallbackAPIBase: fallback}))
		if err != nil || !r.Valid || r.Offline || hits(froot) != 1 {
			t.Fatalf("%v %v f=%v", r, err, hits(froot))
		}
	})
	for _, c := range []struct {
		mode, code string
		status     int
	}{{"notfound", "not_found", 404}, {"badreq", "invalid_request", 400}} {
		t.Run("no_fallback_on_4xx_"+c.mode, func(t *testing.T) {
			reset(c.mode, "normal")
			_, err := validate(lb)
			e := AsError(err)
			if e == nil || e.Code != c.code || e.Status != c.status || hits(froot) != 0 {
				t.Fatalf("%v f=%v", err, hits(froot))
			}
		})
	}
	t.Run("no_fallback_when_api_base_set", func(t *testing.T) {
		reset("down", "normal")
		only := client(Options{APIBase: primary})
		if only.FallbackAPIBase() != "" {
			t.Fatalf("fallback = %q", only.FallbackAPIBase())
		}
		_, err := validate(only)
		e := AsError(err)
		if e == nil || !e.IsNetwork() || e.Status != 503 || hits(proot) != 1 || hits(froot) != 0 {
			t.Fatalf("%v p=%v f=%v", err, hits(proot), hits(froot))
		}
	})
	t.Run("both_down_uses_lease", func(t *testing.T) {
		reset("down", "normal")
		good, err := validate(lb) // served by the fallback, lease cached
		if err != nil || !good.Valid {
			t.Fatalf("prior validate: %v %v", good, err)
		}
		control(froot, `{"mode":"down"}`)
		r, err := validate(lb)
		if err != nil || !r.Valid || !r.Offline || hits(froot) != 2 {
			t.Fatalf("%v %v f=%v", r, err, hits(froot))
		}
	})
	t.Run("fallback used by Ping and FetchPublicKeyFrom", func(t *testing.T) {
		reset("down", "normal")
		p, err := lb.Ping(ctx)
		k, err2 := FetchPublicKeyFrom(ctx, "prod_TEST01", primary, fallback)
		if err != nil || err2 != nil || p["ok"] != true || k != v.PublicKey || hits(froot) != 2 {
			t.Fatalf("%v %v %v f=%v", p, err, err2, hits(froot))
		}
	})
	t.Run("DisableFallback", func(t *testing.T) {
		c := client(Options{DisableFallback: true})
		if c.APIBase() != DefaultAPIBase || c.FallbackAPIBase() != "" {
			t.Fatalf("%s %q", c.APIBase(), c.FallbackAPIBase())
		}
	})
	t.Run("defaults", func(t *testing.T) {
		c := client(Options{})
		adm, _ := NewAdmin(AdminOptions{SecretKey: "lb_test_sk_mock"})
		if c.APIBase() != "https://latchberry-edge.latchberry.workers.dev/v1" || c.APIBase() != DefaultAPIBase ||
			c.FallbackAPIBase() != "https://latchberry.vercel.app/v1" || c.FallbackAPIBase() != OriginAPIBase ||
			adm.apiBase != OriginAPIBase {
			t.Fatalf("%s %s admin=%s", c.APIBase(), c.FallbackAPIBase(), adm.apiBase)
		}
	})
}

// ------------------------------------------------------------- live API

// TestLive makes two single validate calls against the deployed edge with
// default settings (no activation). LATCHBERRY_LIVE_FP = the already
// activated test fingerprint (default: ../live-fixture-fp.txt).
func TestLive(t *testing.T) {
	if os.Getenv("LATCHBERRY_LIVE") != "1" {
		t.Skip("set LATCHBERRY_LIVE=1 to run against the deployed API")
	}
	fp := strings.TrimSpace(os.Getenv("LATCHBERRY_LIVE_FP"))
	if fp == "" {
		b, err := os.ReadFile(filepath.Join("..", "live-fixture-fp.txt"))
		if err != nil {
			t.Skip("set LATCHBERRY_LIVE_FP")
		}
		fp = strings.TrimSpace(string(b))
	}
	ctx := context.Background()
	lb, err := New(Options{Product: "prod_zN5WnJXf94", PublicKey: "0sYNXlXaHI4h++GEGLJauvOsMMCWCPLVTpxOm+PMOlA=", MemoryCache: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("bases: %s -> %s", lb.APIBase(), lb.FallbackAPIBase())
	r, err := lb.Validate(ctx, "EMHL-U5XW-S62X-TP3M", WithFingerprint(fp), Force())
	if err != nil || !r.Valid || r.Code != "VALID" || r.Offline {
		t.Fatalf("validate (fp): %v %v", r, err)
	}
	t.Logf("live validate (fp): %v %s", r, r.Detail)
	r2, err := lb.Validate(ctx, "EMHL-U5XW-S62X-TP3M", WithoutFingerprint(), Force())
	if err != nil || r2.Valid || r2.Code != "NOT_ACTIVATED" {
		t.Fatalf("validate (no fp): %v %v", r2, err)
	}
	t.Logf("live validate (no fingerprint): %v %s", r2, r2.Detail)
}
