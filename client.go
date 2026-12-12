// Package latchberry is the official Go SDK for Latchberry software licensing.
//
// Client is what you ship inside your app: it activates and validates
// license keys, verifies every answer against your product's pinned Ed25519
// public key, caches signed leases for offline use and verifies offline
// license files. Admin is the server-side REST client (secret key).
package latchberry

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// DefaultAPIBase is the client API root used when Options.APIBase is empty:
// the Cloudflare edge.
const DefaultAPIBase = "https://latchberry-edge.latchberry.workers.dev/v1"

// OriginAPIBase is the origin API (Vercel): the client fallback when
// Options.APIBase is empty, and the Admin default.
const OriginAPIBase = "https://latchberry.vercel.app/v1"

// Options configures a Client.
type Options struct {
	Product   string // product id, e.g. "prod_8Kx2mQ" (required)
	PublicKey string // product Ed25519 public key, standard base64 from the dashboard (required, pinned)
	APIBase   string // default DefaultAPIBase (the edge); setting it turns the automatic fallback off

	// FallbackAPIBase is retried once when a call to APIBase fails with a
	// network error, timeout, HTTP 429 or 5xx. Default: OriginAPIBase when
	// APIBase is empty, none when APIBase is set. DisableFallback turns it off.
	FallbackAPIBase string
	DisableFallback bool

	// CacheDir is the folder for the signed lease cache. "" = per-user cache
	// folder (%LOCALAPPDATA%\Latchberry\cache, ~/Library/Caches/Latchberry,
	// ~/.cache/latchberry). Set MemoryCache to keep it in memory only.
	CacheDir    string
	MemoryCache bool

	Timeout        time.Duration // HTTP timeout per attempt, default 10s (ignored when HTTPClient is set)
	PublishableKey string        // optional lb_live_pk_... sent as Bearer token
	Version        string        // your app version, sent with validate/activate
	Platform       string        // platform label, default runtime.GOOS

	// DisableAutoFingerprint stops calls from using Fingerprint() when no
	// fingerprint is given.
	DisableAutoFingerprint bool

	Now        func() time.Time // clock override (tests)
	HTTPClient *http.Client     // custom transport / proxy
}

// Client is the license client for one product. Safe for concurrent use.
type Client struct {
	product  string
	pub      ed25519.PublicKey
	apiBase  string
	fallback string // "" = no fallback
	cacheDir string // "" = memory only
	pk       string
	version  string
	platform string
	autoFP   bool
	now      func() time.Time
	hc       *http.Client

	mu     sync.Mutex
	memory map[string]map[string]string
}

// New creates a Client.
func New(o Options) (*Client, error) {
	if o.Product == "" {
		return nil, &Error{Code: "INVALID_ARGUMENT", Message: "Product is required"}
	}
	pub, err := DecodePublicKey(o.PublicKey)
	if err != nil {
		return nil, err
	}
	c := &Client{
		product:  o.Product,
		pub:      pub,
		apiBase:  strings.TrimRight(o.APIBase, "/"),
		pk:       o.PublishableKey,
		version:  o.Version,
		platform: o.Platform,
		autoFP:   !o.DisableAutoFingerprint,
		now:      o.Now,
		hc:       o.HTTPClient,
		memory:   map[string]map[string]string{},
	}
	c.apiBase, c.fallback = resolveBases(o.APIBase, o.FallbackAPIBase, o.DisableFallback)
	if c.platform == "" {
		c.platform = runtime.GOOS
	}
	if c.now == nil {
		c.now = func() time.Time { return time.Now().UTC() }
	}
	if c.hc == nil {
		t := o.Timeout
		if t <= 0 {
			t = 10 * time.Second
		}
		c.hc = &http.Client{Timeout: t}
	}
	if !o.MemoryCache {
		c.cacheDir = o.CacheDir
		if c.cacheDir == "" {
			c.cacheDir = DefaultCacheDir()
		}
	}
	return c, nil
}

func resolveBases(apiBase, fallback string, disable bool) (string, string) {
	apiBase = strings.TrimRight(apiBase, "/")
	fallback = strings.TrimRight(fallback, "/")
	if apiBase == "" {
		apiBase = DefaultAPIBase
		if fallback == "" {
			fallback = OriginAPIBase
		}
	}
	if disable || fallback == apiBase {
		fallback = ""
	}
	return apiBase, fallback
}

// APIBase returns the primary API root.
func (c *Client) APIBase() string { return c.apiBase }

// FallbackAPIBase returns the fallback API root ("" = no fallback).
func (c *Client) FallbackAPIBase() string { return c.fallback }

// DefaultCacheDir is the per-user cache folder shared with the other SDKs.
func DefaultCacheDir() string {
	home, _ := os.UserHomeDir()
	switch runtime.GOOS {
	case "windows":
		root := os.Getenv("LOCALAPPDATA")
		if root == "" {
			root = filepath.Join(home, "AppData", "Local")
		}
		return filepath.Join(root, "Latchberry", "cache")
	case "darwin":
		return filepath.Join(home, "Library", "Caches", "Latchberry")
	}
	root := os.Getenv("XDG_CACHE_HOME")
	if root == "" {
		root = filepath.Join(home, ".cache")
	}
	return filepath.Join(root, "latchberry")
}

// Product returns the configured product id.
func (c *Client) Product() string { return c.product }

// Fingerprint returns sha256 hex of this machine's stable id, salted with the product id.
func (c *Client) Fingerprint() string { return Fingerprint(c.product) }

// ---------------------------------------------------------------- options

// CallOption customises one call.
type CallOption func(*callOpts)

type callOpts struct {
	fp      string
	fpSet   bool
	name    string
	version string
	meta    map[string]any
	ttl     int
	force   bool
}

// WithFingerprint sends this fingerprint instead of Fingerprint().
func WithFingerprint(fp string) CallOption { return func(o *callOpts) { o.fp, o.fpSet = fp, true } }

// WithoutFingerprint sends no fingerprint (validate / verify only).
func WithoutFingerprint() CallOption { return func(o *callOpts) { o.fp, o.fpSet = "", true } }

// WithName sets the device name sent on activate (default: hostname).
func WithName(name string) CallOption { return func(o *callOpts) { o.name = name } }

// WithVersion overrides Options.Version for this call.
func WithVersion(v string) CallOption { return func(o *callOpts) { o.version = v } }

// WithMeta attaches metadata to an activation.
func WithMeta(m map[string]any) CallOption { return func(o *callOpts) { o.meta = m } }

// WithTTL sets the checkout lease length in seconds (capped by the policy's offline grace).
func WithTTL(seconds int) CallOption { return func(o *callOpts) { o.ttl = seconds } }

// Force makes Validate skip the cached lease and ask the server.
func Force() CallOption { return func(o *callOpts) { o.force = true } }

func (c *Client) opts(list []CallOption) callOpts {
	var o callOpts
	for _, f := range list {
		f(&o)
	}
	if !o.fpSet && c.autoFP {
		o.fp = c.Fingerprint()
	}
	if o.version == "" {
		o.version = c.version
	}
	return o
}

func newNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (c *Client) headers() map[string]string {
	if c.pk == "" {
		return nil
	}
	return map[string]string{"Authorization": "Bearer " + c.pk}
}

func (c *Client) call(ctx context.Context, action string, body map[string]any, fp string) (*Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	nonce := newNonce()
	payload := map[string]any{"product": c.product, "nonce": nonce}
	for k, v := range body {
		if v == nil {
			continue
		}
		if s, ok := v.(string); ok && s == "" {
			continue
		}
		if n, ok := v.(int); ok && n == 0 {
			continue
		}
		if m, ok := v.(map[string]any); ok && m == nil {
			continue
		}
		payload[k] = v
	}
	if fp != "" {
		payload["fingerprint"] = fp
	}
	status, text, err := doRequestFallback(ctx, c.hc, "POST", c.apiBase, c.fallback, "/client/"+action, payload, c.headers())
	if err != nil {
		return nil, err
	}
	if status != 200 {
		if _, err := parseResponse(status, text); err != nil {
			return nil, err
		}
		return nil, &Error{Code: "BAD_RESPONSE", Message: "Unexpected HTTP status.", Status: status}
	}
	p, err := verifyEnvelope(text, c.pub, c.product, verifyOpts{nonce: nonce, fingerprint: fp, now: c.now(), checkClock: true})
	if err != nil {
		return nil, err
	}
	return newResult(p, stripData(text)), nil
}

// ------------------------------------------------------------------ cache

func (c *Client) cacheName(key string) string {
	sum := sha256.Sum256([]byte(c.product + "|" + key))
	return "lb_" + hex.EncodeToString(sum[:])[:40] + ".json"
}

func copySlots(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (c *Client) readSlots(key string) map[string]string {
	name := c.cacheName(key)
	c.mu.Lock()
	mem := copySlots(c.memory[name])
	c.mu.Unlock()
	if c.cacheDir == "" {
		return mem
	}
	b, err := os.ReadFile(filepath.Join(c.cacheDir, name))
	if err != nil {
		return mem
	}
	var data struct {
		Slots map[string]any `json:"slots"`
	}
	if json.Unmarshal(b, &data) != nil {
		return mem
	}
	out := map[string]string{}
	for k, v := range data.Slots {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out
}

func (c *Client) writeSlots(key string, slots map[string]string) {
	name := c.cacheName(key)
	c.mu.Lock()
	c.memory[name] = copySlots(slots)
	c.mu.Unlock()
	if c.cacheDir == "" {
		return
	}
	path := filepath.Join(c.cacheDir, name)
	if len(slots) == 0 {
		_ = os.Remove(path)
		return
	}
	// A read-only disk must never break licensing; the memory copy still works.
	if os.MkdirAll(c.cacheDir, 0o700) != nil {
		return
	}
	b, err := json.Marshal(map[string]any{"v": 1, "slots": slots})
	if err != nil {
		return
	}
	f, err := os.CreateTemp(c.cacheDir, ".lb_*.tmp")
	if err != nil {
		return
	}
	tmp := f.Name()
	_, werr := f.Write(b)
	cerr := f.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(tmp)
		return
	}
	if os.Rename(tmp, path) != nil {
		_ = os.Remove(path)
		if os.Rename(tmp, path) != nil {
			_ = os.Remove(tmp)
		}
	}
}

func (c *Client) store(key string, r *Result) {
	if r.Envelope == "" {
		return
	}
	if r.Valid {
		slots := c.readSlots(key)
		slot := "last"
		if r.Type() == "lease" {
			slot = "lease"
		}
		slots[slot] = r.Envelope
		c.writeSlots(key, slots)
	} else {
		c.ClearCache(key) // definitive negative answer from the server
	}
}

// ClearCache forgets every cached lease for key.
func (c *Client) ClearCache(key string) { c.writeSlots(key, map[string]string{}) }

// Cached returns cached results for key that still pass signature
// verification, newest lease expiry first. Tampered or foreign entries are
// dropped. Pass WithFingerprint / WithoutFingerprint like the other calls.
func (c *Client) Cached(key string, opts ...CallOption) []*Result {
	o := c.opts(opts)
	return c.cached(key, o.fp)
}

func (c *Client) cached(key, fp string) []*Result {
	var out []*Result
	for _, text := range c.readSlots(key) {
		p, err := verifyEnvelope(text, c.pub, c.product, verifyOpts{fingerprint: fp})
		if err != nil {
			continue
		}
		if lic, ok := p["license"].(map[string]any); ok {
			if k, ok := lic["key"].(string); ok && k != key {
				continue
			}
		}
		r := newResult(p, text)
		r.Cached = true
		out = append(out, r)
	}
	far := time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)
	exp := func(r *Result) time.Time {
		if t, ok := r.LeaseExpiresAt(); ok {
			return t
		}
		return far
	}
	sort.SliceStable(out, func(i, j int) bool { return exp(out[i]).After(exp(out[j])) })
	return out
}

func (c *Client) offline(key, fp string, cause error) (*Result, error) {
	now := c.now()
	var good []*Result
	for _, r := range c.cached(key, fp) {
		if r.Valid {
			good = append(good, r)
		}
	}
	for _, r := range good {
		if t, ok := r.LeaseExpiresAt(); !ok || now.Before(t) {
			r.Offline = true
			return r, nil
		}
	}
	if len(good) > 0 {
		r := newResult(good[0].Payload, good[0].Envelope)
		r.Offline, r.Cached, r.Valid = true, true, false
		r.Code = "LEASE_EXPIRED"
		r.Detail = "The server could not be reached and the offline lease has expired."
		return r, nil
	}
	return nil, cause
}

// ----------------------------------------------------------------- public

// Validate checks a license. It returns the cached signed lease until its
// recheck_after (no network call); if the server is unreachable (network
// error, timeout, HTTP 429/5xx) and the lease has not expired, it returns
// the lease with Offline == true, after that Valid == false, Code ==
// "LEASE_EXPIRED". Signature failures are returned as errors, never as a
// valid result.
func (c *Client) Validate(ctx context.Context, key string, opts ...CallOption) (*Result, error) {
	o := c.opts(opts)
	if !o.force {
		now := c.now()
		for _, r := range c.cached(key, o.fp) {
			ra, hasRA := r.RecheckAfter()
			exp, hasExp := r.LeaseExpiresAt()
			if r.Valid && hasRA && now.Before(ra) && (!hasExp || now.Before(exp)) {
				return r, nil
			}
		}
	}
	res, err := c.call(ctx, "validate", map[string]any{"key": key, "version": o.version, "platform": c.platform}, o.fp)
	if err != nil {
		if e := AsError(err); e != nil && e.IsNetwork() {
			return c.offline(key, o.fp, err)
		}
		return nil, err
	}
	c.store(key, res)
	return res, nil
}

func needFP(action, fp string) error {
	if fp == "" {
		return &Error{Code: "INVALID_ARGUMENT", Message: action + " needs a fingerprint"}
	}
	return nil
}

// Activate binds this device to the license (idempotent).
func (c *Client) Activate(ctx context.Context, key string, opts ...CallOption) (*Result, error) {
	o := c.opts(opts)
	if err := needFP("activate", o.fp); err != nil {
		return nil, err
	}
	name := o.name
	if name == "" {
		name, _ = os.Hostname()
	}
	body := map[string]any{"key": key, "name": name, "platform": c.platform, "version": o.version}
	if o.meta != nil {
		body["meta"] = o.meta
	}
	res, err := c.call(ctx, "activate", body, o.fp)
	if err != nil {
		return nil, err
	}
	c.store(key, res)
	return res, nil
}

// Deactivate frees this device's seat and forgets the cached lease.
func (c *Client) Deactivate(ctx context.Context, key string, opts ...CallOption) (*Result, error) {
	o := c.opts(opts)
	if err := needFP("deactivate", o.fp); err != nil {
		return nil, err
	}
	res, err := c.call(ctx, "deactivate", map[string]any{"key": key}, o.fp)
	if err != nil {
		return nil, err
	}
	c.ClearCache(key)
	return res, nil
}

// Heartbeat keeps a floating lease alive. Call it periodically while the app runs.
func (c *Client) Heartbeat(ctx context.Context, key string, opts ...CallOption) (*Result, error) {
	o := c.opts(opts)
	if err := needFP("heartbeat", o.fp); err != nil {
		return nil, err
	}
	res, err := c.call(ctx, "heartbeat", map[string]any{"key": key}, o.fp)
	if err != nil {
		return nil, err
	}
	c.store(key, res)
	return res, nil
}

// Checkout takes an offline lease (WithTTL seconds, capped by the policy's
// offline grace) and saves it to the cache for offline use.
func (c *Client) Checkout(ctx context.Context, key string, opts ...CallOption) (*Result, error) {
	o := c.opts(opts)
	if err := needFP("checkout", o.fp); err != nil {
		return nil, err
	}
	body := map[string]any{"key": key}
	if o.ttl > 0 {
		body["ttl"] = o.ttl
	}
	res, err := c.call(ctx, "checkout", body, o.fp)
	if err != nil {
		return nil, err
	}
	c.store(key, res)
	return res, nil
}

// VerifyOffline verifies an offline license file (no network). It returns
// an error if the file was tampered with or belongs to another product or
// device, and Valid == false, Code == "LEASE_EXPIRED" once the file expired.
// Only an explicit WithFingerprint is checked (no auto fingerprint).
func (c *Client) VerifyOffline(fileText string, opts ...CallOption) (*Result, error) {
	var o callOpts
	for _, f := range opts {
		f(&o)
	}
	p, err := verifyEnvelope(fileText, c.pub, c.product, verifyOpts{fingerprint: o.fp})
	if err != nil {
		return nil, err
	}
	r := newResult(p, fileText)
	if r.Valid {
		if exp, ok := r.LeaseExpiresAt(); ok && !c.now().Before(exp) {
			r.Valid, r.Code, r.Detail = false, "LEASE_EXPIRED", "This offline license file has expired."
		}
	}
	return r, nil
}

// VerifyEnvelope is the low-level check of any signed envelope (JSON
// string, []byte or decoded map) against the pinned key. nonce and
// fingerprint are checked only when non-empty.
func (c *Client) VerifyEnvelope(envelope any, nonce, fingerprint string) (*Result, error) {
	p, err := verifyEnvelope(envelope, c.pub, c.product, verifyOpts{nonce: nonce, fingerprint: fingerprint, now: c.now(), checkClock: true})
	if err != nil {
		return nil, err
	}
	text := ""
	switch v := envelope.(type) {
	case string:
		text = v
	case []byte:
		text = string(v)
	}
	return newResult(p, text), nil
}

// Ping calls GET /client/ping and returns {"ok": true, "time": ...}.
func (c *Client) Ping(ctx context.Context) (map[string]any, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	status, text, err := doRequestFallback(ctx, c.hc, "GET", c.apiBase, c.fallback, "/client/ping", nil, c.headers())
	if err != nil {
		return nil, err
	}
	v, err := parseResponse(status, text)
	if err != nil {
		return nil, err
	}
	m, _ := v.(map[string]any)
	return m, nil
}

// FetchPublicKey fetches a product's public key (base64). Tooling helper
// only: ship the key pinned in your app instead of fetching it at runtime.
// apiBase "" = the edge with the origin as fallback.
func FetchPublicKey(ctx context.Context, product, apiBase string) (string, error) {
	return FetchPublicKeyFrom(ctx, product, apiBase, "")
}

// FetchPublicKeyFrom is FetchPublicKey with an explicit fallback API root
// (same defaults as Options.APIBase / Options.FallbackAPIBase).
func FetchPublicKeyFrom(ctx context.Context, product, apiBase, fallbackAPIBase string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	primary, fallback := resolveBases(apiBase, fallbackAPIBase, false)
	status, text, err := doRequestFallback(ctx, &http.Client{Timeout: 10 * time.Second}, "GET", primary, fallback,
		"/client/products/"+product+"/public-key", nil, nil)
	if err != nil {
		return "", err
	}
	v, err := parseResponse(status, text)
	if err != nil {
		return "", err
	}
	m, _ := v.(map[string]any)
	s, _ := m["public_key"].(string)
	return s, nil
}
