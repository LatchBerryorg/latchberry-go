# Latchberry for Go

Official Go SDK for [Latchberry](https://latchberry.vercel.app) software licensing.
Activate and validate license keys, cache Ed25519-signed leases for offline use, verify
offline license files, manage licenses from your backend and verify webhooks.

- **Standard library only** (`crypto/ed25519`, `net/http`, `encoding/json`). Go 1.21+.
- Windows, macOS, Linux, BSD. Safe for concurrent use. MIT licensed.
- Same behaviour, cache format and machine fingerprint as the Python, JavaScript, Rust and .NET SDKs.

## Install

Today, download the module from our site and point your `go.mod` at it:

```bash
curl -LO https://latchberry.vercel.app/sdk/go/latchberry-go-1.0.1.zip
unzip latchberry-go-1.0.1.zip -d third_party/latchberry-go
go mod edit -require=github.com/latchberryorg/latchberry-go@v1.0.1
go mod edit -replace=github.com/latchberryorg/latchberry-go=./third_party/latchberry-go
```

Or with the Go toolchain (same module path, so your imports never change):

```bash
go get github.com/latchberryorg/latchberry-go@v1.0.1
```

Source: https://github.com/LatchBerryorg/latchberry-go · Reference: https://pkg.go.dev/github.com/latchberryorg/latchberry-go

```go
import "github.com/latchberryorg/latchberry-go"
```

## Quickstart: inside your app

Get your **product id** and **public key** from the dashboard (Product → Signing key).
The key is pinned: responses signed by any other key are rejected.

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/latchberryorg/latchberry-go"
)

func main() {
	lb, err := latchberry.New(latchberry.Options{
		Product:   "prod_8Kx2mQ",
		PublicKey: "<44-char base64 key from the dashboard>",
		Version:   "2.1.0", // optional: your app version
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()
	key := "ABCD-EFGH-JKLM-NPQR"

	r, err := lb.Activate(ctx, key) // binds this machine (idempotent)
	if err != nil {
		log.Fatal(err) // network problem or forged answer (see Errors)
	}
	if !r.Valid {
		log.Fatalf("license problem: %s - %s", r.Code, r.Detail)
	}

	// On every later start:
	r, err = lb.Validate(ctx, key)
	if err == nil && r.Valid {
		if r.Has("pro") {
			fmt.Println("pro features on")
		}
	} else if err == nil {
		fmt.Println(r.Code, r.Detail) // EXPIRED, SUSPENDED, REVOKED, NOT_ACTIVATED, LEASE_EXPIRED ...
	}
}
```

`Result` fields: `Valid`, `Code`, `Detail`, `License` (map), `Machine` (map or nil), `Payload`
(the full verified payload), `Offline`, `Cached`, `Envelope` (raw signed JSON), plus
`Has(entitlement)`, `Entitlements()`, `Type()`, `ExpiresAt()`, `LeaseExpiresAt()`, `RecheckAfter()`.

### Client methods

| Method | What it does |
|---|---|
| `Fingerprint()` | sha256 hex of this machine's stable id, salted with the product id |
| `Activate(ctx, key, opts...)` | Bind this device (`WithName`, `WithVersion`, `WithMeta`) |
| `Validate(ctx, key, opts...)` | Check the license, cache-aware (`Force()` skips the cache) |
| `Deactivate(ctx, key, opts...)` | Free this device's seat and forget the cached lease |
| `Heartbeat(ctx, key, opts...)` | Keep a floating seat alive |
| `Checkout(ctx, key, WithTTL(seconds))` | Take an offline lease and cache it |
| `VerifyOffline(fileText, opts...)` | Verify an offline license file, no network |
| `VerifyEnvelope(env, nonce, fp)` | Low-level check of any signed envelope |
| `Cached(key)` / `ClearCache(key)` | Inspect / forget cached leases |
| `Ping(ctx)`, `latchberry.FetchPublicKey(ctx, product, apiBase)` | Helpers |

Calls use `Fingerprint()` automatically. Pass `WithFingerprint("...")` to use another one,
`WithoutFingerprint()` to send none, or set `Options.DisableAutoFingerprint`.

Options: `APIBase` (default `https://latchberry-edge.latchberry.workers.dev/v1`, the edge),
`FallbackAPIBase` / `DisableFallback` (see below), `CacheDir`, `MemoryCache`, `Timeout` (10 s per attempt), `PublishableKey`, `Version`, `Platform`, `HTTPClient` (proxies, custom
transports), `Now` (clock override for tests).

## Endpoints and fallback

The client talks to the Cloudflare edge by default: `https://latchberry-edge.latchberry.workers.dev/v1`
(`DefaultAPIBase`). If a call to the edge fails with a network error, a timeout, HTTP 429 or any 5xx,
the SDK repeats the same request once against the origin, `https://latchberry.vercel.app/v1`
(`OriginAPIBase`). Only if that also fails does it fall back to the cached signed lease. Other answers
(2xx, 4xx except 429) are final and never retried. Both endpoints sign with the same product key, so the
pinned public key verifies either answer. Worst case before the lease is used: 2 x `Timeout`.

```go
latchberry.New(latchberry.Options{Product: p, PublicKey: k})                        // edge, then origin
latchberry.New(latchberry.Options{Product: p, PublicKey: k, DisableFallback: true}) // edge only
latchberry.New(latchberry.Options{Product: p, PublicKey: k, APIBase: latchberry.OriginAPIBase}) // origin only
latchberry.New(latchberry.Options{Product: p, PublicKey: k, APIBase: "https://a.example/v1", FallbackAPIBase: "https://b.example/v1"})
```

Setting `APIBase` turns the automatic fallback off unless you also set `FallbackAPIBase`.
`DisableFallback: true` turns it off (Go has no "explicitly empty" string, so this flag replaces the
empty-string switch the other SDKs use). `client.APIBase()` / `client.FallbackAPIBase()` report the
effective values. `Admin` always uses the origin and never falls back.

## Leases and offline use

Every answer is a signed envelope with two times:

- `recheck_after` (default issued + 6 h): until then `Validate` returns the cached answer without a
  network call (`r.Cached == true`).
- `lease_expires_at` (default issued + 72 h): if the server cannot be reached (no network, timeout,
  HTTP 429/5xx), `Validate` returns the cached lease with `r.Offline == true` until this time, then
  `Valid == false, Code == "LEASE_EXPIRED"`.

Leases are cached per user (`%LOCALAPPDATA%\Latchberry\cache`, `~/Library/Caches/Latchberry`,
`~/.cache/latchberry`), in the same file format as the other SDKs. Every cached entry is
re-verified when it is loaded, so editing the cache cannot unlock anything. A definitive negative
answer (suspended, revoked, expired ...) clears the cache.

```go
lb.Checkout(ctx, key, latchberry.WithTTL(7*24*3600)) // long trip offline (capped by the policy)
```

## Offline license files

```go
text, _ := os.ReadFile("license.lic")
r, err := lb.VerifyOffline(string(text), latchberry.WithFingerprint(lb.Fingerprint()))
// err != nil: tampered / other product / other device. r.Code == "LEASE_EXPIRED" once the file expired.
```

## Server side: issue licenses from your backend

Use a **secret key** (`lb_live_sk_...` or `lb_test_sk_...`). Never ship it in an app.

```go
admin, _ := latchberry.NewAdmin(latchberry.AdminOptions{SecretKey: os.Getenv("LATCHBERRY_SECRET_KEY")})

lic, err := admin.Licenses.Create(ctx, latchberry.LicenseCreate{
	Product:       "prod_8Kx2mQ",
	CustomerEmail: "buyer@example.com",
	Metadata:      map[string]any{"order_id": "PAY-123"},
	SendEmail:     true, // Latchberry emails the key to the buyer
})
fmt.Println(lic["key"])

admin.Licenses.Suspend(ctx, lic["id"].(string))
admin.Licenses.Renew(ctx, lic["id"].(string), 365)
admin.Licenses.Each(ctx, latchberry.LicenseList{Product: "prod_8Kx2mQ", Status: "active"},
	func(l latchberry.Object) error { fmt.Println(l["key"]); return nil })
```

Resources: `Licenses` (`Create Get List Each Update Suspend Reinstate Revoke Renew ResetMachines
Offline Send Machines`), `Products`, `Policies` (`latchberry.NewPolicy(product, name)` gives the
defaults), `Customers`, `Machines`, `WebhookEndpoints`, `Events`, `Me`, and
`Request(ctx, method, path, body, query)` for anything else.

## Webhooks from Latchberry

```go
http.HandleFunc("/latchberry/webhook", func(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body) // RAW body
	ev, err := latchberry.VerifyWebhook(os.Getenv("LATCHBERRY_WEBHOOK_SECRET"),
		r.Header.Get(latchberry.SignatureHeader), body)
	if err != nil {
		http.Error(w, "bad signature", 400)
		return
	}
	if ev["type"] == "license.revoked" { /* ... */ }
	w.WriteHeader(204)
})
```

## Errors

Every error is a `*latchberry.Error` (`latchberry.AsError(err)`, `latchberry.ErrorCode(err)`)
with `Code`, `Message`, `Status`, `Field`, plus `IsNetwork()` and `IsSignature()`:

| Code | When |
|---|---|
| `BAD_SIGNATURE` | not signed by your product key |
| `NONCE_MISMATCH` | replayed response |
| `PRODUCT_MISMATCH` | signed for another product |
| `FINGERPRINT_MISMATCH` | bound to another device |
| `CLOCK_SKEW` | response issued > 5 min in the future: local clock is wrong |
| `NETWORK_ERROR` | server unreachable and no usable cached lease |
| `INVALID_ARGUMENT` | e.g. activate without a fingerprint |
| `unauthorized`, `not_found`, `invalid_request`, `rate_limited`, `plan_limit`, `server_error` ... | API errors |

License states are **not** errors: they come back as `r.Valid == false` with a `Code`.

## Fingerprints

`Fingerprint()` = `sha256_hex(product_id + ":" + lowercase(machine_id))`, with the Windows
`MachineGuid`, macOS `IOPlatformUUID` or Linux `/etc/machine-id`. The raw id never leaves the
device. Apps built with any Latchberry SDK on one machine count as one device.

## Testing

```bash
go test ./...                                 # shared vectors, lease cache, webhooks, mock-API flow and
                                              # edge -> origin fallback vs two mock APIs (needs node)
LATCHBERRY_LIVE=1 go test -run TestLive ./... # two validate calls against the deployed edge (LATCHBERRY_LIVE_FP = activated test fingerprint)
```

## Changelog

- 1.0.1: Default endpoint is the Cloudflare edge; on 429/5xx/timeout/network error the SDK retries once against the origin before using the cached lease. New `FallbackAPIBase` / `DisableFallback` options, `OriginAPIBase`, `FetchPublicKeyFrom`.
- 1.0.0: First release.

MIT License.
