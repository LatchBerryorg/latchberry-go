package latchberry

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Object is a decoded JSON object returned by the REST API.
type Object = map[string]any

// Page is one page of a list call. NextCursor is "" on the last page.
type Page struct {
	Data       []Object
	NextCursor string
}

// AdminOptions configures an Admin client.
type AdminOptions struct {
	SecretKey  string        // lb_live_sk_... or lb_test_sk_... (required)
	APIBase    string        // default OriginAPIBase (admin calls never use the edge or a fallback)
	Timeout    time.Duration // default 30s (ignored when HTTPClient is set)
	HTTPClient *http.Client
}

// Admin is the server-side client for the Latchberry REST API. Use it only
// on your backend: it holds your secret key.
type Admin struct {
	secret  string
	apiBase string
	hc      *http.Client

	Licenses         *Licenses
	Products         *Products
	Policies         *Policies
	Customers        *Customers
	Machines         *Machines
	WebhookEndpoints *WebhookEndpoints
	Events           *Events
}

// NewAdmin creates an Admin client.
func NewAdmin(o AdminOptions) (*Admin, error) {
	if o.SecretKey == "" || strings.Contains(o.SecretKey, "_pk_") {
		return nil, &Error{Code: "INVALID_ARGUMENT", Message: "Admin needs a secret key (lb_live_sk_... or lb_test_sk_...)"}
	}
	a := &Admin{secret: o.SecretKey, apiBase: strings.TrimRight(o.APIBase, "/"), hc: o.HTTPClient}
	if a.apiBase == "" {
		a.apiBase = OriginAPIBase
	}
	if a.hc == nil {
		t := o.Timeout
		if t <= 0 {
			t = 30 * time.Second
		}
		a.hc = &http.Client{Timeout: t}
	}
	a.Licenses = &Licenses{a}
	a.Products = &Products{a}
	a.Policies = &Policies{a}
	a.Customers = &Customers{a}
	a.Machines = &Machines{a}
	a.WebhookEndpoints = &WebhookEndpoints{a}
	a.Events = &Events{a}
	return a, nil
}

// TestMode reports whether the secret key is a test-mode key.
func (a *Admin) TestMode() bool { return strings.HasPrefix(a.secret, "lb_test_") }

func (a *Admin) raw(ctx context.Context, method, path string, body any, query url.Values) (any, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	status, text, err := doRequest(ctx, a.hc, method, buildURL(a.apiBase, path, query), body,
		map[string]string{"Authorization": "Bearer " + a.secret})
	if err != nil {
		return nil, err
	}
	return parseResponse(status, text)
}

// Request calls any endpoint and returns its "data" field.
func (a *Admin) Request(ctx context.Context, method, path string, body any, query url.Values) (any, error) {
	v, err := a.raw(ctx, method, path, body, query)
	if err != nil {
		return nil, err
	}
	if m, ok := v.(map[string]any); ok {
		if d, ok := m["data"]; ok {
			return d, nil
		}
	}
	return v, nil
}

func (a *Admin) object(ctx context.Context, method, path string, body any) (Object, error) {
	v, err := a.Request(ctx, method, path, body, nil)
	if err != nil {
		return nil, err
	}
	m, _ := v.(map[string]any)
	return m, nil
}

// RequestList calls a list endpoint.
func (a *Admin) RequestList(ctx context.Context, path string, query url.Values) (*Page, error) {
	v, err := a.raw(ctx, "GET", path, nil, query)
	if err != nil {
		return nil, err
	}
	p := &Page{}
	var arr []any
	if m, ok := v.(map[string]any); ok {
		arr, _ = m["data"].([]any)
		p.NextCursor, _ = m["next_cursor"].(string)
	} else {
		arr, _ = v.([]any)
	}
	for _, x := range arr {
		if o, ok := x.(map[string]any); ok {
			p.Data = append(p.Data, o)
		}
	}
	return p, nil
}

// Me returns the workspace, plan and usage.
func (a *Admin) Me(ctx context.Context) (Object, error) { return a.object(ctx, "GET", "/me", nil) }

func esc(s string) string { return url.PathEscape(s) }

func q(kv ...string) url.Values {
	v := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			v.Set(kv[i], kv[i+1])
		}
	}
	return v
}

func itoa(n int) string {
	if n <= 0 {
		return ""
	}
	return strconv.Itoa(n)
}

// ---------------------------------------------------------------- licenses

// Licenses is the /licenses resource.
type Licenses struct{ a *Admin }

// LicenseCreate is the body of Licenses.Create. Product is required.
type LicenseCreate struct {
	Product       string         `json:"product"`
	Policy        string         `json:"policy,omitempty"`
	CustomerEmail string         `json:"customer_email,omitempty"`
	CustomerName  string         `json:"customer_name,omitempty"`
	Key           string         `json:"key,omitempty"` // custom key
	ExpiresAt     string         `json:"expires_at,omitempty"`
	MaxMachines   int            `json:"max_machines,omitempty"`
	Entitlements  []string       `json:"entitlements,omitempty"`
	Metadata      map[string]any `json:"metadata,omitempty"`
	SendEmail     bool           `json:"send_email"` // Latchberry emails the key to the buyer
}

// LicenseList filters Licenses.List.
type LicenseList struct {
	Product, Status, Email, Q, Cursor string
	Limit                             int
}

// Create issues a license. The returned object includes "key".
func (l *Licenses) Create(ctx context.Context, p LicenseCreate) (Object, error) {
	return l.a.object(ctx, "POST", "/licenses", p)
}

// Get fetches a license by id or key.
func (l *Licenses) Get(ctx context.Context, idOrKey string) (Object, error) {
	return l.a.object(ctx, "GET", "/licenses/"+esc(idOrKey), nil)
}

// List returns one page of licenses.
func (l *Licenses) List(ctx context.Context, f LicenseList) (*Page, error) {
	return l.a.RequestList(ctx, "/licenses", q("product", f.Product, "status", f.Status, "email", f.Email,
		"q", f.Q, "limit", itoa(f.Limit), "cursor", f.Cursor))
}

// Each calls fn for every license matching f, following cursors. Return a
// non-nil error from fn to stop.
func (l *Licenses) Each(ctx context.Context, f LicenseList, fn func(Object) error) error {
	for {
		p, err := l.List(ctx, f)
		if err != nil {
			return err
		}
		for _, o := range p.Data {
			if err := fn(o); err != nil {
				return err
			}
		}
		if p.NextCursor == "" {
			return nil
		}
		f.Cursor = p.NextCursor
	}
}

// Update PATCHes fields: expires_at, max_machines, entitlements, metadata, note.
func (l *Licenses) Update(ctx context.Context, id string, fields map[string]any) (Object, error) {
	return l.a.object(ctx, "PATCH", "/licenses/"+esc(id), fields)
}

func (l *Licenses) action(ctx context.Context, id, act string, body any) (Object, error) {
	if body == nil {
		body = map[string]any{}
	}
	return l.a.object(ctx, "POST", "/licenses/"+esc(id)+"/"+act, body)
}

// Suspend a license.
func (l *Licenses) Suspend(ctx context.Context, id string) (Object, error) {
	return l.action(ctx, id, "suspend", nil)
}

// Reinstate a suspended license.
func (l *Licenses) Reinstate(ctx context.Context, id string) (Object, error) {
	return l.action(ctx, id, "reinstate", nil)
}

// Revoke a license (refunds, chargebacks).
func (l *Licenses) Revoke(ctx context.Context, id string) (Object, error) {
	return l.action(ctx, id, "revoke", nil)
}

// Renew extends a license by days (0 = the policy's duration).
func (l *Licenses) Renew(ctx context.Context, id string, days int) (Object, error) {
	body := map[string]any{}
	if days > 0 {
		body["days"] = days
	}
	return l.action(ctx, id, "renew", body)
}

// ResetMachines removes every activated machine.
func (l *Licenses) ResetMachines(ctx context.Context, id string) (Object, error) {
	return l.action(ctx, id, "reset-machines", nil)
}

// Offline creates an offline license file; the returned envelope is the
// file content (marshal it to JSON). fingerprint / expiresAt may be "".
func (l *Licenses) Offline(ctx context.Context, id, fingerprint, expiresAt string) (Object, error) {
	body := map[string]any{}
	if fingerprint != "" {
		body["fingerprint"] = fingerprint
	}
	if expiresAt != "" {
		body["expires_at"] = expiresAt
	}
	return l.action(ctx, id, "offline", body)
}

// Send emails the key to the license's customer.
func (l *Licenses) Send(ctx context.Context, id string) (Object, error) {
	return l.action(ctx, id, "send", nil)
}

// Machines lists the license's activated machines.
func (l *Licenses) Machines(ctx context.Context, id string) (*Page, error) {
	return l.a.RequestList(ctx, "/machines", q("license", id))
}

// ---------------------------------------------------------------- products

// Products is the /products resource.
type Products struct{ a *Admin }

// ProductCreate is the body of Products.Create.
type ProductCreate struct {
	Name     string `json:"name"`
	Platform string `json:"platform,omitempty"` // desktop | web | roblox | mobile | other
	URL      string `json:"url,omitempty"`
}

func (p *Products) List(ctx context.Context, limit int, cursor string) (*Page, error) {
	return p.a.RequestList(ctx, "/products", q("limit", itoa(limit), "cursor", cursor))
}
func (p *Products) Create(ctx context.Context, b ProductCreate) (Object, error) {
	return p.a.object(ctx, "POST", "/products", b)
}
func (p *Products) Get(ctx context.Context, id string) (Object, error) {
	return p.a.object(ctx, "GET", "/products/"+esc(id), nil)
}
func (p *Products) Update(ctx context.Context, id string, fields map[string]any) (Object, error) {
	return p.a.object(ctx, "PATCH", "/products/"+esc(id), fields)
}
func (p *Products) Delete(ctx context.Context, id string) error {
	_, err := p.a.Request(ctx, "DELETE", "/products/"+esc(id), nil, nil)
	return err
}

// ---------------------------------------------------------------- policies

// Policies is the /policies resource.
type Policies struct{ a *Admin }

// PolicyCreate is the body of Policies.Create. Use NewPolicy for the contract defaults.
type PolicyCreate struct {
	Product            string   `json:"product"`
	Name               string   `json:"name"`
	MaxMachines        int      `json:"max_machines"`
	RequireFingerprint bool     `json:"require_fingerprint"`
	DurationDays       *int     `json:"duration_days"` // nil = perpetual
	Trial              bool     `json:"trial"`
	Floating           bool     `json:"floating"`
	OfflineGraceHours  int      `json:"offline_grace_hours"`
	RecheckHours       int      `json:"recheck_hours"`
	Entitlements       []string `json:"entitlements"`
	MinVersion         string   `json:"min_version,omitempty"`
	MaxVersion         string   `json:"max_version,omitempty"`
	MoveCooldownHours  int      `json:"move_cooldown_hours,omitempty"`
	KeyFormat          string   `json:"key_format,omitempty"`
	KeyPrefix          string   `json:"key_prefix,omitempty"`
}

// NewPolicy returns a PolicyCreate with the contract defaults (1 machine,
// fingerprint required, perpetual, 72 h offline grace, 6 h recheck).
func NewPolicy(product, name string) PolicyCreate {
	return PolicyCreate{Product: product, Name: name, MaxMachines: 1, RequireFingerprint: true,
		OfflineGraceHours: 72, RecheckHours: 6, Entitlements: []string{}}
}

func (p *Policies) List(ctx context.Context, product string, limit int, cursor string) (*Page, error) {
	return p.a.RequestList(ctx, "/policies", q("product", product, "limit", itoa(limit), "cursor", cursor))
}
func (p *Policies) Create(ctx context.Context, b PolicyCreate) (Object, error) {
	if b.Entitlements == nil {
		b.Entitlements = []string{}
	}
	return p.a.object(ctx, "POST", "/policies", b)
}
func (p *Policies) Get(ctx context.Context, id string) (Object, error) {
	return p.a.object(ctx, "GET", "/policies/"+esc(id), nil)
}
func (p *Policies) Update(ctx context.Context, id string, fields map[string]any) (Object, error) {
	return p.a.object(ctx, "PATCH", "/policies/"+esc(id), fields)
}
func (p *Policies) Delete(ctx context.Context, id string) error {
	_, err := p.a.Request(ctx, "DELETE", "/policies/"+esc(id), nil, nil)
	return err
}

// ------------------------------------------------------------- the rest

// Customers is the /customers resource.
type Customers struct{ a *Admin }

func (c *Customers) List(ctx context.Context, email string, limit int, cursor string) (*Page, error) {
	return c.a.RequestList(ctx, "/customers", q("email", email, "limit", itoa(limit), "cursor", cursor))
}
func (c *Customers) Create(ctx context.Context, email, name string) (Object, error) {
	body := map[string]any{"email": email}
	if name != "" {
		body["name"] = name
	}
	return c.a.object(ctx, "POST", "/customers", body)
}

// Machines is the /machines resource.
type Machines struct{ a *Admin }

func (m *Machines) List(ctx context.Context, license string) (*Page, error) {
	return m.a.RequestList(ctx, "/machines", q("license", license))
}

// Delete deactivates a machine from the server side.
func (m *Machines) Delete(ctx context.Context, id string) error {
	_, err := m.a.Request(ctx, "DELETE", "/machines/"+esc(id), nil, nil)
	return err
}

// WebhookEndpoints is the /webhook-endpoints resource.
type WebhookEndpoints struct{ a *Admin }

func (w *WebhookEndpoints) List(ctx context.Context) (*Page, error) {
	return w.a.RequestList(ctx, "/webhook-endpoints", nil)
}

// Create registers an endpoint; the response contains "secret" exactly once.
// nil events = all ("*").
func (w *WebhookEndpoints) Create(ctx context.Context, endpointURL string, events []string) (Object, error) {
	if len(events) == 0 {
		events = []string{"*"}
	}
	return w.a.object(ctx, "POST", "/webhook-endpoints", map[string]any{"url": endpointURL, "events": events})
}
func (w *WebhookEndpoints) Delete(ctx context.Context, id string) error {
	_, err := w.a.Request(ctx, "DELETE", "/webhook-endpoints/"+esc(id), nil, nil)
	return err
}

// Events is the /events resource.
type Events struct{ a *Admin }

func (e *Events) List(ctx context.Context, eventType string, limit int) (*Page, error) {
	return e.a.RequestList(ctx, "/events", q("type", eventType, "limit", itoa(limit)))
}
