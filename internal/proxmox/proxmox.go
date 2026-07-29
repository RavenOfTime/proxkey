// Package proxmox is a minimal Proxmox VE API client using only the standard
// library. Authentication uses an API token via the header:
//
//	Authorization: PVEAPIToken=<token_id>=<secret>
package proxmox

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/RavenOfTime/proxkey/internal/logging"
)

// Client talks to a single Proxmox endpoint.
type Client struct {
	BaseURL string // e.g. https://pve1.local:8006
	TokenID string // user@realm!tokenname
	Secret  string
	HTTP    *http.Client
}

// Options controls how a Client authenticates the server.
type Options struct {
	// CertSHA256 pins the leaf certificate by lowercase-hex SHA-256
	// fingerprint. When set it takes precedence over Insecure.
	CertSHA256 string
	// Insecure disables certificate verification entirely. Only honoured when
	// CertSHA256 is empty. This exposes the API token to any interceptor.
	Insecure bool
}

// New builds a Client.
//
// Server authentication follows a strict precedence: a configured certificate
// pin wins, then the system trust store, and verification is disabled only when
// the operator explicitly asked for it. The API token travels in a plain
// Authorization header, so an unauthenticated connection hands that token to
// anyone in the middle — hence pinning rather than InsecureSkipVerify as the
// default answer to Proxmox's self-signed certificate.
func New(baseURL, tokenID, secret string, opts Options) *Client {
	host := ""
	if u, err := url.Parse(baseURL); err == nil {
		host = u.Host
	}
	tr := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsConfigFor(host, NormalizeFingerprint(opts.CertSHA256), opts.Insecure),
		},
	}
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		TokenID: tokenID,
		Secret:  secret,
		HTTP:    tr,
	}
}

// apiResponse is the standard Proxmox envelope: {"data": ...}.
type apiResponse struct {
	Data   json.RawMessage `json:"data"`
	Errors map[string]any  `json:"errors,omitempty"`
}

// request performs an HTTP request against /api2/json<path>. For non-GET
// methods, form (if non-nil) is sent as an x-www-form-urlencoded body. It
// returns the raw "data" field of the response envelope.
func (c *Client) request(method, path string, form url.Values) (json.RawMessage, error) {
	full := c.BaseURL + "/api2/json" + path
	var body io.Reader
	if method == http.MethodGet {
		if len(form) > 0 {
			full += "?" + form.Encode()
		}
	} else if form != nil {
		body = strings.NewReader(form.Encode())
	}

	req, err := http.NewRequest(method, full, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "PVEAPIToken="+c.TokenID+"="+c.Secret)
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	// Debug-log the request body (redacted) before sending. The Authorization
	// header is never logged. Bodies carry sshkeys= and other config values, so
	// this only runs at Debug and passes through Redact.
	if form != nil && logging.Enabled() {
		logging.Debug("proxmox request body", "method", method, "path", path, "body", form.Encode())
	}

	start := time.Now()
	resp, err := c.HTTP.Do(req)
	if err != nil {
		logging.Debug("proxmox request error", "method", method, "path", path, "err", err.Error())
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	logging.Debug("proxmox request",
		"method", method, "path", path,
		"status", resp.StatusCode, "duration_ms", time.Since(start).Milliseconds())
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &APIError{Status: resp.StatusCode, Path: path, Body: strings.TrimSpace(string(raw))}
	}
	if len(raw) == 0 {
		return nil, nil
	}
	var env apiResponse
	if err := json.Unmarshal(raw, &env); err != nil {
		// Some endpoints return a bare body; surface it.
		return nil, fmt.Errorf("%s %s: decode response: %w", method, path, err)
	}
	return env.Data, nil
}

// APIError is a non-2xx response from the Proxmox API.
type APIError struct {
	Status int
	Path   string
	Body   string
}

func (e *APIError) Error() string {
	msg := e.Body
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	return fmt.Sprintf("proxmox %s: HTTP %d: %s", e.Path, e.Status, msg)
}

// StatusCode returns the HTTP status, or 0 if err is not an *APIError.
func StatusCode(err error) int {
	if ae, ok := err.(*APIError); ok {
		return ae.Status
	}
	return 0
}

// Get performs a GET and unmarshals the "data" field into out.
func (c *Client) Get(path string, form url.Values, out any) error {
	data, err := c.request(http.MethodGet, path, form)
	if err != nil {
		return err
	}
	if out == nil || len(data) == 0 {
		return nil
	}
	return json.Unmarshal(data, out)
}

// Put performs a PUT with a form body.
func (c *Client) Put(path string, form url.Values) error {
	_, err := c.request(http.MethodPut, path, form)
	return err
}

// Post performs a POST with a form body and unmarshals "data" into out (out may
// be nil).
func (c *Client) Post(path string, form url.Values, out any) error {
	data, err := c.request(http.MethodPost, path, form)
	if err != nil {
		return err
	}
	if out == nil || len(data) == 0 {
		return nil
	}
	return json.Unmarshal(data, out)
}

// Delete performs a DELETE and unmarshals "data" into out (out may be nil).
// Proxmox DELETE parameters travel in the query string, so callers that need to
// pass options (e.g. purge=1) append them to path themselves.
func (c *Client) Delete(path string, out any) error {
	data, err := c.request(http.MethodDelete, path, nil)
	if err != nil {
		return err
	}
	if out == nil || len(data) == 0 {
		return nil
	}
	return json.Unmarshal(data, out)
}
