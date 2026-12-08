package engine

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"romdal/pkg/protocol"
)

// ControlClient communicates with romdal-control over outbound HTTPS (or HTTP in debug mode).
type ControlClient struct {
	baseURL    string
	debugMode  bool
	httpClient *http.Client
}

// NewControlClient builds an outbound HTTP/HTTPS client configured with optional custom CA roots.
func NewControlClient(cfg Config) (*ControlClient, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CACertPath != "" {
		pemBytes, err := os.ReadFile(cfg.CACertPath)
		if err != nil {
			return nil, fmt.Errorf("read ca_cert_path %q: %w", cfg.CACertPath, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("parse ca_cert_path %q: no valid certificates", cfg.CACertPath)
		}
		tlsCfg.RootCAs = pool
	}
	tr := &http.Transport{
		TLSClientConfig: tlsCfg,
	}
	debugMode := cfg.DebugMode
	return &ControlClient{
		baseURL:   strings.TrimRight(cfg.ControlURL, "/"),
		debugMode: debugMode,
		httpClient: &http.Client{
			Timeout:   cfg.HTTPTimeout,
			Transport: tr,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 10 {
					return fmt.Errorf("stopped after 10 redirects")
				}
				if !debugMode && !strings.EqualFold(req.URL.Scheme, "https") {
					return fmt.Errorf("refusing redirect downgrade to non-HTTPS URL %q", req.URL.String())
				}
				return nil
			},
		},
	}, nil
}

// Enroll redeems a one-time bootstrap_token for a node_id and node_token.
func (c *ControlClient) Enroll(ctx context.Context, req protocol.EnrollRequest) (*protocol.EnrollResponse, error) {
	var resp protocol.EnrollResponse
	if err := c.doJSON(ctx, http.MethodPost, "/agent/v1/enroll", "", "", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// Poll sends node capabilities in the JSON body and retrieves the next task if available.
func (c *ControlClient) Poll(ctx context.Context, creds Credentials, req protocol.PollRequest) (*protocol.PollResponse, error) {
	var resp protocol.PollResponse
	if err := c.doJSON(ctx, http.MethodPost, "/agent/v1/poll", creds.NodeID, creds.NodeToken, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// Ack reports task execution outcome back to romdal-control.
func (c *ControlClient) Ack(ctx context.Context, creds Credentials, req protocol.AckRequest) (*protocol.AckResponse, error) {
	var resp protocol.AckResponse
	if err := c.doJSON(ctx, http.MethodPost, "/agent/v1/ack", creds.NodeID, creds.NodeToken, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// GetRelease fetches signed release metadata.
func (c *ControlClient) GetRelease(ctx context.Context, creds Credentials, version string) (*protocol.ReleaseMetadata, error) {
	var resp protocol.ReleaseMetadata
	path := "/agent/v1/releases/" + version
	if err := c.doJSON(ctx, http.MethodGet, path, creds.NodeID, creds.NodeToken, nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// DownloadReleaseBundle downloads a release archive into destPath (bounded by 64MB).
func (c *ControlClient) DownloadReleaseBundle(ctx context.Context, creds Credentials, version, bundleURL, destPath string) error {
	targetURL := bundleURL
	if targetURL == "" {
		targetURL = c.baseURL + "/agent/v1/releases/" + version + "/bundle"
	} else if strings.HasPrefix(targetURL, "/") {
		targetURL = c.baseURL + targetURL
	}

	parsedURL, err := url.Parse(targetURL)
	if err != nil || parsedURL.Host == "" {
		return fmt.Errorf("invalid bundle URL %q", targetURL)
	}
	switch strings.ToLower(parsedURL.Scheme) {
	case "https":
	case "http":
		if !c.debugMode {
			return fmt.Errorf("refusing insecure http:// bundle URL %q without debug_mode", targetURL)
		}
	default:
		return fmt.Errorf("unsupported bundle URL scheme %q", parsedURL.Scheme)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	if creds.NodeID != "" && creds.NodeToken != "" {
		req.Header.Set("X-Node-ID", creds.NodeID)
		req.Header.Set("Authorization", "Bearer "+creds.NodeToken)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("download bundle HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	f, err := os.OpenFile(destPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := io.Copy(f, io.LimitReader(resp.Body, 64<<20)); err != nil {
		return err
	}
	return f.Sync()
}

func (c *ControlClient) doJSON(ctx context.Context, method, path, nodeID, token string, reqBody, respBody any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if nodeID != "" {
		req.Header.Set("X-Node-ID", nodeID)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d %s: %s", resp.StatusCode, path, strings.TrimSpace(string(raw)))
	}
	if respBody != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, respBody); err != nil {
			return fmt.Errorf("decode response %s: %w", path, err)
		}
	}
	return nil
}
