package mcpserver

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/pocketbase/pocketbase/core"

	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/store"
)

// The MCP call log: one row per HTTP request in orbit_mcp_calls (web UI, MCP tab), with the JSON-RPC method, the tool, its arguments with secrets masked, the token kind,
// the client IP, the HTTP status and whether the tool answered with an error.

const maxLoggedBody = 64 << 10

// secret argument names, masked in the log
var secretArgs = map[string]bool{"password": true, "token": true, "secret": true}

type rpcReq struct {
	Method string `json:"method"`
	Params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	} `json:"params"`
}

// recorder keeps the status and the start of the answer, to see a tool error.
type recorder struct {
	http.ResponseWriter
	status int
	head   bytes.Buffer
}

func (r *recorder) WriteHeader(code int) { r.status = code; r.ResponseWriter.WriteHeader(code) }
func (r *recorder) Write(b []byte) (int, error) {
	if r.head.Len() < 4096 {
		r.head.Write(b[:min(len(b), 4096-r.head.Len())])
	}
	return r.ResponseWriter.Write(b)
}
func (r *recorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func serveLogged(app core.App, h http.Handler, who string, w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	var req rpcReq
	if r.Body != nil {
		body, _ := io.ReadAll(io.LimitReader(r.Body, maxLoggedBody+1))
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), r.Body))
		_ = json.Unmarshal(body, &req) // batches and odd bodies log with an empty method
	}
	rec := &recorder{ResponseWriter: w, status: http.StatusOK}
	h.ServeHTTP(rec, r)
	if req.Method == "" || req.Method == "initialize" || strings.HasPrefix(req.Method, "notifications/") {
		return // handshake noise; tools/list and tools/call are what matter
	}
	c := store.MCPCall{T: start.UnixMilli(), Token: who, IP: clientIP(r), Method: req.Method, Status: rec.status,
		ToolError: failed(rec.head.Bytes()), MS: time.Since(start).Milliseconds()}
	if req.Method == "tools/call" {
		c.Tool = req.Params.Name
		c.Args = maskArgs(req.Params.Arguments)
	}
	if err := store.LogMCPCall(app, c); err != nil {
		app.Logger().Warn("mcp: call log failed", "err", err)
	}
}

// failed: the tool said isError, or the call itself got a JSON-RPC error (unknown tool, a tool
// outside the token's scopes, unknown method). Text inside a result is escaped JSON, so a literal
// "error":{ there can only be the JSON-RPC error member.
func failed(head []byte) bool {
	return bytes.Contains(head, []byte(`"isError":true`)) || bytes.Contains(head, []byte(`"error":{`))
}

// logRefused records a call without a valid token (no token name, status 401).
func logRefused(app core.App, r *http.Request) {
	_ = store.LogMCPCall(app, store.MCPCall{T: time.Now().UnixMilli(), Token: "(refused)", IP: clientIP(r),
		Method: "-", Status: http.StatusUnauthorized})
}

// maskArgs returns the arguments as JSON with secret values replaced, cut at 1 KB.
func maskArgs(raw json.RawMessage) string {
	var m map[string]any
	if len(raw) == 0 || json.Unmarshal(raw, &m) != nil {
		return ""
	}
	for k, v := range m {
		if secretArgs[strings.ToLower(k)] && v != "" {
			m[k] = "***"
		}
	}
	b, _ := json.Marshal(m)
	if len(b) > 1024 {
		b = append(b[:1021], "..."...)
	}
	return string(b)
}

// clientIP is the visitor as kong saw it (X-Real-IP), else the direct peer.
func clientIP(r *http.Request) string {
	if ip := strings.TrimSpace(r.Header.Get("X-Real-IP")); ip != "" {
		return ip
	}
	if f := r.Header.Get("X-Forwarded-For"); f != "" {
		return strings.TrimSpace(strings.Split(f, ",")[0])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
