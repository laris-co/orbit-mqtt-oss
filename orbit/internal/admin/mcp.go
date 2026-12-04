package admin

import (
	"strconv"

	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/router"

	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/store"
)

// MCP tokens and the call log, for the web UI's MCP tab (superusers only, like the rest).
// Tokens are made here and only here: no MCP tool can mint a token, so a token never widens itself.
func mcpRoutes(g *router.RouterGroup[*core.RequestEvent], app core.App) {
	g.GET("/mcp/tokens", func(e *core.RequestEvent) error {
		t, err := store.MCPTokens(app)
		if err != nil {
			return e.BadRequestError(err.Error(), nil)
		}
		if t == nil {
			t = []store.MCPToken{}
		}
		return e.JSON(200, t)
	})
	g.POST("/mcp/tokens", func(e *core.RequestEvent) error {
		var b struct {
			Name   string   `json:"name"`
			Scopes []string `json:"scopes"`
		}
		if err := e.BindBody(&b); err != nil {
			return e.BadRequestError("bad body", nil)
		}
		tok, err := store.CreateMCPToken(app, b.Name, b.Scopes)
		if err != nil {
			return e.BadRequestError(err.Error(), nil)
		}
		return e.JSON(200, map[string]any{"name": b.Name, "token": tok, "scopes": store.CleanScopes(b.Scopes)})
	})
	g.POST("/mcp/tokens/enable", func(e *core.RequestEvent) error {
		var b struct {
			Name    string `json:"name"`
			Enabled bool   `json:"enabled"`
		}
		if err := e.BindBody(&b); err != nil || b.Name == "" {
			return e.BadRequestError("name is required", nil)
		}
		if err := store.SetMCPTokenDisabled(app, b.Name, !b.Enabled); err != nil {
			return e.BadRequestError(err.Error(), nil)
		}
		return e.JSON(200, map[string]bool{"ok": true})
	})
	g.DELETE("/mcp/tokens/{name}", func(e *core.RequestEvent) error {
		if err := store.RemoveMCPToken(app, e.Request.PathValue("name")); err != nil {
			return e.BadRequestError(err.Error(), nil)
		}
		return e.JSON(200, map[string]bool{"ok": true})
	})
	g.GET("/mcp/calls", func(e *core.RequestEvent) error {
		limit, _ := strconv.Atoi(e.Request.URL.Query().Get("limit"))
		c, err := store.MCPCalls(app, e.Request.URL.Query().Get("token"), limit)
		if err != nil {
			return e.BadRequestError(err.Error(), nil)
		}
		if c == nil {
			c = []store.MCPCall{}
		}
		return e.JSON(200, c)
	})
}
