// Package webui serves Orbit's own admin page at /orbit: one HTML file, no build step (React 18 + htm
// from esm.sh, Tailwind v4 browser build from jsdelivr, Google Fonts, versions pinned; the CSP allows only those).
// It signs in with the PocketBase admin's stored superuser token (same origin), so there is no second
// login: sign in at /_/ (password or passkey), then open /orbit.
package webui

import (
	_ "embed"

	"github.com/pocketbase/pocketbase/core"
)

//go:embed index.html
var page []byte

// Routes serves the page.
func Routes(se *core.ServeEvent) {
	h := func(e *core.RequestEvent) error {
		e.Response.Header().Set("Cache-Control", "no-store")
		e.Response.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline' https://esm.sh https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; connect-src 'self' https://esm.sh; img-src 'self' data:; frame-ancestors 'none'")
		return e.Blob(200, "text/html; charset=utf-8", page)
	}
	se.Router.GET("/orbit", h)
	se.Router.GET("/orbit/", h)
}
