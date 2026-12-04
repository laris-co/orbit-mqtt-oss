package store

import (
	"testing"

	"github.com/pocketbase/pocketbase/tests"
)

func TestMCPTokens(t *testing.T) {
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()
	if err := EnsureMCP(app); err != nil {
		t.Fatal(err)
	}
	tok, err := CreateMCPToken(app, "laptop", []string{"ACL", "bogus", "acl"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CreateMCPToken(app, "laptop", nil); err == nil {
		t.Fatal("duplicate name accepted")
	}
	if _, err := CreateMCPToken(app, "env:full", nil); err == nil {
		t.Fatal("env name accepted")
	}
	got, ok := FindMCPToken(app, tok)
	if !ok || got.Name != "laptop" || len(got.Scopes) != 1 || got.Scopes[0] != ScopeACL {
		t.Fatalf("find: %+v %v", got, ok)
	}
	if _, ok := FindMCPToken(app, tok+"x"); ok {
		t.Fatal("wrong token found")
	}
	if err := SetMCPTokenDisabled(app, "laptop", true); err != nil {
		t.Fatal(err)
	}
	if _, ok := FindMCPToken(app, tok); ok {
		t.Fatal("disabled token found")
	}

	c, err := RegisterOAuthClient(app, "claude", []string{"https://claude.ai/api/mcp/auth_callback"})
	if err != nil {
		t.Fatal(err)
	}
	at, rt, err := CreateOAuthGrant(app, c, []string{ScopeUsers})
	if err != nil {
		t.Fatal(err)
	}
	if g, ok := FindMCPToken(app, at); !ok || g.Kind != "oauth" || g.Expires == 0 {
		t.Fatalf("grant: %+v %v", g, ok)
	}
	at2, rt2, sc, err := RefreshOAuthGrant(app, c.ClientID, rt)
	if err != nil || len(sc) != 1 || sc[0] != ScopeUsers {
		t.Fatalf("refresh: %v %v", sc, err)
	}
	if _, ok := FindMCPToken(app, at); ok {
		t.Fatal("old access token still works")
	}
	if _, ok := FindMCPToken(app, at2); !ok {
		t.Fatal("new access token refused")
	}
	if _, _, _, err := RefreshOAuthGrant(app, c.ClientID, rt); err == nil {
		t.Fatal("old refresh token reused")
	}
	if _, _, _, err := RefreshOAuthGrant(app, "other", rt2); err == nil {
		t.Fatal("refresh accepted for another client")
	}

	if err := LogMCPCall(app, MCPCall{T: 1, Token: "laptop", Method: "tools/call", Tool: "orbit_list", Status: 200}); err != nil {
		t.Fatal(err)
	}
	calls, err := MCPCalls(app, "laptop", 10)
	if err != nil || len(calls) != 1 {
		t.Fatalf("calls: %v %v", calls, err)
	}
	list, _ := MCPTokens(app)
	if len(list) != 2 || list[1].Calls != 1 && list[0].Calls != 1 {
		t.Fatalf("list: %+v", list)
	}
}
