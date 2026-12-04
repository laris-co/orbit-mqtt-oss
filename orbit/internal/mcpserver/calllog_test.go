package mcpserver

import (
	"strings"
	"testing"
)

func TestMaskArgs(t *testing.T) {
	got := maskArgs([]byte(`{"username":"a","password":"hunter2","Token":"t"}`))
	if strings.Contains(got, "hunter2") || strings.Contains(got, `"t"`) || !strings.Contains(got, `"username":"a"`) {
		t.Fatal(got)
	}
	if maskArgs(nil) != "" || maskArgs([]byte("[1]")) != "" {
		t.Fatal("non-object args should log empty")
	}
}

func TestFailed(t *testing.T) {
	cases := map[string]bool{
		`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`:                    false,
		`{"jsonrpc":"2.0","id":1,"result":{"content":[],"isError":true}}`:                                true,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"unknown tool \"device_add\""}}`:       true,
		"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32601}}\n\n":           true,
		`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"error\":{\"x\":1}}"}]}}`: false,
	}
	for in, want := range cases {
		if got := failed([]byte(in)); got != want {
			t.Errorf("failed(%s) = %v, want %v", in, got, want)
		}
	}
}
