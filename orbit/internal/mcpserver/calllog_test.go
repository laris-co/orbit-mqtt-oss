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
