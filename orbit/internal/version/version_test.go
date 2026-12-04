package version

import (
	"regexp"
	"testing"
)

func TestVersionIsCalVer(t *testing.T) {
	if !regexp.MustCompile(`^\d{2}\.\d{1,2}\.\d{1,3}(-(alpha|beta)\.\d{1,4})?$`).MatchString(String()) {
		t.Fatalf("VERSION %q is not CalVer yy.m.d[-alpha.HMM]", String())
	}
	if g := Get(); g.Version != String() || g.Go == "" || g.Commit == "" {
		t.Fatalf("Get() = %+v", g)
	}
}
