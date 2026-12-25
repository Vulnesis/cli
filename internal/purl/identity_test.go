package purl

import "testing"

func TestIdentityOf(t *testing.T) {
	for _, same := range [][]string{
		{"pkg:golang/github.com/foo/bar@v1.2.3", "pkg:golang/github.com%2Ffoo%2Fbar@v1.2.3", "pkg:golang/github.com/foo/bar@1.2.3?type=module"},
		{"pkg:golang/github.com/foo/bar@v2.0.0%2Bincompatible", "pkg:golang/github.com%2Ffoo%2Fbar@v2.0.0+incompatible"},
		{"pkg:composer/vendor/pkg@2.0", "pkg:composer/vendor%2Fpkg@2.0"},
		{"pkg:github/actions/checkout@v4", "pkg:github-actions/actions%2Fcheckout@v4"},
		{"pkg:npm/%40x/core@1.0.0", "pkg:npm/@x/core@1.0.0", "pkg:npm/@x%2Fcore@1.0.0", "pkg:npm/%40x%2Fcore@1.0.0", "pkg:npm/x/core@1.0.0"},
		{"pkg:npm/%40x/core", "pkg:npm/@x/core", "pkg:npm/@x%2Fcore", "pkg:npm/%40x%2Fcore"},
		{"pkg:maven/org.webjars/jquery@3.0", "pkg:maven/org.webjars:jquery@3.0"},
		{"pkg:pypi/typing-extensions@4", "pkg:pypi/Typing_Extensions@4"},
		{"pkg:deb/debian/curl@1.0%2Bdfsg-1", "pkg:deb/debian/curl@1.0+dfsg-1?arch=amd64"},
	} {
		want, ok := IdentityOf(same[0])
		if !ok {
			t.Fatalf("%s names no package", same[0])
		}
		for _, raw := range same[1:] {
			if got, ok := IdentityOf(raw); !ok || got != want {
				t.Errorf("%s = %+v, want %+v as for %s", raw, got, want, same[0])
			}
		}
	}
	for _, pair := range [][2]string{
		{"pkg:npm/%40x/core@1", "pkg:npm/core@1"},
		{"pkg:npm/%40x/core", "pkg:npm/%40y/core"},
		{"pkg:npm/@x%2Fcore", "pkg:npm/@y%2Fcore"},
		{"pkg:npm/JSONStream@1", "pkg:npm/jsonstream@1"},
		{"pkg:npm/jquery@3", "pkg:nuget/jquery@3"},
		{"pkg:golang/github.com/a/x@v1", "pkg:golang/github.com/b/x@v1"},
		{"pkg:golang/github.com%2Fa%2Fx@v1", "pkg:golang/github.com%2Fb%2Fx@v1"},
		{"pkg:golang/github.com%2Fa%2Fx@v1", "pkg:golang/github.com/a@v1"},
		{"pkg:golang/github.com/a/x/v2@v1", "pkg:golang/github.com%2Fa%2Fx@v1"},
		{"pkg:golang/github.com/a%252Fx@v1", "pkg:golang/github.com/a%2Fx@v1"},
		{"pkg:golang/github.com/Sirupsen/logrus@v1", "pkg:golang/github.com/sirupsen/logrus@v1"},
		{"pkg:golang/example.com/a@v2.0.0+incompatible", "pkg:golang/example.com/a@v2.0.0"},
		{"pkg:deb/debian/x@1.0%2Bdeb12", "pkg:deb/debian/x@1.0%2Bdeb11"},
		{"pkg:composer/a%2Flog@1", "pkg:composer/b%2Flog@1"},
		{"pkg:maven/a/log@1", "pkg:maven/b/log@1"},
		{"pkg:github/actions/cache@v4", "pkg:github-actions/other%2Fcache@v4"},
		{"pkg:deb/debian/curl@8", "pkg:deb/ubuntu/curl@8"},
		{"pkg:deb/debian/curl@8", "pkg:deb/curl@8"},
		{"pkg:npm/a@1", "pkg:npm/a@2"},
	} {
		a, _ := IdentityOf(pair[0])
		b, _ := IdentityOf(pair[1])
		if a == b {
			t.Errorf("%s and %s are taken for one package: %+v", pair[0], pair[1], a)
		}
	}
	for _, raw := range []string{"", "lodash", "pkg:npm/", "pkg:npm"} {
		if id, ok := IdentityOf(raw); ok {
			t.Errorf("%q = %+v", raw, id)
		}
	}
}
