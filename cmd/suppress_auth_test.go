package cmd

import (
	"testing"

	"github.com/vulnetix/cli/v4/pkg/auth"
)

// The community key is one organisation shared by every anonymous caller.
// An unauthenticated ignore command or scan must neither write rules into
// it nor apply the rules other callers wrote there.
func TestRemoteSuppressionsNeedARealCredential(t *testing.T) {
	saved := vdbCreds
	defer func() { vdbCreds = saved }()

	vdbCreds = nil
	if remoteSuppressionClient() != nil {
		t.Error("no credential: got a remote suppression client")
	}
	vdbCreds = auth.CommunityCredentials()
	if remoteSuppressionClient() != nil {
		t.Error("community credential: got a remote suppression client")
	}
	if f := remoteSuppressionFuture(nil); f != nil {
		t.Error("community credential: scan would fetch the shared rule store")
	}
	vdbCreds = &auth.Credentials{Method: auth.DirectAPIKey, OrgID: "11111111-1111-1111-1111-111111111111", APIKey: "deadbeef"}
	if remoteSuppressionClient() == nil {
		t.Error("real credential: no remote suppression client")
	}
}

func TestIgnoreAddValidatesCategoryAndLineRange(t *testing.T) {
	for _, c := range []string{"", "sast", "SAST", "containers", "crypto", "ai"} {
		if _, err := normalizeSuppressCategory(c); err != nil {
			t.Errorf("category %q refused: %v", c, err)
		}
	}
	for _, c := range []string{"bogus", "sast,sca"} {
		if _, err := normalizeSuppressCategory(c); err == nil {
			t.Errorf("category %q accepted", c)
		}
	}
	for _, r := range []string{"", "12", "10-14", " 3 - 3 "} {
		if err := validateLineRange(r); err != nil {
			t.Errorf("line range %q refused: %v", r, err)
		}
	}
	for _, r := range []string{"abc", "0", "14-10", "10-", "-3", "1-x"} {
		if err := validateLineRange(r); err == nil {
			t.Errorf("line range %q accepted", r)
		}
	}
}
