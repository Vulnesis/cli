package sysinv

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"

	rpmdb "github.com/knqyf263/go-rpmdb/pkg"
)

// In databases of each format, the signature is the one that go-rpmdb finds
// wherever that reads one in full.
func TestRPMSignaturesOfRealDatabases(t *testing.T) {
	for _, fixture := range []string{"fedora35/rpmdb.sqlite", "sle15-bci/Packages.db", "centos7-plain/Packages", "centos6-plain/Packages"} {
		t.Run(fixture, func(t *testing.T) {
			path := rpmFixture(t, fixture)
			var want []*rpmdb.PackageInfo
			var got map[string]rpmSigned
			if err := withRPM(path, func(path string) (err error) {
				if want, err = openAndList(path); err != nil {
					return err
				}
				got, err = rpmSignatures(path)

				return err
			}); err != nil {
				t.Fatal(err)
			}
			same := 0
			for _, p := range want {
				s, ok := got[rpmKey(p.Name, p.Version, p.Release, p.Arch)]
				if !ok {
					t.Fatalf("%s is missing", p.Name)
				}
				if p.PGP == "" || strings.HasPrefix(p.PGP, "/") || strings.Contains(p.PGP, "/,") {
					continue
				}
				if s.signature != p.PGP {
					t.Errorf("%s: %q, go-rpmdb has %q", p.Name, s.signature, p.PGP)
				}
				same++
			}
			t.Logf("%d of %d packages compared", same, len(want))
			if same < len(want)/2 {
				t.Errorf("only %d of %d packages have a signature to compare", same, len(want))
			}
		})
	}
}

type rpmTag struct {
	tag, kind, count uint32
	data             string
}

func rpmHeaderOf(tags ...rpmTag) []byte {
	var index, data []byte
	for _, e := range tags {
		for _, v := range []uint32{e.tag, e.kind, uint32(len(data)), e.count} {
			index = binary.BigEndian.AppendUint32(index, v)
		}
		data = append(data, e.data...)
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(len(tags)))
	out = binary.BigEndian.AppendUint32(out, uint32(len(data)))

	return append(append(out, index...), data...)
}

// pgp4 is a version 4 signature: RSA and SHA-512, made at 1 second, by the key whose
// fingerprint ends in 0123456789abcdef.
func pgp4(t *testing.T) string {
	t.Helper()
	fields := "050200000001" + "1621" + "04" + strings.Repeat("aa", 12) + "0123456789abcdef"
	n := len(fields) / 2
	body := "0400010a" + hex.EncodeToString([]byte{byte(n >> 8), byte(n)}) + fields + "0000" + "beef"
	b, err := hex.DecodeString("89" + hex.EncodeToString([]byte{0, byte(len(body) / 2)}) + body)
	if err != nil {
		t.Fatal(err)
	}

	return string(b)
}

func TestRPMHeader(t *testing.T) {
	const want = "RSA/SHA512, Thu Jan  1 00:00:01 1970, Key ID 0123456789abcdef"
	sig := pgp4(t)
	for name, c := range map[string]struct {
		tag  rpmTag
		want string
	}{
		"the header's signature": {rpmTag{rpmTagRSAHeader, 7, uint32(len(sig)), sig}, want},
		"rpm 6":                  {rpmTag{rpmTagOpenPGP, 8, 1, base64.StdEncoding.EncodeToString([]byte(sig)) + "\x00"}, want},
		"an unknown form":        {rpmTag{rpmTagDSAHeader, 7, 3, "abc"}, "OpenPGP"},
		"none":                   {rpmTag{rpmTagSHA256, 6, 1, "ff\x00"}, ""},
	} {
		tags, err := rpmHeader(rpmHeaderOf(rpmTag{rpmTagName, 6, 1, "jq\x00"}, c.tag))
		if err != nil || tags.text(rpmTagName) != "jq" || tags.signature() != c.want {
			t.Errorf("%s: %q %q %v", name, tags.text(rpmTagName), tags.signature(), err)
		}
	}
}

func FuzzRPMHeader(f *testing.F) {
	f.Add(rpmHeaderOf(rpmTag{rpmTagRSAHeader, 7, 3, "\x89\x00\x01"}), []byte{0xc2, 0xff, 0, 0, 0, 1})
	f.Fuzz(func(t *testing.T, header, sig []byte) {
		if tags, err := rpmHeader(header); err == nil {
			tags.signature()
		}
		_, _ = openPGPSignature(sig)
	})
}
