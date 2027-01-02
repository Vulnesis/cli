package sysinv

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/knqyf263/go-rpmdb/pkg/bdb"
	dbi "github.com/knqyf263/go-rpmdb/pkg/db"
	"github.com/knqyf263/go-rpmdb/pkg/ndb"
	"github.com/knqyf263/go-rpmdb/pkg/sqlite3"
)

// go-rpmdb reads one signature tag and one kind of signature. rpm 4.14 and later
// file the signature of the header under other tags, and rpm 6 files all of them
// under a new one and no longer records an MD5. This reads those from the same
// database.

const (
	rpmTagPGP        = 259
	rpmTagDSAHeader  = 267
	rpmTagRSAHeader  = 268
	rpmTagSHA256     = 273 // of the package's header, which names the payload's digest
	rpmTagOpenPGP    = 278
	rpmTagName       = 1000
	rpmTagVersion    = 1001
	rpmTagRelease    = 1002
	rpmTagArch       = 1022
	rpmHeaderMaxTags = 1 << 16
)

// rpmSigned is what a package's header says about its origin. signature is "" for
// a package without one.
type rpmSigned struct{ signature, sha256 string }

func rpmKey(name, version, release, arch string) string {
	return name + "|" + version + "|" + release + "|" + arch
}

func openRPM(path string) (dbi.RpmDBInterface, error) {
	if db, err := sqlite3.Open(path); err == nil && db != nil {
		return db, nil
	}
	if db, err := ndb.Open(path); err == nil && db != nil {
		return db, nil
	}

	return bdb.Open(path)
}

// rpmSignatures reads the signature and the header digest of every package.
func rpmSignatures(path string) (map[string]rpmSigned, error) {
	db, err := openRPM(path)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	out := map[string]rpmSigned{}
	var failed error
	// The channel is read to its end: its sender waits on it.
	for e := range db.Read() {
		if e.Err != nil {
			failed = e.Err

			continue
		}
		tags, err := rpmHeader(e.Value)
		if err != nil {
			failed = err

			continue
		}
		out[rpmKey(tags.text(rpmTagName), tags.text(rpmTagVersion), tags.text(rpmTagRelease), tags.text(rpmTagArch))] = rpmSigned{
			signature: tags.signature(), sha256: tags.text(rpmTagSHA256),
		}
	}

	return out, failed
}

// rpmTags is a header's data by tag. Text ends at its first NUL.
type rpmTags map[uint32][]byte

func (t rpmTags) text(tag uint32) string {
	s, _, _ := bytes.Cut(t[tag], []byte{0})

	return string(s)
}

// signature describes the first signature that can be read, that of the whole
// package before that of its header. One in a form that is
// not known still counts as a signature.
func (t rpmTags) signature() string {
	found := ""
	for _, tag := range []uint32{rpmTagOpenPGP, rpmTagPGP, rpmTagRSAHeader, rpmTagDSAHeader} {
		data, ok := t[tag]
		if !ok {
			continue
		}
		if tag == rpmTagOpenPGP {
			raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(t.text(tag)))
			if err != nil {
				found = "OpenPGP"

				continue
			}
			data = raw
		}
		if s, err := openPGPSignature(data); err == nil {
			return s
		}
		found = "OpenPGP"
	}

	return found
}

// rpmHeader splits a header: the number of tags and the size of the data, then
// tag, type, offset and count of each, then the data. All are big-endian.
func rpmHeader(b []byte) (rpmTags, error) {
	if len(b) < 8 {
		return nil, errors.New("rpm header: too short")
	}
	n, size := binary.BigEndian.Uint32(b), binary.BigEndian.Uint32(b[4:])
	if n == 0 || n > rpmHeaderMaxTags || uint64(len(b)) < 8+uint64(n)*16+uint64(size) {
		return nil, errors.New("rpm header: wrong size")
	}
	data := b[8+n*16:][:size]
	out := rpmTags{}
	for i := range n {
		e := b[8+i*16:]
		tag, kind, off, count := binary.BigEndian.Uint32(e), binary.BigEndian.Uint32(e[4:]), binary.BigEndian.Uint32(e[8:]), binary.BigEndian.Uint32(e[12:])
		switch tag {
		case rpmTagPGP, rpmTagDSAHeader, rpmTagRSAHeader, rpmTagSHA256, rpmTagOpenPGP, rpmTagName, rpmTagVersion, rpmTagRelease, rpmTagArch:
		default:
			continue
		}
		if off >= size {
			return nil, fmt.Errorf("rpm header: tag %d is outside of the data", tag)
		}
		v := data[off:]
		if kind == 7 { // binary: count is its length
			if uint64(count) > uint64(len(v)) {
				return nil, fmt.Errorf("rpm header: tag %d is outside of the data", tag)
			}
			v = v[:count]
		}
		out[tag] = v
	}

	return out, nil
}

var (
	pgpKeyAlgorithms  = map[byte]string{1: "RSA", 17: "DSA", 19: "ECDSA", 22: "EdDSA", 27: "Ed25519", 28: "Ed448"}
	pgpHashAlgorithms = map[byte]string{1: "MD5", 2: "SHA1", 8: "SHA256", 9: "SHA384", 10: "SHA512", 11: "SHA224", 12: "SHA3-256", 14: "SHA3-512"}
)

// openPGPSignature describes a signature packet as rpm does: "RSA/SHA256, Mon Jan
// 2 15:04:05 2006, Key ID 0123456789abcdef". The signature is not checked: that
// needs the package, and rpm did it when the package was installed.
func openPGPSignature(b []byte) (string, error) {
	body, err := openPGPPacket(b)
	if err != nil {
		return "", err
	}
	var key, hash byte
	var made uint32
	var id []byte
	switch {
	case len(body) >= 17 && body[0] == 3:
		made, id, key, hash = binary.BigEndian.Uint32(body[3:]), body[7:15], body[15], body[16]
	case len(body) >= 6 && (body[0] == 4 || body[0] == 6):
		key, hash = body[2], body[3]
		width := 2
		if body[0] == 6 {
			width = 4
		}
		rest := body[4:]
		for range 2 { // the hashed fields, then the others
			if len(rest) < width {
				return "", errors.New("openpgp: cut off")
			}
			n := uint64(binary.BigEndian.Uint16(rest))
			if width == 4 {
				n = uint64(binary.BigEndian.Uint32(rest))
			}
			rest = rest[width:]
			if n > uint64(len(rest)) {
				return "", errors.New("openpgp: cut off")
			}
			if err := openPGPFields(rest[:n], func(kind byte, v []byte) {
				switch {
				case kind == 2 && len(v) == 4 && made == 0:
					made = binary.BigEndian.Uint32(v)
				case kind == 16 && len(v) == 8 && id == nil:
					id = v
				case kind == 33 && len(v) == 21 && v[0] == 4: // a fingerprint ends in the key's id
					id = v[13:]
				case kind == 33 && len(v) == 33 && v[0] == 6: // and here starts with it
					id = v[1:9]
				}
			}); err != nil {
				return "", err
			}
			rest = rest[n:]
		}
	default:
		return "", errors.New("openpgp: unknown signature version")
	}
	if id == nil {
		return "", errors.New("openpgp: no key")
	}
	name := func(names map[byte]string, v byte) string {
		if s := names[v]; s != "" {
			return s
		}

		return fmt.Sprintf("algorithm %d", v)
	}

	return fmt.Sprintf("%s/%s, %s, Key ID %s", name(pgpKeyAlgorithms, key), name(pgpHashAlgorithms, hash),
		time.Unix(int64(made), 0).UTC().Format("Mon Jan _2 15:04:05 2006"), hex.EncodeToString(id)), nil
}

// openPGPPacket is the body of the signature packet at the start of b.
func openPGPPacket(b []byte) ([]byte, error) {
	bad := errors.New("openpgp: not a signature")
	if len(b) < 2 || b[0]&0x80 == 0 {
		return nil, bad
	}
	var n uint64
	rest := b[1:]
	if b[0]&0x40 != 0 { // new format
		if b[0]&0x3f != 2 {
			return nil, bad
		}
		size, used, ok := openPGPLength(rest)
		if !ok {
			return nil, bad
		}
		n, rest = size, rest[used:]
	} else {
		if b[0]>>2&0xf != 2 {
			return nil, bad
		}
		width := 1 << (b[0] & 3)
		if width == 8 { // without a length: to the end
			return rest, nil
		}
		if len(rest) < width {
			return nil, bad
		}
		for _, c := range rest[:width] {
			n = n<<8 | uint64(c)
		}
		rest = rest[width:]
	}
	if n > uint64(len(rest)) {
		return nil, bad
	}

	return rest[:n], nil
}

// openPGPLength reads a length of one, two or five bytes.
func openPGPLength(b []byte) (n uint64, used int, ok bool) {
	switch {
	case len(b) >= 1 && b[0] < 192:
		return uint64(b[0]), 1, true
	case len(b) >= 2 && b[0] >= 192 && b[0] < 224:
		return uint64(b[0]-192)<<8 + uint64(b[1]) + 192, 2, true
	case len(b) >= 5 && b[0] == 255:
		return uint64(binary.BigEndian.Uint32(b[1:])), 5, true
	}

	return 0, 0, false
}

func openPGPFields(b []byte, field func(kind byte, v []byte)) error {
	for len(b) > 0 {
		var n uint64
		var used int
		// Unlike a packet's, a two-byte length of a field goes up to 254.
		if len(b) >= 2 && b[0] >= 192 && b[0] < 255 {
			n, used = uint64(b[0]-192)<<8+uint64(b[1])+192, 2
		} else {
			var ok bool
			if n, used, ok = openPGPLength(b); !ok {
				return errors.New("openpgp: cut off")
			}
		}
		b = b[used:]
		if n == 0 || n > uint64(len(b)) {
			return errors.New("openpgp: cut off")
		}
		field(b[0]&0x7f, b[1:n])
		b = b[n:]
	}

	return nil
}
