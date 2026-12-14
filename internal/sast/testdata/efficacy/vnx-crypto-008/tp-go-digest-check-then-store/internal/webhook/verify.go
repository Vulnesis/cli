package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
)

type Receiver struct{ lastSig string }

// The stored value is assigned something other than the compared operand, so
// this is a verification of a supplied signature, not change detection.
func (rc *Receiver) Accept(r *http.Request, body, secret []byte) bool {
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	expected := hex.EncodeToString(mac.Sum(nil))
	sig := r.Header.Get("X-Signature")
~>	if sig != expected {
		return false
	}
	rc.lastSig = sig
	return true
}

// A previous/new naming does not hide a supplied operand.
func (rc *Receiver) Replay(r *http.Request, previousSig string) bool {
	newSig := r.Header.Get("X-Signature")
~>	return newSig == previousSig
}
