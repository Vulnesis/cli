package tui

import (
	"crypto/sha256"
	"time"
)

type state struct{ body []byte }

// Signature is a digest of the state, used to see whether it changed.
func (s state) Signature() [32]byte { return sha256.Sum256(s.body) }

type App struct {
	intelSyncSig [32]byte
	fileDigest   [32]byte
	intelSyncAt  time.Time
}

// syncIntel writes the snapshot only when it says something new: the digest
// is compared with the last one this process computed, then replaces it.
func (a *App) syncIntel(now time.Time, st state) {
	sig := st.Signature()
	if sig == a.intelSyncSig {
		return
	}
	a.intelSyncAt = now
	a.intelSyncSig = sig
}

func (a *App) reload(content []byte) bool {
	digest := sha256.Sum256(content)
	if a.fileDigest != digest {
		a.fileDigest = digest
		return true
	}
	return false
}
