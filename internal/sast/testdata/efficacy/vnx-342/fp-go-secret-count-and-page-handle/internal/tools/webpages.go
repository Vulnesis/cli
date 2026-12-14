package tools

import (
	"strconv"
	"sync"
	"sync/atomic"
)

// Report counts the files a capture left out.
type Report struct {
	Secrets   int
	Passwords int
	Refused   int
}

func (r *Report) count(why string) {
	switch why {
	case "secret":
		r.Secrets++
	case "password":
		r.Passwords += 1
	default:
		r.Refused++
	}
}

func (r *Report) countIf(why string) {
	if why == "secret" {
		r.Secrets++
		return
	}
	r.Refused++
}

type stagedPage struct{ url, text string }

// WebPages stages freshly fetched pages under a handle that only has to be
// unique within the process; it grants nothing.
type WebPages struct {
	seq    atomic.Uint64
	mu     sync.Mutex
	staged map[string]stagedPage
}

// stage holds a fetched page and returns the token that names it.
func (p *WebPages) stage(url, text string) string {
	token := "w" + strconv.FormatUint(p.seq.Add(1), 36)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.staged[token] = stagedPage{url: url, text: text}
	return token
}
