package auth

import (
	"strconv"
	"sync/atomic"
)

// Sessions hands out login tokens. A bare `token` here is a credential.
type Sessions struct {
	seq    atomic.Uint64
	active map[string]string
}

func (s *Sessions) Login(user string) string {
~>	token := "s" + strconv.FormatUint(s.seq.Add(1), 36)
	s.active[token] = user
	return token
}

// A count of secrets is bookkeeping, but the secret itself counted up is not.
func (s *Sessions) rotate(c *config) {
~>	c.secretKey++
}

type config struct{ secretKey int }

// A parameter named page does not make the function about pages.
func (s *Sessions) Resume(user string, page int) string {
~>	token := "r" + strconv.FormatUint(s.seq.Add(1), 36)
	s.active[token] = user
	return token
}
