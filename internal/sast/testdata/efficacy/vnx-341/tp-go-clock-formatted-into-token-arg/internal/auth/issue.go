package auth

import (
	"fmt"
	"strconv"
	"time"
)

func store(name, value string) string { return name + value }

// The clock is the token's value: formatted in, or the first argument of a
// call that builds the token from it.
func Issue(user string) string {
~>	token := fmt.Sprintf("%s-%d", user, time.Now().UnixNano())
	return token
}

func IssueTwoLines(user string) string {
~>	now := time.Now().UnixNano()
	resetToken := store(user, strconv.FormatInt(now, 36))
	return resetToken
}

func IssueFromClock() string {
~>	sessionToken := strconv.FormatInt(time.Now().UnixNano(), 36)
	return sessionToken
}
