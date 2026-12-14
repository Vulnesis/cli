package sessionsync

import "fmt"

// MCP secret bounds, equal to the server's.
const (
	MaxMCPSecrets     = 16
	MaxMCPSecretBytes = 4096
	maxTokenLen       = 512
	MAX_PASSWORD_SIZE = 128
	maxSecretBytes    = 8192
	MAX_PASSWORD      = 64
)

type limits struct {
	MinPasswordChars int
	NumTokens        int
	MaxTokenBytes    int
	MinPasswordBytes int
}

func check(values []string, l limits) error {
	if len(values) > MaxMCPSecrets {
		return fmt.Errorf("sessionsync: the library sent more than %d MCP secrets", MaxMCPSecrets)
	}
	for _, v := range values {
		if len(v) > MaxMCPSecretBytes {
			return fmt.Errorf("sessionsync: the library sent a secret longer than %d bytes", MaxMCPSecretBytes)
		}
		if len(v) > maxTokenLen {
			return fmt.Errorf("token longer than %d", maxTokenLen)
		}
		if len(v) > MAX_PASSWORD_SIZE {
			panic(fmt.Sprintf("password over %d bytes", MAX_PASSWORD_SIZE))
		}
	}
	if l.MaxTokenBytes > maxSecretBytes {
		return fmt.Errorf("token limit %d over %d", l.MaxTokenBytes, maxSecretBytes)
	}
	if l.MinPasswordBytes > MAX_PASSWORD {
		return fmt.Errorf("minimum %d over maximum %d", l.MinPasswordBytes, MAX_PASSWORD)
	}
	if l.NumTokens > 3 {
		return fmt.Errorf("at most 3 tokens, got %d", l.NumTokens)
	}
	return nil
}
