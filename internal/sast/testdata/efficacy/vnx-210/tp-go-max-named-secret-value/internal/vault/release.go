package vault

import "fmt"

type grant struct {
	maximSecret  string
	minterToken  string
	numberSecret string
}

// Names that only start with the letters of max, min or num are still the
// secret's value.
func release(g grant) error {
	if g.maximSecret == "" {
		return nil
	}
~>	return fmt.Errorf("cannot release %s / %s", g.maximSecret, g.minterToken)
}

func reveal(g grant) error {
~>	return fmt.Errorf("vault refused secret %s", g.numberSecret)
}
