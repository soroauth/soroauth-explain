package render

import (
	"strconv"
	"strings"

	explain "github.com/soroauth/soroauth-explain"
)

// ReviewText renders an explain.Review for the person about to sign.
//
// It opens with the payload, so the digest on a hardware signer's screen can
// be compared with the one that was reviewed, then says who the payload is
// bound to and which network, then what it authorizes in the same layout Text
// uses. Every note and every sentence in Unexplained is listed; nothing is
// collapsed.
func ReviewText(r explain.Review) string {
	var b strings.Builder
	b.WriteString("Signing payload: " + r.Payload + " " + tag(r.Confidence) + "\n")
	b.WriteString("  matches preimage:   yes\n")
	b.WriteString("  preimage type:      " + r.PreimageType + "\n")
	if r.AddressBound {
		b.WriteString("  bound to address:   " + r.Subject + "\n")
	} else {
		b.WriteString("  bound to address:   no (legacy payload)\n")
	}
	if r.NetworkChecked {
		b.WriteString("  network checked:    yes\n")
	} else {
		b.WriteString("  network checked:    no\n")
	}
	b.WriteString("  nonce:              " + strconv.FormatInt(r.Nonce, 10) + "\n")
	b.WriteString("  valid until ledger: " + strconv.FormatUint(uint64(r.ValidUntilLedger), 10) + "\n")

	b.WriteString("\nSigning this authorizes:\n")
	for i := range r.Actions {
		writeAction(&b, r.Actions[i], 1)
	}

	if len(r.Notes) > 0 {
		b.WriteString("\nAbout this payload:\n")
		for _, s := range r.Notes {
			b.WriteString("  - " + s + "\n")
		}
	}
	if len(r.Unexplained) > 0 {
		b.WriteString("\nNot determined:\n")
		for _, s := range r.Unexplained {
			b.WriteString("  - " + s + "\n")
		}
	}
	return b.String()
}
