// Package scaddr holds the one check this module makes on an xdr.ScAddress
// before handing it to soroauth.FormatAddress.
//
// FormatAddress at soroauth-go v0.1.0 (address.go:88-118) refuses an account
// address with a nil AccountId and a contract address with a nil ContractId,
// but an account address whose AccountId is present with a nil Ed25519 key
// reaches xdr.AccountId.GetAddress, which dereferences the key and panics
// (go-stellar-sdk v0.7.3 xdr/account_id.go:28). Decoded XDR never produces
// that value: the decoder always allocates the key and rejects any other key
// type (xdr/xdr_generated.go:51613 and :51621). A value built in Go can, and
// this module's packages take Go values, so every FormatAddress call here is
// preceded by Empty.
package scaddr

import "github.com/stellar/go-stellar-sdk/xdr"

// Empty names the missing payload of an account or contract address, the two
// kinds FormatAddress formats at v0.1.0, and reports true when one is
// missing. Other kinds are refused by FormatAddress for being unsupported,
// not for being empty, and are not reported here.
func Empty(a xdr.ScAddress) (string, bool) {
	switch a.Type {
	case xdr.ScAddressTypeScAddressTypeAccount:
		if a.AccountId == nil {
			return "account", true
		}
		if a.AccountId.Type == xdr.PublicKeyTypePublicKeyTypeEd25519 && a.AccountId.Ed25519 == nil {
			return "account ed25519", true
		}
	case xdr.ScAddressTypeScAddressTypeContract:
		if a.ContractId == nil {
			return "contract", true
		}
	}
	return "", false
}
