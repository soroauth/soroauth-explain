package scaddr

import (
	"testing"

	soroauth "github.com/soroauth/soroauth-go"
	"github.com/stellar/go-stellar-sdk/xdr"
)

func TestEmpty(t *testing.T) {
	key := xdr.Uint256{0x01}
	id := xdr.ContractId{0x02}
	pool := xdr.PoolId{0x03}
	tests := []struct {
		name string
		addr xdr.ScAddress
		arm  string
		// formats says whether soroauth.FormatAddress accepts the address.
		// It is only called when Empty reports nothing, since an empty
		// account key is the input that panics inside it.
		formats bool
	}{
		{"account", xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeAccount,
			AccountId: &xdr.AccountId{Type: xdr.PublicKeyTypePublicKeyTypeEd25519, Ed25519: &key}}, "", true},
		{"contract", xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeContract, ContractId: &id}, "", true},
		{"account_no_id", xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeAccount}, "account", false},
		{"account_no_key", xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeAccount,
			AccountId: &xdr.AccountId{Type: xdr.PublicKeyTypePublicKeyTypeEd25519}}, "account ed25519", false},
		{"contract_no_id", xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeContract}, "contract", false},
		{"pool_is_unsupported_not_empty", xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeLiquidityPool, LiquidityPoolId: &pool}, "", false},
		{"pool_without_id_is_unsupported_not_empty", xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeLiquidityPool}, "", false},
		{"unknown_type", xdr.ScAddress{Type: xdr.ScAddressType(9)}, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			arm, empty := Empty(tt.addr)
			if arm != tt.arm || empty != (tt.arm != "") {
				t.Fatalf("Empty = %q, %v; want %q, %v", arm, empty, tt.arm, tt.arm != "")
			}
			if empty {
				return
			}
			if _, err := soroauth.FormatAddress(tt.addr); (err == nil) != tt.formats {
				t.Fatalf("FormatAddress err = %v, want formats=%v", err, tt.formats)
			}
		})
	}
}
