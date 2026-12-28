package explain

import (
	"github.com/soroauth/soroauth-explain/interfaces"
	"github.com/stellar/go-stellar-sdk/xdr"
)

// Values of the issuer_effect Field a Stellar Asset Contract transfer carries
// when the asset's issuer is its sender or its recipient.
const (
	issuerEffectMint = "mint"
	issuerEffectBurn = "burn"
)

// issuerEffect reports whether a transfer or transfer_from on a Stellar Asset
// Contract for asset is a mint or a burn, and the Summary clause that says so.
// It returns "" for anything else.
//
// CAP-67 ("Unified Asset Events", Final; stellar-protocol core/cap-0067.md
// line 226, read on 2026-12-28): "if the issuer is the sender in a Stellar
// Asset Contract `transfer`, the asset will be minted. If the issuer is the
// recipient, the asset will be burned." The host implements it in
// rs-soroban-env soroban-env-host/src/builtin_contracts/stellar_asset_contract/
// event.rs:47-65 at f5a9fb79 (transfer_maybe_with_issuer), called by both
// transfer and transfer_from (contract.rs:224 and :248), with the checks in
// this order:
//
//	if from == to         -> transfer
//	else if is_issuer(from) -> mint
//	else if is_issuer(to)   -> burn
//	else                  -> transfer
//
// transfer's recipient is a MuxedAddress, which the host reduces to its
// underlying address before comparing (contract.rs:214, to_mux.address()), so
// a muxed account whose base account is the issuer counts as the issuer here
// too. is_issuer is false for the native asset (event.rs:21-25), which has no
// issuer, and so the native asset never gets a clause.
//
// The issuer is read from the asset the contract's ID was derived from, never
// from anything the contract reports, so this is only ever called for a
// contract that passed the impostor guard. A sender or recipient in any arm
// other than an account or a contract address (a muxed sender, say, which
// SEP-41 does not allow) gets no clause: saying less is the rule when the
// host's handling of an argument is not established here.
func issuerEffect(sig interfaces.Signature, asset xdr.Asset, args []xdr.ScVal) (string, string) {
	if sig.Interface != "SEP-41" || (sig.Function != "transfer" && sig.Function != "transfer_from") {
		return "", ""
	}
	issuer, ok := assetIssuerKey(asset)
	if !ok {
		return "", ""
	}
	var from, to *xdr.ScAddress
	var toMuxed bool
	for i, p := range sig.Params {
		if p.Name != "from" && p.Name != "to" {
			continue
		}
		if i >= len(args) || args[i].Type != xdr.ScValTypeScvAddress || args[i].Address == nil {
			return "", ""
		}
		if p.Name == "from" {
			from = args[i].Address
		} else {
			to = args[i].Address
			toMuxed = p.Type == interfaces.ArgMuxedAddress
		}
	}
	if from == nil || to == nil {
		return "", ""
	}
	fromKey, ok := accountKey(*from, false)
	if !ok {
		return "", ""
	}
	toKey, ok := accountKey(*to, toMuxed)
	if !ok {
		return "", ""
	}
	fromIsIssuer := fromKey != nil && *fromKey == issuer
	toIsIssuer := toKey != nil && *toKey == issuer
	switch {
	case fromIsIssuer && toIsIssuer:
		// The sender equals the recipient: the host's first check makes it
		// an ordinary transfer.
		return "", ""
	case fromIsIssuer:
		return issuerEffectMint, "; the sender is the asset's issuer, so under CAP-67 it is a {issuer_effect}"
	case toIsIssuer:
		return issuerEffectBurn, "; the recipient is the asset's issuer, so under CAP-67 it is a {issuer_effect}"
	}
	return "", ""
}

// assetIssuerKey returns the ed25519 key of an issued asset's issuer, and
// false for the native asset or a malformed one.
func assetIssuerKey(a xdr.Asset) (xdr.Uint256, bool) {
	var id xdr.AccountId
	switch a.Type {
	case xdr.AssetTypeAssetTypeCreditAlphanum4:
		if a.AlphaNum4 == nil {
			return xdr.Uint256{}, false
		}
		id = a.AlphaNum4.Issuer
	case xdr.AssetTypeAssetTypeCreditAlphanum12:
		if a.AlphaNum12 == nil {
			return xdr.Uint256{}, false
		}
		id = a.AlphaNum12.Issuer
	default:
		return xdr.Uint256{}, false
	}
	if id.Type != xdr.PublicKeyTypePublicKeyTypeEd25519 || id.Ed25519 == nil {
		return xdr.Uint256{}, false
	}
	return *id.Ed25519, true
}

// accountKey returns the ed25519 key of the account an address names, or nil
// for a contract address, and true. With muxed set, a muxed account names its
// base account, as the host's MuxedAddress does. Any other arm, or an arm
// with a missing payload, returns false.
func accountKey(a xdr.ScAddress, muxed bool) (*xdr.Uint256, bool) {
	switch a.Type {
	case xdr.ScAddressTypeScAddressTypeAccount:
		if a.AccountId == nil || a.AccountId.Type != xdr.PublicKeyTypePublicKeyTypeEd25519 || a.AccountId.Ed25519 == nil {
			return nil, false
		}
		k := *a.AccountId.Ed25519
		return &k, true
	case xdr.ScAddressTypeScAddressTypeContract:
		if a.ContractId == nil {
			return nil, false
		}
		return nil, true
	case xdr.ScAddressTypeScAddressTypeMuxedAccount:
		if !muxed || a.MuxedAccount == nil {
			return nil, false
		}
		k := a.MuxedAccount.Ed25519
		return &k, true
	}
	return nil, false
}
