package interfaces

// CAP46Admin is the Stellar Asset Contract's admin interface, CAP-46-6
// (stellar/stellar-protocol core/cap-0046-06.md, section "Semantics: Admin
// Interface", read at commit 9cd703075d87a6ce293752b1532e7b68efe12ae1 on
// 2026-12-30; verbatim in testdata/cap-0046-06-admin-interface.rs). Each
// signature below is copied from that text:
//
//	fn set_admin(env: Env, new_admin: Address);
//	fn set_authorized(env: Env, id: Address, authorize: bool);
//	fn mint(env: Env, to: Address, amount: i128);
//	fn clawback(env: Env, from: Address, amount: i128);
//
// admin is a read and, as with SEP-41's reads, is not registered.
//
// These signatures are data only. They are deliberately not part of Default,
// and their AssetSummary and Summary templates are empty: what each call
// means for a user (who the admin is, whether the issuer's flags allow it,
// what the host emits) is its own piece of work, and until it lands every
// admin call keeps the rendering of a function this library does not
// interpret. A CAP-46-6 signature matching a call shows only the call's
// shape; on a contract that is not a derived Stellar Asset Contract it shows
// nothing about behaviour at all, since CAP-46-6 describes the SAC alone.
//
// The CAP's event topics are not used: CAP-67 ("Unified Asset Events")
// changed them, and the host follows CAP-67.
var CAP46Admin = []Signature{
	{
		Interface: "CAP-46-6", Kind: "sac_set_admin", Function: "set_admin",
		Params: []Param{{"new_admin", ArgAddress}},
	},
	{
		Interface: "CAP-46-6", Kind: "sac_set_authorized", Function: "set_authorized",
		Params: []Param{{"id", ArgAddress}, {"authorize", ArgBool}},
	},
	{
		Interface: "CAP-46-6", Kind: "sac_mint", Function: "mint",
		Params: []Param{{"to", ArgAddress}, {"amount", ArgAmount}},
	},
	{
		Interface: "CAP-46-6", Kind: "sac_clawback", Function: "clawback",
		Params: []Param{{"from", ArgAddress}, {"amount", ArgAmount}},
	},
}
