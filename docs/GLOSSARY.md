# Glossary

This glossary defines terms the way this project uses them in its output, its API and its documentation.
It does not try to define Stellar or Soroban in general. For every term, **Source** names the file in this
repository, or in the pinned `soroauth-go` v0.1.0, that the definition was read from. When a definition
and its source disagree, the source is right; open an issue.

`TestGlossaryMatchesSources` (`glossary_test.go`) checks this file against the code. Every `Source` path
must exist. The credential types and confidence levels listed here must equal the constants the code
reports. The README must link here.

## Address-bound

Whether an entry's signed payload includes the address of its top-level signer. The `address_v2` and
`address_with_delegates` credential arms are address-bound, and the legacy `address` arm is not. Shown as
`address-bound: yes|no` in text output, and as `address_bound` in JSON.

**Source:** soroauth-go v0.1.0 `inspect.go` (`Inspect`); `review.go` (`PreimageSorobanAuthorization`,
`PreimageSorobanAuthorizationWithAddress`).

## Authorization entry

A `SorobanAuthorizationEntry`. It contains *credentials*, which say who approves, and a *root invocation*,
which says what is approved: a call tree. `explain.Explain` takes one entry. `explain.ExplainEnvelope`
takes a whole transaction envelope and explains every operation and authorization entry in it.

**Source:** `explain.go` (`Explain`); `envelope.go` (`ExplainEnvelope`).

## Candidate asset

An asset the caller asks the library to check a contract against, supplied with `WithAssets` or the CLI's
repeatable `--asset CODE:ISSUER`. The native asset is always a candidate. Supplying an asset is not the
same as trusting a label for it. The library derives each candidate's Stellar Asset Contract ID and
compares it with the contract being explained, and ignores any candidate that does not match.

**Source:** `explain.go` (`WithAssets`); `asset.go` (`AssetLabel`).

## Confidence

One of three levels, `decoded`, `partial` or `opaque`. Every explanation, action and field carries one.

- `decoded`: every element came from the bytes, or from a derivation the library checks offline.
- `partial`: the shape of the call is known, but some of its arguments are not interpreted.
- `opaque`: the function is unknown to this library.

The README's confidence table gives an example of each level.

<!-- glossary: confidence -->
`decoded`, `partial`, `opaque`

**Source:** `confidence.go` (`ConfidenceDecoded`, `ConfidencePartial`, `ConfidenceOpaque`).

## Credential arm

The variant of `SorobanCredentials` an entry uses. The arm decides who authorizes the entry and what gets
signed. The library reports it as `credential_type`, using the names `soroauth.Inspect` gives:

<!-- glossary: credential-types -->
`source_account`, `address`, `address_v2`, `address_with_delegates`

A `source_account` entry carries no address, nonce, expiration or signature of its own. Its authentication
comes from the transaction envelope's signature. It still authorizes a call tree, and that tree is
explained like any other. A node in an explanation's `delegates` list has the credential type `delegate`,
which is this library's own name and not a credential arm.

**Source:** soroauth-go v0.1.0 `inspect.go` (`CredentialType…` constants); `explain.go`
(`CredentialTypeDelegate`); snapshot `testdata/snapshots/built_source_account.txt`.

## Delegate

An address that co-signs an `address_with_delegates` entry. Delegates can nest. Under CAP-71-01, the
account and every delegate, at every depth, sign the same payload, and that payload is bound to the
top-level address. So each delegate authorizes exactly the entry's actions, and the library gives each
one the same confidence and caveats as the entry. The library never shows a delegate as more certain
than what it signs.

**Source:** `explain.go` (`explainDelegates`), which cites soroauth-go v0.1.0 `delegates.go` and
`preimage.go`.

## Derivation, derived

A value is derived when the library computes it from the bytes and from inputs it can check offline,
without reading anything a contract says about itself. The main case is a Stellar Asset Contract's ID,
which is computed from the asset and the network passphrase. A label, a decimal scale or an amount is
only shown as `decoded` when it is derived.

**Source:** `asset.go` (`SACContractID`, `AssetLabel`); `doc.go`.

## Floor

Confidence does not average. It takes the lowest level present, where `opaque` < `partial` < `decoded`.
An explanation's confidence is the floor across all of its actions and all of its delegates. A value
that is not a known level floors to `opaque`.

**Source:** `confidence.go` (`Floor`).

## Impostor guard

The rule that a contract may be labelled with an asset only if the contract's ID is that asset's
derived Stellar Asset Contract ID on the given network. The library never labels a contract from a
symbol it reports, a name lookup, or a match on function signatures. A contract that fails the check is
shown as its address, with no label.

**Source:** `asset.go` (`AssetLabel`); README, "The impostor guard".

## Network passphrase

The string that identifies a Stellar network, set with `WithNetwork` or the CLI's `--network`. A Stellar
Asset Contract ID depends on it, so without a passphrase no contract is ever labelled. In the CLI,
`testnet` and `public` are shorthands for those networks' passphrases. Any other value is used verbatim.

**Source:** `explain.go` (`WithNetwork`); `asset.go` (`SACContractID`, which returns `ErrUnknownNetwork`
for an empty passphrase); `cmd/soroauth-explain/explain.go` (the `testnet` and `public` shorthands).

## Nonce

The 64-bit value in an address entry's credentials, reported as the bytes carry it. A zero nonce is
legal. JSON output omits the field when it is zero, so a caller that must tell zero apart from absent
should read the Go struct.

**Source:** soroauth-go v0.1.0 `inspect.go` (`Inspect`'s doc comment); `explain.go` (`Explanation`).

## Not determined, Unexplained

Plain sentences about what the library could not establish, and why. The text renderer prints them under
"Not determined:". The API and JSON output call the field `Unexplained`. Any explanation that is not
`decoded` carries at least one such sentence. This is the text a wallet shows in a warning.

**Source:** `explain.go` (`Explanation`).

## Preimage, payload

The *preimage* is the `HashIdPreimage` that soroauth-go hands a signer. The *payload* is its SHA-256: the
32 bytes that actually get signed. `explain.ExplainPreimage`, and the CLI's `review` command, explain a
preimage only after checking that the payload given really is its hash.

**Source:** `review.go` (`Review`, `ExplainPreimage`).

## Registry, known interface

The set of function signatures whose meaning this library knows. Today that is only the SEP-41 token
interface. A call matches only when its name, its number of arguments and every argument's type all
match. A match on the name alone is never enough. A match says what the arguments are, not what the
contract is: a matching call on a contract whose identity is not derived is `partial` at most.

**Source:** `interfaces/registry.go`; `interfaces/sep41.go`.

## Signed

Whether a node carries a signature, as `soroauth.Inspect` reports it. A void signature, or an empty
vector, counts as unsigned. The library reports this field. It does not check signatures.

**Source:** soroauth-go v0.1.0 `inspect.go` (`NodeInfo.Signed`).

## Spec

A contract's own declaration of its functions' argument names and types, read from the `contractspecv0`
custom section of its wasm. With `WithSpecs`, or the CLI's opt-in `--rpc`, a spec can name the arguments
of a call the registry does not know. A spec-named call is still `partial` at most. The contract wrote
its own spec, and the arguments an entry authorizes need not be the arguments the function was called
with, so a name may not describe the value beside it. A spec never labels a contract, an asset or an
amount. Stellar Asset Contracts run no wasm, so they have no spec.

**Source:** `spec/spec.go` (`SectionName`, `FromWasm`); `explain.go` (`WithSpecs`, `explainNamed`).

## Stellar Asset Contract (SAC)

The built-in contract for a Stellar asset. Its ID is a deterministic function of the asset and the
network passphrase. That makes it the only kind of contract whose identity this library can derive
offline, so it is the only kind that can earn an asset label. Every SAC uses 7 decimal places, which is
a constant of the host. It is not something the contract reports. Amounts on any other contract are
shown as raw integers.

**Source:** `asset.go` (`SACContractID`); `explain.go` (`sacDecimals`).

## Sub-invocation

A call nested inside another call in an entry's tree. Each sub-invocation is explained as its own action,
with its own confidence, under its parent. Its confidence also counts toward the parent's floor.

**Source:** `explain.go` (`explainInvocation`).

## Valid until ledger

The expiration ledger in an address entry's credentials, reported as the bytes carry it. JSON output
omits it when it is zero.

**Source:** soroauth-go v0.1.0 `inspect.go` (`EntryInfo.ValidUntilLedger`); `explain.go`
(`Explanation`).
