# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

The JSON rendering (`render.JSON`) is a wire format for wallets. Renaming or removing one of its fields is
a breaking change and is listed here as one.

## [Unreleased]

### Added

- `docs/FAQ.md` answers "Why is my entry opaque?" and the questions next to it: what else makes an action
  opaque, why `--rpc` can name arguments but never makes a call `decoded`, why a token transfer is
  `partial` and which flags to check, how confidence floors over a call tree, and what `--strict`
  accepts. The README links it. Its rendered examples are committed snapshots, and
  `TestFAQMatchesSources` fails if one drifts, or if its list of registered functions stops matching
  `interfaces.SEP41`. Fixes #21.
- CLI `version` (and `--version`) prints this command's version and the versions of soroauth-go and
  go-stellar-sdk it was built with, read from the binary's build information. A version the build did not
  record is printed as `unknown`, never guessed. Shell completions offer it. Fixes #14.
- `explain.ExplainPreimage` reviews what a soroauth-go `Signer` is asked to sign. It takes the
  `xdr.HashIdPreimage` and 32-byte payload a signer receives, refuses with `ErrPayloadMismatch` unless the
  payload is the preimage's SHA-256, refuses with `ErrNetworkMismatch` when the preimage is bound to a
  network other than `WithNetwork`'s, and refuses other preimage arms with `ErrNotAuthorizationPreimage`.
  It returns an `explain.Review` whose actions, confidence and caveats equal `Explain`'s for the same
  entry. A legacy payload names no signing address, and the review says so in `Notes`.
- `render.ReviewText` and `render.ReviewJSON`. `ReviewJSON` is a new wire format with the same rules as
  `render.JSON`.
- CLI `review --preimage <base64|-> [--payload <hex>]`. `--preimage -` reads the output of soroauth-go's
  `soroauth payload`, so the two commands pipe. It takes `--network`, `--asset`, `--json` and `--strict`,
  and has no `--rpc`: it never makes a network request. Shell completions cover it.
- Every authorization-entry snapshot case now also has `review.txt` and `review.json` snapshots of its
  signing preimage.
- CLI: a `--network` value that is neither `testnet` nor `public` and does not look like a passphrase
  (it has no ` ; `), such as `tesnet`, `Testnet` or `mainnet`, now gets a note on stderr. It is still used
  verbatim as before, so it labels no contract; the note says why the output then says a token is "not
  identified on this network". Stdout and exit codes are unchanged.

### Changed

- CLI `--rpc`: at most 8 contracts are reported by name on stderr as having no usable spec. Any more are
  counted on one line ("N more contracts have no usable spec and are not listed"). Before, an input calling
  64 contracts with an unreachable RPC printed 64 lines. Every contract is still looked up, and stdout does
  not change. The highest number of contracts in one recorded live entry is 5 (961 entries), so no
  recorded entry is affected. (Backlog item 139.)
- `spec.RPC`: an error message sent by the RPC is now quoted (`rpc error: "…"`) and cut to 256 bytes, with
  the original length given. Before, it was printed verbatim. A control character or terminal escape
  sequence in it reached the CLI's stderr as is, and the message could be up to the RPC response size
  limit. A caller matching the unquoted `rpc error: <message>` text has to match the quoted form now.
- CLI `--rpc` requires `https`. Plain `http` is accepted only to a loopback IP literal (`127.0.0.0/8` or
  `[::1]`), and redirects are held to the same rule. Before, any `http://` URL was accepted, so anyone on
  the path could supply the spec that names an entry's arguments. A command that passed a non-loopback
  `http://` URL now exits 2.
- CLI exit codes are one table: `soroauth-explain help` (and the usage text printed on a usage error) now
  ends with the exit statuses, and the README lists them as a table. The codes themselves are unchanged
  (0 success, 1 error, 2 usage, 3 `--strict` and not decoded); tests produce each one from a real command
  line and check the README table against the code.
- CLI `--rpc`: a contract whose wasm is fetched but carries no `contractspecv0` section is now reported on
  stderr as "publishes no contract spec; its arguments stay unnamed", apart from a fetch that failed. The
  library already returned `spec.ErrNoSpec` for it in `Fetch`'s errors; that is now tested. The rendering
  does not change.
- CLI `--rpc`: a contract whose code is fetched but does not parse as wasm, or whose contract spec does
  not decode (`spec.ErrMalformed`), is now reported on stderr as "publishes code or a contract spec this
  tool cannot read; its arguments stay unnamed", followed by the decode error, apart from both a failed
  fetch and an absent spec. The rendering does not change. `docs/EVIDENCE.md` now counts, per run, why each
  contract without a readable spec has none.
- README.md and SECURITY.md now say what `--rpc` sends to the RPC operator and what it does not, and
  suggest running one's own RPC for a sensitive review. A test checks every request body against that
  description.

### Fixed

- An address of type `muxed_contract` (ScAddressType 5, which testnet now carries) made the whole input
  fail to decode, because SDK v0.7.3 did not define it. With v0.9.0 it decodes, and such an address renders
  `opaque` as `address(muxed_contract)`, like every other address type soroauth-go cannot format.
- `Explain` panicked on an account address whose `AccountId` has a nil ed25519 key, in the credentials,
  a delegate, a called contract or a deployer, and `spec.Contracts` (and so `spec.RPC.Fetch`) panicked on
  one in the call tree. Each is now refused with `ErrEmptyArm`, or skipped by `spec.Contracts`; as an
  argument value it renders `opaque`. Decoded XDR cannot produce such a value; an entry built in Go can.
- A nil arm that `soroauth.Inspect` reads (a nil credentials arm, a nil root `ContractFn`, or a
  credentials, delegate or root contract address with no payload) now matches `ErrEmptyArm`, as the same
  arm in a sub-invocation already did. Delegates nested deeper than the depth limit are refused with
  `ErrDepthLimit` before `Inspect` walks them.
- `spec.RPC.Wasm` (and so `Spec`, `Fetch` and `--rpc`) accepted whatever entry the RPC returned for a
  contract's instance key, so an RPC answering with another contract's instance yielded that contract's
  spec: its code hashes to the wasm hash in the instance the same response supplied. The entry must now
  carry the requested contract, key and durability, or the fetch fails with the new `spec.ErrWrongEntry`
  and the call is explained as it would be without a spec.

### Dependencies

- `github.com/stellar/go-stellar-sdk` v0.7.3 to v0.9.0 (issue #39). Under minimal version selection
  soroauth-go v0.1.0's `Inspect` and `FormatAddress` run against it too. `github.com/stellar/go-xdr` stays at
  the version v0.9.0 itself requires, so the Go floor stays 1.25. `xdr/asset.go`, which holds
  `Asset.ContractID` behind the impostor guard, is byte-identical between the two versions, and no
  committed snapshot changed. `go list -deps` shows no new package in the build.

## [0.2.0] - 2026-11-02

Unaudited. No breaking changes: every v0.1.0 field and flag is unchanged, and all 31 snapshot cases
v0.1.0 shipped (62 files) are byte-identical.

### Added

- Package `spec` reads a contract's own interface spec from its wasm (`FromWasm`, `Parse`, `Section`),
  bounded by `MaxWasmBytes`, and `spec.RPC` fetches it over Soroban RPC with a context (`Wasm`, `Spec`,
  `Fetch`, `Contracts`). `Fetch` never fails as a whole.
- `explain.WithSpecs` names the arguments of calls the library does not otherwise interpret. A named call
  is at most `partial`: a spec names a function's parameters, not what the contract does with them, and a
  contract can authorize different arguments from its parameters. On the recorded testnet sample the
  opaque share falls from 89.6% to 4.0%, and on the public sample from 98.8% to 0.0%; the decoded share
  does not change.
- `explain.ExplainEnvelope` explains a whole transaction envelope (v0, v1 or fee bump): the transaction's
  own fields, what each operation invokes, and what each authorization entry authorizes. The call the
  transaction makes floors the confidence like the entries do, and an operation the library does not
  interpret is listed as opaque, never dropped. Soroban resource limits and footprint are not shown, and
  the renderings say so. The node limit covers the whole envelope. `render.EnvelopeText` and
  `render.EnvelopeJSON` render it; `explain.ActionUploadWasm` is the new action kind for a wasm upload.
- CLI `--envelope <base64|->`, the envelope counterpart of `--entry`, with the same decode limits.
- Seven snapshot cases from real testnet and public-network transactions, recorded in
  `testdata/live/envelopes.json`. Each transaction hash is recomputed from its envelope offline, and the
  live run checks every decoded action against the host's events or ledger state.
- CLI `--rpc <url>`: fetches the published spec of each contract an entry calls and names its arguments.
  It is the only network access in the tool and happens only when given. A failed fetch degrades to the
  offline rendering, and `--strict` still fails on a spec-named call.

### Fixed

- `WithAssets` kept a reference to the caller's slice until `Explain` ran; it now copies its arguments
  when called.

## [0.1.0] - 2026-09-29

First release. Unaudited.

### Added

**Explanations** (package `explain`)

- `Explain` turns a `xdr.SorobanAuthorizationEntry` into an `Explanation`: who authorizes (structure
  taken from soroauth-go's `Inspect`), what is authorized (an `Action` tree, one node per invocation), and
  `Unexplained`, plain sentences saying what could not be determined.
- Confidence levels `ConfidenceDecoded`, `ConfidencePartial` and `ConfidenceOpaque`, with `Floor`: an
  explanation is only as certain as its least certain node, and an unknown value floors to opaque.
- Source-account entries render their invocation tree like any other entry; the credential arm changes
  who authorizes, not what.
- Delegates (CAP-71-01) carry the entry's actions, confidence and reasons, since they sign the same
  payload.
- Options: `WithNetwork` (required for any asset label), `WithAssets` (candidate assets beyond native),
  `WithMaxDepth`, `WithMaxNodes`. Limits `DefaultMaxDepth` (32) and `DefaultMaxNodes` (1024); a limit hit
  is an error, never a truncated explanation.
- Sentinel errors `ErrDepthLimit`, `ErrNodeLimit`, `ErrUnsupportedCredentials`, `ErrEmptyArm`,
  `ErrUnknownNetwork`, `ErrNoSnapshot`.
- Every `ScVal` type is rendered with an explicit case; unknown or unrenderable values are opaque.
  128- and 256-bit integers are reassembled exactly. Contract-supplied strings and symbols are quoted so
  control characters cannot reach a terminal.

**The impostor guard**

- `SACContractID` derives a Stellar Asset Contract ID from an asset and a network passphrase, using the
  SDK's `xdr.Asset.ContractID`. It was checked against real SAC instances fetched from testnet and the
  public network (`testdata/sac`).
- `AssetLabel` labels a contract only when it is the derived SAC ID of a candidate asset on that network.
  Labels are `native` or `CODE:ISSUER`, never a bare code.

**Known interfaces** (package `interfaces`)

- The SEP-41 token interface (v0.5.2): `approve`, `transfer`, `transfer_from`, `burn`, `burn_from`,
  matched by name, arity and argument types, and checked against the SEP's committed text.
- A match on a derived SAC is `decoded`, with amounts scaled by the host's fixed SAC decimal count (7). On
  any other contract it is `partial`, with raw amounts and the reasons stated.

**Renderers** (package `render`)

- `render.Text` for people, with confidence on every node.
- `render.JSON`, the stable wire format: sorted keys, exact integers, trailing newline.

**CLI** (`cmd/soroauth-explain`)

- `soroauth-explain --entry <base64|-> [--network testnet|public|<passphrase>] [--asset CODE:ISSUER]
  [--json] [--strict]`, and `soroauth-explain completions --shell bash|zsh|fish`.
- Input is decoded with this tool's own limits: 1 MiB, checked before any base64 or XDR work, and nesting
  depth 64. `--entry -` trims surrounding whitespace so it composes with other tools' output.
- `--strict` exits 3 unless the explanation is decoded. Stdout carries only results.

**Correctness gate and evidence**

- 31 snapshot cases (soroauth-go v0.1.0's golden vectors plus built cases, including an impostor token, a
  depth-limit tree, an unknown function and a 100-argument call), rendered in both formats and compared
  byte for byte. CI regenerates them and fails on drift.
- Live tests (build tag `live`) explain real testnet and public-network entries and check every decoded
  action against the host's own events or ledger state. `docs/EVIDENCE.md` records the runs: 1.5% of
  real testnet entries decoded by default (7.3% with candidate assets), and 0.0% on the public network
  (1.2%).

### Dependencies

- `github.com/soroauth/soroauth-go` v0.1.0
- `github.com/stellar/go-stellar-sdk` v0.7.3

[0.2.0]: https://github.com/soroauth/soroauth-explain/releases/tag/v0.2.0
[0.1.0]: https://github.com/soroauth/soroauth-explain/releases/tag/v0.1.0
