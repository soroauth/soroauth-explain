# Frequently asked questions

Each answer cites the code or the committed snapshot it describes. The rendered blocks below are copies of
committed snapshots, and `TestFAQMatchesSources` (`readme_test.go`) fails if one of them drifts from its
snapshot. It also fails if the list of registered functions drifts from `interfaces.SEP41`.

- [Why is my entry opaque?](#why-is-my-entry-opaque)
- [What can make one action opaque, besides an unknown function?](#what-can-make-one-action-opaque-besides-an-unknown-function)
- [Can `--rpc` make it decoded?](#can---rpc-make-it-decoded)
- [Why does a token transfer say partial?](#why-does-a-token-transfer-say-partial)
- [Why is the whole entry opaque when one call inside it is decoded?](#why-is-the-whole-entry-opaque-when-one-call-inside-it-is-decoded)
- [Will `--strict` ever accept an opaque or partial entry?](#will---strict-ever-accept-an-opaque-or-partial-entry)

## Why is my entry opaque?

Most often the entry calls a contract function that this library does not interpret. The bytes decoded
fine. The library shows the call, the contract and every argument as a raw value, and says that it does
not know what the function does. That is the honest rendering, not a decoding failure. On real traffic it
is the most common outcome by far: see
[How often it can explain real entries](../README.md#how-often-it-can-explain-real-entries).

The library interprets one interface, the SEP-41 token interface (`interfaces/sep41.go`, which cites the
SEP's text). These are the only functions it registers:

<!-- registry: functions -->
`approve`, `transfer`, `transfer_from`, `burn`, `burn_from`

SEP-41's read functions (`allowance`, `balance`, `decimals`, `name`, `symbol`) are deliberately left
unregistered, and the doc comment on `interfaces.SEP41` says why. Every other function is opaque,
including a Stellar Asset Contract's admin functions such as `mint`, `set_admin` and `clawback`. Those
are backlog items in `docs/ISSUE_BACKLOG.md`, not yet implemented.

A matching name alone is not enough. `Registry.Lookup` (`interfaces/registry.go`) requires the function
name, the number of arguments and the type of every argument to agree with the signature. A `transfer`
with a fourth argument, or with a `u64` where SEP-41 has an `i128` amount, is opaque. A contract can give
a function any name it likes, so matching on the name alone is how an impostor would be believed.

This is what an unknown function looks like
(`testdata/snapshots/built_unknown_function.txt`):

<!-- snapshot: built_unknown_function.txt -->
```text
Authorization entry: address credentials for GAIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCF6M [opaque]
  nonce:              7
  valid until ledger: 1000
  address-bound:      no
  signed:             no

Authorizes:
  [opaque] Call do_thing on CBCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEJ5HZ with 3 arguments
      contract  = CBCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEJ5HZ [decoded]
      function  = do_thing [decoded]
      arguments = 3 [decoded]
      arg[0]    = GAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTHCM6 [decoded]
      arg[1]    = i128(42) [decoded]
      arg[2]    = bytes[2](cafe) [decoded]

Not determined:
  - The function do_thing on CBCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEJ5HZ is not interpreted by this library; its 3 arguments are shown as raw values.
```

Each argument is `[decoded]` as a value: `i128(42)` really is the integer in the bytes. The action is
`[opaque]` because nothing says what `do_thing` does with that value.

## What can make one action opaque, besides an unknown function?

A value the library will not render faithfully is opaque, and it carries its own sentence under
"Not determined". The cases in the code are:

- **An address it does not render.** Every address goes through soroauth-go's `FormatAddress`, which
  refuses muxed, claimable-balance and liquidity-pool addresses. Such an address shows as, for example,
  `address(muxed_account)` (`renderAddress` in `scval.go`). This includes a SEP-41 `transfer` to a muxed
  recipient, which is opaque even on a derived Stellar Asset Contract (`TestExplainTokenMuxedRecipient`).
- **A function name or symbol with characters outside `A-Z`, `a-z`, `0-9` and `_`.** It is shown quoted
  and marked opaque (`explainContractFn` in `explain.go`, `renderSymbol` in `scval.go`).
- **A value type it does not interpret**: an absent vector or map, an executable tag, an external-reference
  executable, or a type number it does not know (`scval.go`).
- **In an envelope, an operation that is not `invoke_host_function`**, and a transaction with no
  operations at all (`envelope.go`). The library explains Soroban invocations, not classic operations.

A depth or node limit is different. Hitting `DefaultMaxDepth` or `DefaultMaxNodes` is an error
(`ErrDepthLimit`, `ErrNodeLimit`), never an opaque node or a truncated explanation.

## Can `--rpc` make it decoded?

No. `--rpc <url>` fetches the spec each called contract publishes and uses it to name the arguments of
functions the registry does not know. That can turn an `opaque` call into a `partial` one, but never a
`decoded` one. A parameter name says what the contract calls a value, not what the contract does with it.
And a contract can authorize a different list of arguments from the one it declares, so the rendering says
that as well (`testdata/snapshots/spec_set_price.txt`):

<!-- snapshot: spec_set_price.txt -->
```text
Authorization entry: source_account credentials, authenticated by the transaction's envelope signature [partial]
  The entry carries no address, nonce, expiration or signature of its own.

Authorizes:
  [partial] Call set_price on CAAL5BZAQ3W2G5CZX4HVLWNQIJISQ62ZNXXYCX2LONG4FFLRRYEYONZC with 3 arguments, named by the spec the contract publishes
      contract      = CAAL5BZAQ3W2G5CZX4HVLWNQIJISQ62ZNXXYCX2LONG4FFLRRYEYONZC [decoded]
      function      = set_price [decoded]
      arguments     = 3 [decoded]
      arg[0]:caller = GAEQ5IUNQTW36XMQF6MR2VWKPG3JOF6IKEGAD2JQ6OUNKTUVBAIE5AO3 [decoded]
      arg[1]:symbol = sym(ETHUSD) [decoded]
      arg[2]:price  = i128(27803150000) [decoded]

Not determined:
  - The argument names of set_price on CAAL5BZAQ3W2G5CZX4HVLWNQIJISQ62ZNXXYCX2LONG4FFLRRYEYONZC come from the spec the contract publishes. They are the names of the function's parameters; a contract can authorize different arguments from those it is called with, so a name may not describe the value beside it. A name also says nothing about what the contract does with a value, so the call is not interpreted.
```

Some calls stay unnamed even with `--rpc`. The CLI prints a note on stderr for each such contract, up to
8 of them, then one line counting the rest (`maxReportedFetchFailures` in
`cmd/soroauth-explain/explain.go`). The rendering on stdout is the one without `--rpc`, and it shows every
call whether or not its note was printed:

- **A Stellar Asset Contract runs no wasm, so it has no spec.** This is expected, so the CLI prints no note
  for it (`spec.ErrNotWasm`). Its SEP-41 functions are already interpreted by the registry. Its other
  functions stay opaque.
- **A wasm contract without a `contractspecv0` section** gets
  `<contract> publishes no contract spec; its arguments stay unnamed` (`spec.ErrNoSpec`).
- **A failed fetch** gets `no spec for <contract>: <error>`. A retry, or another RPC, may succeed. When
  the error is the RPC's own message, it is quoted, so a control character in it prints escaped, and cut
  to 256 bytes with the original length given (`rpcMessage` in `spec/fetch.go`).
- **A spec that declares the function with different arguments from the call** is not used. The
  rendering says so in a sentence under "Not determined". A spec that would name none of the arguments
  is not used either (`namesAny` in `explain.go`).

`--rpc` is the only flag that makes the tool use the network, and the README's [CLI section](../README.md#the-cli)
says what it requires of the URL.

## Why does a token transfer say partial?

A call can match a SEP-41 signature and still be `partial`. The signature shows the shape of the call,
not which asset it moves or how many decimal places that asset has. The library labels a contract with
an asset only when the contract's ID is the Stellar Asset Contract ID derived from that asset and the
network passphrase (`AssetLabel` in `asset.go`; see
[The impostor guard](../README.md#the-impostor-guard)). Without that, the amount stays a raw integer
(`testdata/snapshots/built_usdc_transfer_without_asset.txt`):

<!-- snapshot: built_usdc_transfer_without_asset.txt -->
```text
Authorization entry: address credentials for GAIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCF6M [partial]
  nonce:              7
  valid until ledger: 1000
  address-bound:      no
  signed:             no

Authorizes:
  [partial] Transfer 1000000000 units of the token at CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75 from GARCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCFRVX to GAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTHCM6
      contract = CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75 [decoded]
      function = transfer [decoded]
      from     = GARCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCFRVX [decoded]
      to       = GAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTHCM6 [decoded]
      amount   = 1000000000 [partial]

Not determined:
  - The token at CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75 is not identified on this network, so its asset and decimal places are unknown; amounts are shown as raw integers in its smallest unit.
  - The call matches the SEP-41 transfer signature, but a matching signature does not show that the contract at CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75 behaves as SEP-41 describes.
```

Check these in order:

1. **Is `--network` given?** Without it no contract is ever labelled, not even the native asset's.
2. **Is the network right?** A Stellar Asset Contract's ID depends on the passphrase, so a testnet contract
   is not identified with `--network public`. A `--network` value that is neither `testnet`, `public` nor
   a passphrase-like string gets a note on stderr.
3. **For an issued asset, is it given with `--asset CODE:ISSUER`?** Only `native` is a candidate without
   the flag. The candidate is still derived and compared. A different issuer's `USDC` does not label the
   contract (`testdata/snapshots/built_usdc_lookalike_with_asset.txt`).

If the contract is not a Stellar Asset Contract at all, no flag will label it. Its `transfer` stays
`partial`, because nothing the library can check offline gives its asset or decimal places.

## Why is the whole entry opaque when one call inside it is decoded?

Confidence takes the floor, and does not average (`Floor` in `confidence.go`). An entry whose root call is
unknown, such as a DEX's `swap`, is `opaque` even when a native `transfer` beneath it is `decoded`
(`TestExplainTokenUnderOpaqueRoot`). Each action still carries its own level, so the decoded sub-call is
marked `[decoded]` in the text rendering and in the JSON. The entry as a whole cannot be called
`decoded`, because the root call it authorizes is not understood.

## Will `--strict` ever accept an opaque or partial entry?

No. `--strict` exits 3 unless the explanation's overall confidence is `decoded`, and the rendering is
still printed. A call named by `--rpc` is `partial`, so `--strict` fails on it too. The exit statuses are
listed in the README's [CLI section](../README.md#the-cli).
