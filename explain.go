package explain

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/soroauth/soroauth-explain/interfaces"
	"github.com/soroauth/soroauth-explain/internal/scaddr"
	"github.com/soroauth/soroauth-explain/spec"
	soroauth "github.com/soroauth/soroauth-go"
	"github.com/stellar/go-stellar-sdk/xdr"
)

// registry is the set of known functions Explain interprets.
var registry = interfaces.Default()

// sacDecimals is the number of decimal places every Stellar Asset Contract
// uses. It is a host constant, not something the contract reports:
// rs-soroban-env soroban-env-host/src/builtin_contracts/stellar_asset_contract/
// metadata.rs:22 `pub const DECIMAL: u32 = 7;`, returned by decimals() at
// contract.rs:376-379 (read at 169890d50e27ef948bef66401147aba814d9b04e on
// 2026-09-28). A contract earns it only by its ID deriving as a SAC.
//
// It is a fact about Stellar Asset Contracts and nothing else. Any other
// token contract may use any scale, and applying 7 to one is exactly the
// wrong-amount bug the honesty boundary exists to prevent, so amounts on
// every other contract are shown as raw integers, never scaled.
const sacDecimals = 7

// CredentialTypeDelegate is the CredentialType of an Explanation that
// describes a delegate node rather than an entry's own credentials.
const CredentialTypeDelegate = "delegate"

// Explanation is an account of what one authorization entry authorizes.
//
// Structure (credential arm, addresses, nonce, expiration, which nodes are
// signed) comes from soroauth.Inspect. Meaning is added per Action, and
// Confidence is the floor across every action and every delegate. Whenever
// Confidence is not ConfidenceDecoded, Unexplained says, in plain sentences,
// what could not be determined; it is the text a wallet shows in a warning.
//
// Notes holds facts about the entry itself that a reader should see beside
// its fields, each derived from the bytes, such as an expiration ledger of
// zero (see ExpirationZeroNote). A note never changes Confidence, and it is
// never a substitute for an Unexplained sentence.
type Explanation struct {
	Subject          string        `json:"subject,omitempty"`
	CredentialType   string        `json:"credential_type"`
	AddressBound     bool          `json:"address_bound"`
	Confidence       Confidence    `json:"confidence"`
	Nonce            int64         `json:"nonce,omitempty"`
	ValidUntilLedger uint32        `json:"valid_until_ledger,omitempty"`
	Signed           bool          `json:"signed"`
	Actions          []Action      `json:"actions"`
	Delegates        []Explanation `json:"delegates,omitempty"`
	Unexplained      []string      `json:"unexplained,omitempty"`
	Notes            []string      `json:"notes,omitempty"`
}

// ExpirationZeroNote is the note an entry or signing payload carries when its
// signature expiration ledger is 0.
//
// Zero is not "no expiry". The host compares the current ledger sequence with
// the entry's expiration and refuses the entry once the sequence is greater:
// rs-soroban-env soroban-env-host/src/auth.rs:2661-2669, in
// verify_and_consume_nonce, `if ledger_seq > *live_until_ledger` returns
// "signature has expired" (read at 112b5847f481773021267c94f099490ecb10df28,
// 2026-12-29). The value it compares is the credentials'
// signature_expiration_ledger, for every address arm (auth.rs:2431-2456).
// soroauth-go v0.1.0 refuses to sign with an expiration of zero for the same
// reason (errors.go:84-90).
//
// The note describes the value in the entry; it does not say what any
// transaction carrying the entry will do. An entry soroauth-go has not yet
// signed usually carries zero because no expiration has been set, and the
// note is just as true of it.
const ExpirationZeroNote = "The expiration ledger is 0. The host treats an authorization as expired once the ledger sequence is greater than its expiration ledger, so 0 does not mean it never expires: it is already past at every ledger after ledger 0."

// Option configures Explain.
type Option func(*options)

type options struct {
	network  string
	assets   []xdr.Asset
	specs    map[string]spec.Spec
	maxDepth int
	maxNodes int
}

// WithNetwork sets the network passphrase. It is required for any asset
// labelling: a Stellar Asset Contract ID is derived from the asset and the
// passphrase, so without it no contract is ever labelled.
func WithNetwork(passphrase string) Option {
	return func(o *options) { o.network = passphrase }
}

// WithAssets adds candidate assets for labelling, beyond the native asset,
// which is always a candidate.
//
// It changes nothing about the impostor guard. Each candidate is derived to
// its Stellar Asset Contract ID on the WithNetwork passphrase and compared
// with the contract being explained; a candidate that does not derive to it
// is ignored, as is one that cannot be derived at all. Passing an asset says
// "these are the assets I care about", not "trust this label". Without it,
// only the native asset can ever be identified, and every issued-asset
// transfer is partial. Repeated calls accumulate.
func WithAssets(assets ...xdr.Asset) Option {
	// Copied now, so a caller changing its slice afterwards changes nothing.
	own := append([]xdr.Asset(nil), assets...)
	return func(o *options) { o.assets = append(o.assets, own...) }
}

// WithSpecs supplies contract specs, keyed by contract address (as
// spec.RPC.Fetch returns them), to name the arguments of calls this library
// cannot otherwise interpret.
//
// A spec is the contract's own statement of its functions' argument names
// and types. It is used only when the call is not a known interface
// function, the spec declares the function exactly once, and every argument
// has the type the spec declares. The arguments are then named, and the call
// is partial: a name says what an argument is called, not what the contract
// does with it. Nothing in a spec labels a contract, an asset or an amount.
// Repeated calls accumulate; a later spec for the same contract replaces an
// earlier one.
func WithSpecs(specs map[string]spec.Spec) Option {
	// Copied now, so a caller changing its map afterwards changes nothing.
	own := make(map[string]spec.Spec, len(specs))
	for c, s := range specs {
		own[c] = s
	}
	return func(o *options) {
		if o.specs == nil {
			o.specs = map[string]spec.Spec{}
		}
		for c, s := range own {
			o.specs[c] = s
		}
	}
}

// WithMaxDepth overrides DefaultMaxDepth. A value below 1 is an error.
func WithMaxDepth(n int) Option {
	return func(o *options) { o.maxDepth = n }
}

// WithMaxNodes overrides DefaultMaxNodes. A value below 1 is an error.
func WithMaxNodes(n int) Option {
	return func(o *options) { o.maxNodes = n }
}

// Explain describes what an authorization entry authorizes.
//
// It never modifies entry. It does not reach the network, and so takes no
// context. Structure comes from soroauth.Inspect and is not re-derived here,
// so the two libraries cannot disagree about the same entry; an Inspect
// error is returned wrapped.
//
// A source-account entry carries no address, nonce or signature of its own:
// the transaction's source account authenticates it through the envelope
// signature. That changes who authorizes, not what: its invocation tree is
// explained exactly like any other entry's, and its confidence is the floor
// across those actions. Leaving the tree out would show a reader an entry
// with nothing in it, while it authorizes calls they were never shown.
func Explain(entry xdr.SorobanAuthorizationEntry, opts ...Option) (Explanation, error) {
	o, err := resolveOptions(opts)
	if err != nil {
		return Explanation{}, fmt.Errorf("explain: explain entry: %w", err)
	}
	return explainEntry(entry, o, newWalker(o.maxDepth, o.maxNodes))
}

// resolveOptions applies opts over the defaults and rejects limits below 1.
func resolveOptions(opts []Option) (options, error) {
	o := options{maxDepth: DefaultMaxDepth, maxNodes: DefaultMaxNodes}
	for _, opt := range opts {
		opt(&o)
	}
	if o.maxDepth < 1 {
		return options{}, fmt.Errorf("max depth %d is below 1", o.maxDepth)
	}
	if o.maxNodes < 1 {
		return options{}, fmt.Errorf("max nodes %d is below 1", o.maxNodes)
	}
	return o, nil
}

// explainEntry is Explain with the options resolved and the budget supplied,
// so that ExplainEnvelope can charge every entry of a transaction to one
// budget.
func explainEntry(entry xdr.SorobanAuthorizationEntry, o options, w *walker) (Explanation, error) {
	if err := checkInspectedArms(entry, o.maxDepth); err != nil {
		return Explanation{}, fmt.Errorf("explain: explain entry: %w", err)
	}
	info, err := soroauth.Inspect(entry)
	if err != nil {
		if errors.Is(err, soroauth.ErrUnsupportedCredentials) {
			return Explanation{}, fmt.Errorf("explain: explain entry: %w: %w", ErrUnsupportedCredentials, err)
		}
		return Explanation{}, fmt.Errorf("explain: explain entry: %w", err)
	}

	exp := Explanation{
		Subject:          info.Address,
		CredentialType:   info.CredentialType,
		AddressBound:     info.AddressBound,
		Confidence:       ConfidenceDecoded,
		Nonce:            info.Nonce,
		ValidUntilLedger: info.ValidUntilLedger,
		Signed:           info.TopLevelSigned,
		Actions:          []Action{},
	}
	// The source-account arm carries no expiration of its own; Inspect
	// reports zero for it, which is not the address arms' zero.
	if info.CredentialType != soroauth.CredentialTypeSourceAccount && info.ValidUntilLedger == 0 {
		exp.Notes = []string{ExpirationZeroNote}
	}
	root, notes, err := w.explainInvocation(entry.RootInvocation, 1, o)
	if err != nil {
		return Explanation{}, fmt.Errorf("explain: explain entry: %w", err)
	}
	exp.Actions = []Action{root}
	exp.Confidence = Floor(exp.Confidence, root.Confidence)
	exp.Unexplained = notes

	delegates, err := w.explainDelegates(info.Delegates, exp.Actions, exp.Confidence, notes, 1)
	if err != nil {
		return Explanation{}, fmt.Errorf("explain: explain entry: %w", err)
	}
	exp.Delegates = delegates
	for i := range delegates {
		exp.Confidence = Floor(exp.Confidence, delegates[i].Confidence)
	}
	return exp, nil
}

// checkInspectedArms refuses, before soroauth.Inspect sees the entry, any
// union arm Inspect reads whose discriminant is set but whose value is
// missing, and any delegate nested deeper than maxDepth.
//
// Inspect refuses every such arm too, but at soroauth-go v0.1.0 with errors
// that match no sentinel (inspect.go:141 for a nil root contract_fn,
// preimage.go:31-43 for a nil credentials arm, address.go:91-102 for an
// address with no payload), so a nil arm at the root failed
// errors.Is(err, ErrEmptyArm) while the same arm in a sub-invocation passed.
// And one such arm, an account address with a nil key, panics inside it
// (see internal/scaddr). Checking first makes both behave like every other
// empty arm: refused with ErrEmptyArm.
//
// Inspect walks delegates with no depth bound (inspect.go:50-71), so the walk
// here carries maxDepth and refuses past it with ErrDepthLimit, the same
// refusal explainDelegates gives such an entry after Inspect. This checks
// arms only; it does not re-derive structure, which still comes from Inspect.
func checkInspectedArms(entry xdr.SorobanAuthorizationEntry, maxDepth int) error {
	var creds *xdr.SorobanAddressCredentials
	var delegates []xdr.SorobanDelegateSignature
	switch c := entry.Credentials; c.Type {
	case xdr.SorobanCredentialsTypeSorobanCredentialsAddress:
		if c.Address == nil {
			return emptyArm("address credentials")
		}
		creds = c.Address
	case xdr.SorobanCredentialsTypeSorobanCredentialsAddressV2:
		if c.AddressV2 == nil {
			return emptyArm("address_v2 credentials")
		}
		creds = c.AddressV2
	case xdr.SorobanCredentialsTypeSorobanCredentialsAddressWithDelegates:
		if c.AddressWithDelegates == nil {
			return emptyArm("address_with_delegates credentials")
		}
		creds = &c.AddressWithDelegates.AddressCredentials
		delegates = c.AddressWithDelegates.Delegates
	}
	if creds != nil {
		if arm, ok := scaddr.Empty(creds.Address); ok {
			return emptyArm("credentials address " + arm)
		}
	}
	if err := checkDelegateArms(delegates, 1, maxDepth); err != nil {
		return err
	}

	fn := entry.RootInvocation.Function
	if fn.Type == xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeContractFn {
		if fn.ContractFn == nil {
			return emptyArm("contract_fn")
		}
		if arm, ok := scaddr.Empty(fn.ContractFn.ContractAddress); ok {
			return emptyArm("contract address " + arm)
		}
	}
	return nil
}

func checkDelegateArms(nodes []xdr.SorobanDelegateSignature, depth, maxDepth int) error {
	if len(nodes) == 0 {
		return nil
	}
	if depth > maxDepth {
		return fmt.Errorf("%w (limit %d)", ErrDepthLimit, maxDepth)
	}
	for i := range nodes {
		if arm, ok := scaddr.Empty(nodes[i].Address); ok {
			return emptyArm("delegate address " + arm)
		}
		if err := checkDelegateArms(nodes[i].NestedDelegates, depth+1, maxDepth); err != nil {
			return err
		}
	}
	return nil
}

// formatAddress is soroauth.FormatAddress behind the scaddr.Empty check, so
// an address with a missing payload is refused with ErrEmptyArm instead of
// with an unclassified error, or a panic.
func formatAddress(a xdr.ScAddress, what string) (string, error) {
	if arm, ok := scaddr.Empty(a); ok {
		return "", emptyArm(what + " " + arm)
	}
	return soroauth.FormatAddress(a)
}

// explainDelegates describes each delegate node. Under CAP-71-01 the account
// and every delegate at every depth sign the same payload, bound to the
// top-level address (soroauth-go v0.1.0 delegates.go:15-16, preimage.go:70-71),
// so each delegate authorizes exactly the entry's actions and carries their
// confidence and caveats. A delegate shown on its own must never look more
// certain than what it signs.
func (w *walker) explainDelegates(nodes []soroauth.NodeInfo, actions []Action, conf Confidence, notes []string, depth int) ([]Explanation, error) {
	if len(nodes) == 0 {
		return nil, nil
	}
	out := make([]Explanation, 0, len(nodes))
	for i := range nodes {
		if err := w.visit(depth); err != nil {
			return nil, err
		}
		nested, err := w.explainDelegates(nodes[i].Nested, actions, conf, notes, depth+1)
		if err != nil {
			return nil, err
		}
		d := Explanation{
			Subject:        nodes[i].Address,
			CredentialType: CredentialTypeDelegate,
			AddressBound:   true,
			Confidence:     conf,
			Signed:         nodes[i].Signed,
			Actions:        actions,
			Delegates:      nested,
			Unexplained:    notes,
		}
		for j := range nested {
			d.Confidence = Floor(d.Confidence, nested[j].Confidence)
		}
		out = append(out, d)
	}
	return out, nil
}

// explainInvocation explains one invocation and its sub-invocations, in
// order. It returns the notes for everything not decoded, in tree pre-order.
func (w *walker) explainInvocation(inv xdr.SorobanAuthorizedInvocation, depth int, o options) (Action, []string, error) {
	if err := w.visit(depth); err != nil {
		return Action{}, nil, err
	}

	var (
		action Action
		notes  []string
		err    error
	)
	fn := inv.Function
	switch fn.Type {
	case xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeContractFn:
		if fn.ContractFn == nil {
			return Action{}, nil, emptyArm("contract_fn")
		}
		action, notes, err = w.explainContractFn(*fn.ContractFn, depth, o)
	case xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeCreateContractHostFn:
		if fn.CreateContractHostFn == nil {
			return Action{}, nil, emptyArm("create_contract_host_fn")
		}
		action, notes, err = w.explainCreateContract(fn.CreateContractHostFn.ContractIdPreimage,
			fn.CreateContractHostFn.Executable, nil, depth)
	case xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeCreateContractV2HostFn:
		if fn.CreateContractV2HostFn == nil {
			return Action{}, nil, emptyArm("create_contract_v2_host_fn")
		}
		args := fn.CreateContractV2HostFn.ConstructorArgs
		if args == nil {
			args = []xdr.ScVal{}
		}
		action, notes, err = w.explainCreateContract(fn.CreateContractV2HostFn.ContractIdPreimage,
			fn.CreateContractV2HostFn.Executable, args, depth)
	default:
		return Action{}, nil, fmt.Errorf("unknown authorized function type %d", int32(fn.Type))
	}
	if err != nil {
		return Action{}, nil, err
	}

	for i := range inv.SubInvocations {
		sub, subNotes, err := w.explainInvocation(inv.SubInvocations[i], depth+1, o)
		if err != nil {
			return Action{}, nil, err
		}
		action.Sub = append(action.Sub, sub)
		action.Confidence = Floor(action.Confidence, sub.Confidence)
		notes = append(notes, subNotes...)
	}
	return action, notes, nil
}

// argumentsShownRaw says how many arguments are shown uninterpreted, with the
// verb agreeing with the count.
func argumentsShownRaw(n int) string {
	switch n {
	case 0:
		return "the call passes no arguments"
	case 1:
		return "its 1 argument is shown as a raw value"
	}
	return "its " + strconv.Itoa(n) + " arguments are shown as raw values"
}

func pluralArguments(n int) string {
	if n == 1 {
		return "argument"
	}
	return "arguments"
}

// explainContractFn explains a contract call. A call matching a registered
// signature is interpreted by explainKnown; anything else is opaque, with its
// arguments shown as raw values.
func (w *walker) explainContractFn(fn xdr.InvokeContractArgs, depth int, o options) (Action, []string, error) {
	contract, err := formatAddress(fn.ContractAddress, "contract address")
	if err != nil {
		return Action{}, nil, err
	}

	name := string(fn.FunctionName)
	fnField := Field{Name: "function", Value: name, Confidence: ConfidenceDecoded}
	var notes []string
	if !isPlainSymbol(name) {
		fnField.Value = strconv.Quote(name)
		fnField.Confidence = ConfidenceOpaque
		notes = append(notes, fmt.Sprintf("The function name on %s contains characters outside A-Z, a-z, 0-9 and underscore, and is shown quoted.", contract))
	}

	// The only label a contract can earn is the asset whose Stellar Asset
	// Contract ID it is, on the caller's network. Without WithNetwork there
	// is nothing to derive, and so no label.
	candidates := append([]xdr.Asset{xdr.MustNewNativeAsset()}, o.assets...)
	label, isSAC := AssetLabel(contract, o.network, candidates)

	if sig, ok := registry.Lookup(name, fn.Args); ok && fnField.Confidence == ConfidenceDecoded {
		return w.explainKnown(sig, contract, label, isSAC, fn.Args, depth, o)
	}

	if s, ok := o.specs[contract]; ok && fnField.Confidence == ConfidenceDecoded {
		if declared, ok := s.Function(name); ok {
			if declared.Matches(fn.Args) && namesAny(declared) {
				return w.explainNamed(declared, contract, label, isSAC, fn.Args, depth)
			}
			notes = append(notes, fmt.Sprintf("The spec the contract at %s publishes declares %s with different arguments from this call, so its argument names are not used.", contract, name))
		}
	}

	fields := []Field{
		{Name: "contract", Value: contract, Confidence: ConfidenceDecoded},
		fnField,
		{Name: "arguments", Value: strconv.Itoa(len(fn.Args)), Confidence: ConfidenceDecoded},
	}
	template := "Call {function} on {contract} with {arguments} " + pluralArguments(len(fn.Args))

	if isSAC {
		fields = append(fields, Field{Name: "asset", Value: label, Confidence: ConfidenceDecoded})
		template = "Call {function} on {contract}, the Stellar Asset Contract for {asset}, with {arguments} " + pluralArguments(len(fn.Args))
	}

	for i := range fn.Args {
		v, err := w.renderScVal(fn.Args[i], depth+1)
		if err != nil {
			return Action{}, nil, err
		}
		fields = append(fields, Field{Name: "arg[" + strconv.Itoa(i) + "]", Value: v.text, Confidence: v.conf})
		for _, n := range v.notes {
			notes = append(notes, fmt.Sprintf("Argument %d of %s on %s: %s", i, fnField.Value, contract, n))
		}
	}

	notes = append(notes, fmt.Sprintf("The function %s on %s is not interpreted by this library; %s.",
		fnField.Value, contract, argumentsShownRaw(len(fn.Args))))

	return Action{
		Kind:       ActionInvokeContract,
		Contract:   contract,
		Function:   fnField.Value,
		Confidence: ConfidenceOpaque,
		Summary:    summarize(template, fields),
		Fields:     fields,
	}, notes, nil
}

// explainCreateContract explains a host contract creation. The preimage and
// executable are protocol-defined and read from the bytes. Constructor
// arguments (the V2 form, args non-nil) are shown as raw values: their meaning
// belongs to the contract being created, so any present make the action
// partial.
func (w *walker) explainCreateContract(pre xdr.ContractIdPreimage, exe xdr.ContractExecutable, args []xdr.ScVal, depth int) (Action, []string, error) {
	var (
		fields   []Field
		notes    []string
		template string
	)
	conf := ConfidenceDecoded

	switch pre.Type {
	case xdr.ContractIdPreimageTypeContractIdPreimageFromAddress:
		if pre.FromAddress == nil {
			return Action{}, nil, emptyArm("contract id preimage from address")
		}
		deployer, err := formatAddress(pre.FromAddress.Address, "deployer address")
		if err != nil {
			return Action{}, nil, err
		}
		ex, err := renderExecutable(exe)
		if err != nil {
			return Action{}, nil, err
		}
		fields = []Field{
			{Name: "executable", Value: ex.text, Confidence: ex.conf},
			{Name: "deployer", Value: deployer, Confidence: ConfidenceDecoded},
			{Name: "salt", Value: hex.EncodeToString(pre.FromAddress.Salt[:]), Confidence: ConfidenceDecoded},
		}
		conf = Floor(conf, ex.conf)
		notes = append(notes, ex.notes...)
		template = "Create a contract running {executable}, deployed by {deployer} with salt {salt}"

	case xdr.ContractIdPreimageTypeContractIdPreimageFromAsset:
		if pre.FromAsset == nil {
			return Action{}, nil, emptyArm("contract id preimage from asset")
		}
		label, ok := canonicalAssetLabel(*pre.FromAsset)
		f := Field{Name: "asset", Value: label, Confidence: ConfidenceDecoded}
		if !ok {
			f.Value = "unrenderable asset"
			f.Confidence = ConfidenceOpaque
			notes = append(notes, "The asset whose Stellar Asset Contract is being deployed cannot be rendered.")
		}
		ex, err := renderExecutable(exe)
		if err != nil {
			return Action{}, nil, err
		}
		fields = []Field{f, {Name: "executable", Value: ex.text, Confidence: ex.conf}}
		conf = Floor(Floor(conf, f.Confidence), ex.conf)
		notes = append(notes, ex.notes...)
		// Only the stellar_asset executable makes this the asset's own
		// contract; any other pairing is described literally.
		template = "Create a contract from asset {asset}, running {executable}"
		if exe.Type == xdr.ContractExecutableTypeContractExecutableStellarAsset {
			template = "Deploy the Stellar Asset Contract for {asset} ({executable})"
		}

	default:
		return Action{}, nil, fmt.Errorf("unknown contract id preimage type %d", int32(pre.Type))
	}

	if args != nil {
		fields = append(fields, Field{Name: "arguments", Value: strconv.Itoa(len(args)), Confidence: ConfidenceDecoded})
		template += ", with {arguments} constructor " + pluralArguments(len(args))
		for i := range args {
			v, err := w.renderScVal(args[i], depth+1)
			if err != nil {
				return Action{}, nil, err
			}
			fields = append(fields, Field{Name: "arg[" + strconv.Itoa(i) + "]", Value: v.text, Confidence: v.conf})
			conf = Floor(conf, v.conf)
			for _, n := range v.notes {
				notes = append(notes, fmt.Sprintf("Constructor argument %d: %s", i, n))
			}
		}
		if len(args) > 0 {
			conf = Floor(conf, ConfidencePartial)
			notes = append(notes, fmt.Sprintf("Constructor arguments: %s; their meaning depends on the contract being created.",
				argumentsShownRaw(len(args))))
		}
	}

	return Action{
		Kind:       ActionCreateContract,
		Confidence: conf,
		Summary:    summarize(template, fields),
		Fields:     fields,
	}, notes, nil
}

// explainKnown interprets a call that matches a registered signature.
//
// The match says what the arguments are; the contract's identity decides how
// much of that may be stated. On a Stellar Asset Contract derived on the
// caller's network from a candidate asset (native, or one given with
// WithAssets), the asset is named and amounts are scaled by the host's fixed
// SAC decimal count, so every element is derived: decoded. On any other
// contract the asset and decimals are unknown and a matching signature does
// not show the contract behaves as the interface describes, so amounts stay
// raw integers and the action is at most partial.
func (w *walker) explainKnown(sig interfaces.Signature, contract, label string, isSAC bool, args []xdr.ScVal, depth int, o options) (Action, []string, error) {
	fields := []Field{
		{Name: "contract", Value: contract, Confidence: ConfidenceDecoded},
		{Name: "function", Value: sig.Function, Confidence: ConfidenceDecoded},
	}
	template := sig.Summary
	conf := ConfidencePartial
	if isSAC {
		fields = append(fields, Field{Name: "asset", Value: label, Confidence: ConfidenceDecoded})
		template = sig.AssetSummary
		conf = ConfidenceDecoded
	}

	var notes []string
	for i, p := range sig.Params {
		var f Field
		switch p.Type {
		case interfaces.ArgAmount:
			raw := i128String(*args[i].I128)
			if isSAC {
				f = Field{Name: p.Name, Value: scaleDecimal(raw, sacDecimals), Raw: raw, Confidence: ConfidenceDecoded}
			} else {
				f = Field{Name: p.Name, Value: raw, Confidence: ConfidencePartial}
			}
		case interfaces.ArgLedger:
			f = Field{Name: p.Name, Value: strconv.FormatUint(uint64(*args[i].U32), 10), Confidence: ConfidenceDecoded}
		default:
			v, err := w.renderScVal(args[i], depth+1)
			if err != nil {
				return Action{}, nil, err
			}
			f = Field{Name: p.Name, Value: v.text, Confidence: v.conf}
			for _, n := range v.notes {
				notes = append(notes, fmt.Sprintf("The %s of %s on %s: %s", p.Name, sig.Function, contract, n))
			}
		}
		// Amounts and ledgers are scalars; charge them to the budget like
		// any other rendered value.
		if p.Type == interfaces.ArgAmount || p.Type == interfaces.ArgLedger {
			if err := w.visit(depth + 1); err != nil {
				return Action{}, nil, err
			}
		}
		conf = Floor(conf, f.Confidence)
		fields = append(fields, f)
	}

	if !isSAC {
		if o.network == "" {
			notes = append(notes, fmt.Sprintf("No network passphrase was given, so the token at %s is not identified; its asset and decimal places are unknown, and amounts are shown as raw integers in its smallest unit.", contract))
		} else {
			notes = append(notes, fmt.Sprintf("The token at %s is not identified on this network, so its asset and decimal places are unknown; amounts are shown as raw integers in its smallest unit.", contract))
		}
		notes = append(notes, fmt.Sprintf("The call matches the %s %s signature, but a matching signature does not show that the contract at %s behaves as %s describes.",
			sig.Interface, sig.Function, contract, sig.Interface))
	}

	return Action{
		Kind:       ActionKind(sig.Kind),
		Contract:   contract,
		Function:   sig.Function,
		Confidence: conf,
		Summary:    summarize(template, fields),
		Fields:     fields,
	}, notes, nil
}

// scaleDecimal places a decimal point in an integer string so that it has
// exactly places digits after the point: scaleDecimal("1000000000", 7) is
// "100.0000000". It works on the digits, never on a float.
func scaleDecimal(integer string, places int) string {
	n, ok := new(big.Int).SetString(integer, 10)
	if !ok {
		return integer
	}
	sign := ""
	if n.Sign() < 0 {
		sign = "-"
		n.Neg(n)
	}
	digits := n.String()
	if len(digits) <= places {
		digits = strings.Repeat("0", places-len(digits)+1) + digits
	}
	return sign + digits[:len(digits)-places] + "." + digits[len(digits)-places:]
}

// explainNamed explains a call whose arguments are named by the called
// contract's own spec. The names are the contract's claim about its
// function's parameters, not about what it authorized, so the call is
// partial at most, and nothing is scaled or labelled from them.
func (w *walker) explainNamed(declared spec.Function, contract, label string, isSAC bool, args []xdr.ScVal, depth int) (Action, []string, error) {
	fields := []Field{
		{Name: "contract", Value: contract, Confidence: ConfidenceDecoded},
		{Name: "function", Value: declared.Name, Confidence: ConfidenceDecoded},
		{Name: "arguments", Value: strconv.Itoa(len(args)), Confidence: ConfidenceDecoded},
	}
	template := "Call {function} on {contract} with {arguments} " + pluralArguments(len(args)) + ", named by the spec the contract publishes"
	if isSAC {
		fields = append(fields, Field{Name: "asset", Value: label, Confidence: ConfidenceDecoded})
		template = "Call {function} on {contract}, the Stellar Asset Contract for {asset}, with {arguments} " + pluralArguments(len(args)) + ", named by the spec the contract publishes"
	}
	conf := ConfidencePartial
	var notes []string
	for i := range args {
		v, err := w.renderScVal(args[i], depth+1)
		if err != nil {
			return Action{}, nil, err
		}
		fieldName := "arg[" + strconv.Itoa(i) + "]"
		if in := declared.Inputs[i].Name; isPlainSymbol(in) {
			fieldName += ":" + in
		} else {
			notes = append(notes, fmt.Sprintf("Argument %d of %s on %s has a name in the contract's spec outside A-Z, a-z, 0-9 and underscore, which is not shown.", i, declared.Name, contract))
		}
		fields = append(fields, Field{Name: fieldName, Value: v.text, Confidence: v.conf})
		conf = Floor(conf, v.conf)
		for _, n := range v.notes {
			notes = append(notes, fmt.Sprintf("Argument %d of %s on %s: %s", i, declared.Name, contract, n))
		}
	}
	// The names are the function's declared parameters. An authorization
	// carries whatever the contract passed to require_auth_for_args, which
	// "don't have to match the arguments of the contract invocation"
	// (rs-soroban-sdk soroban-sdk/src/address.rs:243, at 5ad47088), so a
	// name can sit beside a value it does not describe even when every type
	// fits. The note says so.
	notes = append(notes, fmt.Sprintf("The argument names of %s on %s come from the spec the contract publishes. They are the names of the function's parameters; a contract can authorize different arguments from those it is called with, so a name may not describe the value beside it. A name also says nothing about what the contract does with a value, so the call is not interpreted.", declared.Name, contract))
	return Action{
		Kind:       ActionInvokeContract,
		Contract:   contract,
		Function:   declared.Name,
		Confidence: conf,
		Summary:    summarize(template, fields),
		Fields:     fields,
	}, notes, nil
}

// namesAny reports whether a declaration would name at least one argument.
// A spec that names nothing (no arguments, or only names this library will
// not show) adds nothing a reader can use, so the call stays opaque rather
// than claiming to be named.
func namesAny(f spec.Function) bool {
	for _, in := range f.Inputs {
		if isPlainSymbol(in.Name) {
			return true
		}
	}
	return false
}
