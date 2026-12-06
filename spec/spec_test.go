package spec

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/stellar/go-stellar-sdk/xdr"
)

// fixture is the provenance of a recorded wasm module.
type fixture struct {
	Contract   string `json:"contract"`
	WasmFile   string `json:"wasm_file"`
	WasmSHA256 string `json:"wasm_sha256"`
}

func loadOracle(t testing.TB) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/oracle_testnet.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx fixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	wasm, err := os.ReadFile("testdata/" + fx.WasmFile)
	if err != nil {
		t.Fatal(err)
	}
	// Soroban identifies contract code by its SHA-256, so matching the hash
	// the network stores proves the fixture is the on-chain code.
	sum := sha256.Sum256(wasm)
	if hex.EncodeToString(sum[:]) != fx.WasmSHA256 {
		t.Fatalf("fixture sha256 %x, network wasm hash %s", sum, fx.WasmSHA256)
	}
	return wasm
}

func TestFromWasmRealContract(t *testing.T) {
	s, err := FromWasm(loadOracle(t))
	if err != nil {
		t.Fatal(err)
	}
	if s.Len() != 10 {
		t.Errorf("%d functions, want 10", s.Len())
	}
	f, ok := s.Function("set_price")
	if !ok {
		t.Fatal("set_price not found")
	}
	want := []struct {
		name string
		typ  xdr.ScSpecType
	}{
		{"caller", xdr.ScSpecTypeScSpecTypeAddress},
		{"symbol", xdr.ScSpecTypeScSpecTypeSymbol},
		{"price", xdr.ScSpecTypeScSpecTypeI128},
	}
	if len(f.Inputs) != len(want) {
		t.Fatalf("set_price inputs %+v", f.Inputs)
	}
	for i, w := range want {
		if f.Inputs[i].Name != w.name || f.Inputs[i].Type.Type != w.typ {
			t.Errorf("input %d = %s %s, want %s %s", i, f.Inputs[i].Name, f.Inputs[i].Type.Type, w.name, w.typ)
		}
	}
}

// module builds a wasm module from sections: each is an id and contents.
func module(sections ...[]byte) []byte {
	b := []byte("\x00asm\x01\x00\x00\x00")
	for _, s := range sections {
		b = append(b, s...)
	}
	return b
}

func leb(n int) []byte {
	var out []byte
	for {
		c := byte(n & 0x7f)
		n >>= 7
		if n != 0 {
			out = append(out, c|0x80)
			continue
		}
		return append(out, c)
	}
}

func custom(name string, data []byte) []byte {
	body := append(append(leb(len(name)), name...), data...)
	return append(append([]byte{0}, leb(len(body))...), body...)
}

func specBytes(t testing.TB, entries ...xdr.ScSpecEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	for _, e := range entries {
		b, err := e.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		buf.Write(b)
	}
	return buf.Bytes()
}

func fn(name string, inputs ...xdr.ScSpecFunctionInputV0) xdr.ScSpecEntry {
	return xdr.ScSpecEntry{Kind: xdr.ScSpecEntryKindScSpecEntryFunctionV0, FunctionV0: &xdr.ScSpecFunctionV0{
		Name: xdr.ScSymbol(name), Inputs: inputs,
	}}
}

func in(name string, typ xdr.ScSpecType) xdr.ScSpecFunctionInputV0 {
	return xdr.ScSpecFunctionInputV0{Name: name, Type: xdr.ScSpecTypeDef{Type: typ}}
}

func TestFromWasmBuilt(t *testing.T) {
	spec := specBytes(t, fn("f", in("a", xdr.ScSpecTypeScSpecTypeU32)))
	// Another custom section first, a non-custom section, then the spec.
	s, err := FromWasm(module(custom("other", []byte{1, 2, 3}), []byte{1, 1, 0}, custom(SectionName, spec)))
	if err != nil {
		t.Fatal(err)
	}
	if f, ok := s.Function("f"); !ok || f.Inputs[0].Name != "a" {
		t.Fatalf("got %+v", f)
	}
	// The first spec section wins, as in rs-soroban-sdk.
	s, err = FromWasm(module(custom(SectionName, spec), custom(SectionName, specBytes(t, fn("g")))))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Function("f"); !ok {
		t.Fatal("first spec section not used")
	}
}

func TestFromWasmHostile(t *testing.T) {
	tests := []struct {
		name string
		wasm []byte
		want error
	}{
		{"empty", nil, ErrMalformed},
		{"bad_magic", []byte("\x00ASM\x01\x00\x00\x00"), ErrMalformed},
		{"no_sections", module(), ErrNoSpec},
		{"no_spec", module(custom("contractmetav0", []byte{1})), ErrNoSpec},
		{"truncated_leb", module([]byte{0, 0x80}), ErrMalformed},
		{"leb_too_long", module([]byte{0, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01}), ErrMalformed},
		{"leb_overflow", module([]byte{0, 0xff, 0xff, 0xff, 0xff, 0x7f}), ErrMalformed},
		{"section_past_end", module([]byte{0, 10, 1}), ErrMalformed},
		{"name_past_section", module([]byte{0, 2, 9, 'a'}), ErrMalformed},
		{"oversize", append(module(), make([]byte, MaxWasmBytes)...), ErrMalformed},
		{"garbage_spec", module(custom(SectionName, []byte{0, 0, 0, 9, 1, 2})), ErrMalformed},
		{"truncated_spec", module(custom(SectionName, specBytes(t, fn("f", in("a", xdr.ScSpecTypeScSpecTypeU32)))[:10])), ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := FromWasm(tt.wasm)
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestParseDepthLimit(t *testing.T) {
	// An option of an option ... 200 deep is past maxSpecDepth.
	typ := xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeU32}
	for i := 0; i < 200; i++ {
		inner := typ
		typ = xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeOption, Option: &xdr.ScSpecTypeOption{ValueType: inner}}
	}
	e := fn("deep", xdr.ScSpecFunctionInputV0{Name: "a", Type: typ})
	b, err := e.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(b); !errors.Is(err, ErrMalformed) {
		t.Fatalf("err = %v, want ErrMalformed", err)
	}
}

func TestParseDuplicateDropped(t *testing.T) {
	s, err := Parse(specBytes(t, fn("f"), fn("g"), fn("f", in("x", xdr.ScSpecTypeScSpecTypeU32)), fn("f")))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Function("f"); ok {
		t.Fatal("an ambiguous declaration was kept")
	}
	if _, ok := s.Function("g"); !ok || s.Len() != 1 {
		t.Fatalf("len %d", s.Len())
	}
}

func TestMatches(t *testing.T) {
	u32 := xdr.Uint32(1)
	sym := xdr.ScSymbol("s")
	b4 := xdr.ScBytes{1, 2, 3, 4}
	addr := xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeAccount}
	vals := map[string]xdr.ScVal{
		"u32":   {Type: xdr.ScValTypeScvU32, U32: &u32},
		"sym":   {Type: xdr.ScValTypeScvSymbol, Sym: &sym},
		"bytes": {Type: xdr.ScValTypeScvBytes, Bytes: &b4},
		"addr":  {Type: xdr.ScValTypeScvAddress, Address: &addr},
		"void":  {Type: xdr.ScValTypeScvVoid},
	}
	bytesN := func(n uint32) xdr.ScSpecTypeDef {
		return xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeBytesN, BytesN: &xdr.ScSpecTypeBytesN{N: xdr.Uint32(n)}}
	}
	optU32 := xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeOption, Option: &xdr.ScSpecTypeOption{ValueType: xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeU32}}}
	tests := []struct {
		name string
		typ  xdr.ScSpecTypeDef
		val  string
		want bool
	}{
		{"u32_ok", xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeU32}, "u32", true},
		{"u32_wrong", xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeU32}, "sym", false},
		{"symbol_ok", xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeSymbol}, "sym", true},
		{"address_ok", xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeAddress}, "addr", true},
		{"bytesn_ok", bytesN(4), "bytes", true},
		{"bytesn_wrong_len", bytesN(32), "bytes", false},
		{"option_void", optU32, "void", true},
		{"option_inner", optU32, "u32", true},
		{"option_wrong", optU32, "sym", false},
		{"val_anything", xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeVal}, "sym", true},
		{"result_never", xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeResult}, "u32", false},
		{"unknown_type", xdr.ScSpecTypeDef{Type: xdr.ScSpecType(9999)}, "u32", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := Function{Name: "f", Inputs: []Input{{Name: "a", Type: tt.typ}}}
			if got := f.Matches([]xdr.ScVal{vals[tt.val]}); got != tt.want {
				t.Fatalf("Matches = %v, want %v", got, tt.want)
			}
		})
	}
	f := Function{Name: "f", Inputs: []Input{{Name: "a", Type: xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeU32}}}}
	if f.Matches(nil) || f.Matches([]xdr.ScVal{vals["u32"], vals["u32"]}) {
		t.Fatal("arity not checked")
	}
}

// everyScVal returns one well-formed value of every ScVal type the SDK
// defines, keyed by type. The bytes value is 4 bytes long, so BytesN(4)
// accepts it and every other length refuses it.
func everyScVal() map[xdr.ScValType]xdr.ScVal {
	b := true
	u32, i32 := xdr.Uint32(1), xdr.Int32(-1)
	u64, i64 := xdr.Uint64(1), xdr.Int64(-1)
	tp, dur := xdr.TimePoint(1), xdr.Duration(1)
	code := xdr.ScErrorCodeScecInvalidInput
	scErr := xdr.ScError{Type: xdr.ScErrorTypeSceValue, Code: &code}
	u128, i128 := xdr.UInt128Parts{Lo: 1}, xdr.Int128Parts{Lo: 1}
	u256, i256 := xdr.UInt256Parts{LoLo: 1}, xdr.Int256Parts{LoLo: 1}
	b4 := xdr.ScBytes{1, 2, 3, 4}
	str, tag := xdr.ScString("s"), xdr.ScString("t")
	sym := xdr.ScSymbol("s")
	vec := &xdr.ScVec{}
	m := &xdr.ScMap{}
	addr := xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeContract, ContractId: &xdr.ContractId{}}
	inst := xdr.ScContractInstance{Executable: xdr.ContractExecutable{Type: xdr.ContractExecutableTypeContractExecutableStellarAsset}}
	nonce := xdr.ScNonceKey{Nonce: 1}
	return map[xdr.ScValType]xdr.ScVal{
		xdr.ScValTypeScvBool:                      {Type: xdr.ScValTypeScvBool, B: &b},
		xdr.ScValTypeScvVoid:                      {Type: xdr.ScValTypeScvVoid},
		xdr.ScValTypeScvError:                     {Type: xdr.ScValTypeScvError, Error: &scErr},
		xdr.ScValTypeScvU32:                       {Type: xdr.ScValTypeScvU32, U32: &u32},
		xdr.ScValTypeScvI32:                       {Type: xdr.ScValTypeScvI32, I32: &i32},
		xdr.ScValTypeScvU64:                       {Type: xdr.ScValTypeScvU64, U64: &u64},
		xdr.ScValTypeScvI64:                       {Type: xdr.ScValTypeScvI64, I64: &i64},
		xdr.ScValTypeScvTimepoint:                 {Type: xdr.ScValTypeScvTimepoint, Timepoint: &tp},
		xdr.ScValTypeScvDuration:                  {Type: xdr.ScValTypeScvDuration, Duration: &dur},
		xdr.ScValTypeScvU128:                      {Type: xdr.ScValTypeScvU128, U128: &u128},
		xdr.ScValTypeScvI128:                      {Type: xdr.ScValTypeScvI128, I128: &i128},
		xdr.ScValTypeScvU256:                      {Type: xdr.ScValTypeScvU256, U256: &u256},
		xdr.ScValTypeScvI256:                      {Type: xdr.ScValTypeScvI256, I256: &i256},
		xdr.ScValTypeScvBytes:                     {Type: xdr.ScValTypeScvBytes, Bytes: &b4},
		xdr.ScValTypeScvString:                    {Type: xdr.ScValTypeScvString, Str: &str},
		xdr.ScValTypeScvSymbol:                    {Type: xdr.ScValTypeScvSymbol, Sym: &sym},
		xdr.ScValTypeScvVec:                       {Type: xdr.ScValTypeScvVec, Vec: &vec},
		xdr.ScValTypeScvMap:                       {Type: xdr.ScValTypeScvMap, Map: &m},
		xdr.ScValTypeScvAddress:                   {Type: xdr.ScValTypeScvAddress, Address: &addr},
		xdr.ScValTypeScvContractInstance:          {Type: xdr.ScValTypeScvContractInstance, Instance: &inst},
		xdr.ScValTypeScvLedgerKeyContractInstance: {Type: xdr.ScValTypeScvLedgerKeyContractInstance},
		xdr.ScValTypeScvLedgerKeyNonce:            {Type: xdr.ScValTypeScvLedgerKeyNonce, NonceKey: &nonce},
		xdr.ScValTypeScvExecutableTag:             {Type: xdr.ScValTypeScvExecutableTag, ExecutableTag: &tag},
	}
}

// TestMatchesEveryType checks typeMatches over the full product of spec types
// and value types: each declared type must accept exactly the value types
// listed for it and refuse every other.
//
// Matches decides whether a spec's argument names are shown beside a call's
// values. A type that accepts too much puts a parameter's name beside a value
// of the wrong kind, so the refusals matter as much as the acceptances.
//
// The spec and value types are enumerated from the SDK (ValidEnum), not from
// this table, so an SDK bump that adds a type fails here until the new type
// is given a row. The SDK is pinned on purpose (.github/dependabot.yml); this
// test is part of what a deliberate bump has to answer.
func TestMatchesEveryType(t *testing.T) {
	values := everyScVal()

	var allValueTypes []xdr.ScValType
	for v := int32(0); v < 1<<12; v++ {
		if xdr.ScValType(0).ValidEnum(v) {
			allValueTypes = append(allValueTypes, xdr.ScValType(v))
		}
	}
	for _, vt := range allValueTypes {
		if _, ok := values[vt]; !ok {
			t.Fatalf("everyScVal has no value of type %s; add one", vt)
		}
	}

	def := func(st xdr.ScSpecType) xdr.ScSpecTypeDef { return xdr.ScSpecTypeDef{Type: st} }
	only := func(vts ...xdr.ScValType) []xdr.ScValType { return vts }
	optU32 := xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeOption,
		Option: &xdr.ScSpecTypeOption{ValueType: def(xdr.ScSpecTypeScSpecTypeU32)}}
	result := xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeResult,
		Result: &xdr.ScSpecTypeResult{OkType: def(xdr.ScSpecTypeScSpecTypeU32), ErrorType: def(xdr.ScSpecTypeScSpecTypeError)}}
	vecU32 := xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeVec,
		Vec: &xdr.ScSpecTypeVec{ElementType: def(xdr.ScSpecTypeScSpecTypeU32)}}
	mapU32 := xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeMap,
		Map: &xdr.ScSpecTypeMap{KeyType: def(xdr.ScSpecTypeScSpecTypeSymbol), ValueType: def(xdr.ScSpecTypeScSpecTypeU32)}}
	tuple := xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeTuple,
		Tuple: &xdr.ScSpecTypeTuple{ValueTypes: []xdr.ScSpecTypeDef{def(xdr.ScSpecTypeScSpecTypeU32)}}}
	bytes4 := xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeBytesN, BytesN: &xdr.ScSpecTypeBytesN{N: 4}}
	udt := xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeUdt, Udt: &xdr.ScSpecTypeUdt{Name: "Thing"}}

	// all marks the two declared types that accept every value: their
	// encodings are not fixed by the spec entry alone (see Matches).
	type row struct {
		def     xdr.ScSpecTypeDef
		accepts []xdr.ScValType
		all     bool
	}
	rows := map[xdr.ScSpecType]row{
		xdr.ScSpecTypeScSpecTypeVal:       {def: def(xdr.ScSpecTypeScSpecTypeVal), all: true},
		xdr.ScSpecTypeScSpecTypeBool:      {def: def(xdr.ScSpecTypeScSpecTypeBool), accepts: only(xdr.ScValTypeScvBool)},
		xdr.ScSpecTypeScSpecTypeVoid:      {def: def(xdr.ScSpecTypeScSpecTypeVoid), accepts: only(xdr.ScValTypeScvVoid)},
		xdr.ScSpecTypeScSpecTypeError:     {def: def(xdr.ScSpecTypeScSpecTypeError), accepts: only(xdr.ScValTypeScvError)},
		xdr.ScSpecTypeScSpecTypeU32:       {def: def(xdr.ScSpecTypeScSpecTypeU32), accepts: only(xdr.ScValTypeScvU32)},
		xdr.ScSpecTypeScSpecTypeI32:       {def: def(xdr.ScSpecTypeScSpecTypeI32), accepts: only(xdr.ScValTypeScvI32)},
		xdr.ScSpecTypeScSpecTypeU64:       {def: def(xdr.ScSpecTypeScSpecTypeU64), accepts: only(xdr.ScValTypeScvU64)},
		xdr.ScSpecTypeScSpecTypeI64:       {def: def(xdr.ScSpecTypeScSpecTypeI64), accepts: only(xdr.ScValTypeScvI64)},
		xdr.ScSpecTypeScSpecTypeTimepoint: {def: def(xdr.ScSpecTypeScSpecTypeTimepoint), accepts: only(xdr.ScValTypeScvTimepoint)},
		xdr.ScSpecTypeScSpecTypeDuration:  {def: def(xdr.ScSpecTypeScSpecTypeDuration), accepts: only(xdr.ScValTypeScvDuration)},
		xdr.ScSpecTypeScSpecTypeU128:      {def: def(xdr.ScSpecTypeScSpecTypeU128), accepts: only(xdr.ScValTypeScvU128)},
		xdr.ScSpecTypeScSpecTypeI128:      {def: def(xdr.ScSpecTypeScSpecTypeI128), accepts: only(xdr.ScValTypeScvI128)},
		xdr.ScSpecTypeScSpecTypeU256:      {def: def(xdr.ScSpecTypeScSpecTypeU256), accepts: only(xdr.ScValTypeScvU256)},
		xdr.ScSpecTypeScSpecTypeI256:      {def: def(xdr.ScSpecTypeScSpecTypeI256), accepts: only(xdr.ScValTypeScvI256)},
		xdr.ScSpecTypeScSpecTypeBytes:     {def: def(xdr.ScSpecTypeScSpecTypeBytes), accepts: only(xdr.ScValTypeScvBytes)},
		xdr.ScSpecTypeScSpecTypeString:    {def: def(xdr.ScSpecTypeScSpecTypeString), accepts: only(xdr.ScValTypeScvString)},
		xdr.ScSpecTypeScSpecTypeSymbol:    {def: def(xdr.ScSpecTypeScSpecTypeSymbol), accepts: only(xdr.ScValTypeScvSymbol)},
		xdr.ScSpecTypeScSpecTypeAddress:   {def: def(xdr.ScSpecTypeScSpecTypeAddress), accepts: only(xdr.ScValTypeScvAddress)},
		// The value here is a contract address. Whether MuxedAddress should
		// also refuse a non-muxed ScAddress, or Address refuse a muxed one,
		// is not decided by this test.
		xdr.ScSpecTypeScSpecTypeMuxedAddress: {def: def(xdr.ScSpecTypeScSpecTypeMuxedAddress), accepts: only(xdr.ScValTypeScvAddress)},
		xdr.ScSpecTypeScSpecTypeOption:       {def: optU32, accepts: only(xdr.ScValTypeScvVoid, xdr.ScValTypeScvU32)},
		xdr.ScSpecTypeScSpecTypeResult:       {def: result},
		xdr.ScSpecTypeScSpecTypeVec:          {def: vecU32, accepts: only(xdr.ScValTypeScvVec)},
		xdr.ScSpecTypeScSpecTypeMap:          {def: mapU32, accepts: only(xdr.ScValTypeScvMap)},
		xdr.ScSpecTypeScSpecTypeTuple:        {def: tuple, accepts: only(xdr.ScValTypeScvVec)},
		xdr.ScSpecTypeScSpecTypeBytesN:       {def: bytes4, accepts: only(xdr.ScValTypeScvBytes)},
		xdr.ScSpecTypeScSpecTypeUdt:          {def: udt, all: true},
	}

	for st := int32(0); st < 1<<12; st++ {
		if !xdr.ScSpecType(0).ValidEnum(st) {
			continue
		}
		r, ok := rows[xdr.ScSpecType(st)]
		if !ok {
			t.Errorf("spec type %s has no row; decide which values it accepts and add one", xdr.ScSpecType(st))
			continue
		}
		t.Run(xdr.ScSpecType(st).String(), func(t *testing.T) {
			accepted := map[xdr.ScValType]bool{}
			for _, vt := range r.accepts {
				accepted[vt] = true
			}
			for _, vt := range allValueTypes {
				want := r.all || accepted[vt]
				if got := typeMatches(r.def, values[vt]); got != want {
					t.Errorf("value %s: typeMatches = %v, want %v", vt, got, want)
				}
			}
		})
	}
}

// TestMatchesMalformedDefs covers declarations a hostile or truncated spec
// can carry: a compound type with its payload missing must refuse rather than
// panic or accept.
func TestMatchesMalformedDefs(t *testing.T) {
	values := everyScVal()
	u32 := values[xdr.ScValTypeScvU32]
	bytes := values[xdr.ScValTypeScvBytes]
	optOf := func(inner xdr.ScSpecTypeDef) xdr.ScSpecTypeDef {
		return xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeOption, Option: &xdr.ScSpecTypeOption{ValueType: inner}}
	}
	u32Def := xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeU32}
	nilBytes := xdr.ScVal{Type: xdr.ScValTypeScvBytes}

	tests := []struct {
		name string
		def  xdr.ScSpecTypeDef
		val  xdr.ScVal
		want bool
	}{
		{"option_nil_payload_inner", xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeOption}, u32, false},
		{"option_nil_payload_void", xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeOption}, values[xdr.ScValTypeScvVoid], true},
		{"option_of_option_inner", optOf(optOf(u32Def)), u32, true},
		{"option_of_option_wrong", optOf(optOf(u32Def)), values[xdr.ScValTypeScvSymbol], false},
		{"bytesn_nil_payload", xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeBytesN}, bytes, false},
		{"bytesn_nil_bytes", xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeBytesN, BytesN: &xdr.ScSpecTypeBytesN{N: 0}}, nilBytes, false},
		{"bytesn_zero_empty", xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeBytesN, BytesN: &xdr.ScSpecTypeBytesN{N: 0}},
			xdr.ScVal{Type: xdr.ScValTypeScvBytes, Bytes: &xdr.ScBytes{}}, true},
		{"bytesn_shorter", xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeBytesN, BytesN: &xdr.ScSpecTypeBytesN{N: 3}}, bytes, false},
		{"bytesn_longer", xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeBytesN, BytesN: &xdr.ScSpecTypeBytesN{N: 5}}, bytes, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := typeMatches(tt.def, tt.val); got != tt.want {
				t.Fatalf("typeMatches = %v, want %v", got, tt.want)
			}
		})
	}
}
