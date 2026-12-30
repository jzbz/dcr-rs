# dcr-rs

[![CI](https://github.com/jzbz/dcr-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/jzbz/dcr-rs/actions/workflows/ci.yml)

Decred (DCR) primitives for Rust: BLAKE-256, addresses, BIP32 HD keys with
Decred serialization, the transaction wire format, the Decred signature hash,
and low-S ECDSA P2PKH signing. `no_std + alloc` friendly — the same crate runs
on a host wallet and on embedded signers.

Grown out of the Decred signing cores written for the
[KeyOS](https://github.com/Foundation-Devices/KeyOS) and [Keystone 3](https://github.com/KeystoneHQ/keystone3-firmware)
hardware-wallet firmwares, generalized to all four dcrd networks and both
private (signer) and public (watch-only) derivation.

## Scope

In scope — the consensus-critical byte formats a wallet or signer needs:

- **BLAKE-256** — the 14-round SHA-3 finalist Decred uses for *everything*
  (txids, sighashes, address hashes, base58 checksums). This is **not**
  BLAKE2/BLAKE3; no maintained crate implements it, so it is vendored and
  pinned by known-answer vectors generated from dcrd's own implementation.
- **Addresses** — P2PKH (ecdsa-secp256k1) and P2SH, encode/decode/classify,
  for mainnet, testnet3, simnet and regnet.
- **HD keys** — BIP32 with Decred's `dprv`/`dpub` (and `tprv`/`sprv`/`rprv`…)
  version bytes and double-BLAKE256 base58 checksum. Private CKD for signers,
  public CKD for watch-only companions, BIP39 seed expansion behind the
  `mnemonic` feature. **Hardened derivation follows the Decred variant, not plain
  BIP32** — see below.

### Hardened derivation is not plain BIP32

dcrd's `hdkeychain` strips leading zero bytes from a child private key before
feeding it into the next hardened HMAC, and dcrwallet and decrediton use that
variant for the whole wallet path. So for a parent key with a leading zero byte
the hardened HMAC input is `0x00 ‖ key31 ‖ 0x00 ‖ ser32(i)` where BIP32 says
`0x00 ‖ 0x00 ‖ key31 ‖ ser32(i)`, and every descendant diverges. Measured
against the local dcrd `hdkeychain` over 200 000 seeds, the account key at
`m/44'/42'/0'` differs between the two variants for **1 seed in 130**.

Stripping is a property of the STORED key rather than of the derivation being
performed — in dcrd it is `[]byte` length, and only `child()` ever strips, only
the key it has just produced. So the master is never stripped; a key reparsed
from its `dprv` is never stripped, because serialization zero-pads, so a round
trip changes the hardened children of a key that was stored stripped (a
`derive_child` output beginning with a zero byte, about 1 in 256) and of no
other; and `strictBIP32` decides
how the CHILD is stored, while the preimage layout comes from how the PARENT
already was.

This crate mirrors dcrd's own API:

| method | dcrd equivalent | use for |
|--------|-----------------|---------|
| `derive_child` / `derive_path` (default) | `Child` | anything that must agree with dcrwallet, decrediton, or a user's existing seed |
| `derive_child_bip32_std` / `derive_path_bip32_std` | `ChildBIP32Std` | strict BIP32 |

`account_key` and `address_key` use the Decred variant. Public (non-hardened)
derivation is identical under both, so an account `dpub` and every address below
it are unaffected. `tests/vectors.rs` pins both against vectors generated from
dcrd's `hdkeychain`.
- **Transactions** — the dcrd `MsgTx` wire format (prefix ‖ witness),
  byte-exact serialize/parse, txids.
- **Signing** — the Decred signature hash (not Bitcoin's BIP143),
  RFC6979/low-S ECDSA signature scripts for regular P2PKH and mature stake-tree
  P2PKH (`OP_SSTXCHANGE`, `OP_SSGEN`, `OP_SSRTX`) inputs under SigHashAll,
  `SStx` ticket purchase review/signing, and `dcrd`/`dcrwallet`-compatible
  compact recoverable message signing (`message`).
- **Airgap format** (feature `airgap`) — the CBOR unsigned-tx (`SignRequest`)
  and message-signing (`MessageSignRequest`) packages shared with the KeyOS and
  Keystone Decred signers, including the trustless review logic (the device
  re-derives ownership instead of trusting the companion). Format version 3:
  each input carries the *prefix* serialization of its funding transaction, so
  the device verifies the amount it displays against a txid it computes itself
  rather than trusting the companion's assertion.

Out of scope: networking/RPC, VSP coordination, vote/revocation transaction
construction, mixing, and transaction-construction policy (coin selection,
fees).

Elliptic-curve math, HMAC/SHA/RIPEMD, BIP39 wordlists, base58 and CBOR are
delegated to widely used crates ([`secp256k1`], [`sha2`], [`hmac`], [`ripemd`],
[`bip39`], [`bs58`], [`minicbor`]); this crate hand-rolls nothing that touches
curve math or standard KDFs.

[`secp256k1`]: https://crates.io/crates/secp256k1
[`sha2`]: https://crates.io/crates/sha2
[`hmac`]: https://crates.io/crates/hmac
[`ripemd`]: https://crates.io/crates/ripemd
[`bip39`]: https://crates.io/crates/bip39
[`bs58`]: https://crates.io/crates/bs58
[`minicbor`]: https://crates.io/crates/minicbor

## Usage

```toml
[dependencies]
dcr-rs = "0.6"
```

A published version never changes, and `Cargo.lock` records each one's
checksum, so committing the lockfile is what keeps a wallet's signing
dependency from moving under it between builds.

Every published version is cut from a signed tag, and the `.crate` records the
commit it was packaged from in `.cargo_vcs_info.json`. The tag's GitHub release
carries a `SHA256SUMS` covering the published `.crate`, signed with PGP key
`252B 901C 8885 3CF9 F939  2559 2497 38C8 641C 3359`, so the bytes crates.io
serves can be checked against that key rather than only the registry's word.

To depend on the signed tag directly instead:

```toml
[dependencies]
dcr-rs = { git = "https://github.com/jzbz/dcr-rs", tag = "v0.6.3" }
```

Use one source per dependency graph. A git `dcr-rs` and a registry `dcr-rs` are
different packages to Cargo, and their types do not unify.

Addresses:

```rust
use dcr_rs::{Address, Network};

let addr = Address::decode("DsUZxxoHJSty8DCfwfartwTYbuhmVct7tJu").unwrap();
assert_eq!(addr.network, Network::Mainnet);
let script = addr.pk_script(); // 76a914…88ac
```

HD derivation, signer side (`m/44'/42'/0'` then `branch/index`):

```rust
use dcr_rs::{hd::ExtPrivKey, secp256k1::Secp256k1, Network, BRANCH_EXTERNAL};

let secp = Secp256k1::new();
let master = ExtPrivKey::from_phrase("abandon abandon … about", "", Network::Mainnet)?;
let account = master.account_key(&secp, 0)?;
println!("receive 0: {}", account.address_key(&secp, BRANCH_EXTERNAL, 0)?.p2pkh_address(&secp));
println!("export:    {}", account.neuter(&secp).to_base58()); // dpub…
```

Watch-only side (public CKD below an exported `dpub`; use `branch_deriver` when
deriving many indices on the same branch):

```rust
use dcr_rs::{hd::ExtPubKey, secp256k1::Secp256k1, Address};

let secp = Secp256k1::new();
let account = ExtPubKey::from_base58("dpub…")?;
let pubkey = account.pubkey_at(&secp, 0, 5)?;
let addr = Address::from_pubkey(&pubkey, account.network);

// Or, for gap-limit scanning across a branch:
let external = account.branch_deriver(&secp, 0)?;
let addr0 = external.derive_address(&secp, 0)?;
```

Air-gapped signing (feature `airgap`):

```rust
use dcr_rs::{decode_sign_request, sign_request, TxKind};

let req = decode_sign_request(&qr_payload)?;
req.check_owned_inputs(&secp, &account_pub)?;          // inputs really ours?
let review = req.review_owned(&secp, &account_pub)?;   // trustless UI summary
// Branch on `review.tx_kind` (and destructure `ReviewSummary`):
// - `TxKind::Regular`: non-owned spendable outputs live in `review.recipients`,
//   proven change in `review.change`, zero-value OP_RETURN payloads in `review.op_returns`.
// - `TxKind::TicketPurchase`: the OP_SSTX voting output and reward commitments live
//   in `review.ticket` (with `voting_is_own` / `reward_is_own` ownership proofs),
//   while positive-value OP_SSTXCHANGE outputs live in `change` or `recipients`.
// Anything the companion lied about is already an Err by this point.
show_and_confirm(&review);
let signed_tx = sign_request(&secp, &master, &req)?;   // broadcast-ready bytes
```

Every one of those three calls independently runs `validate()` — which verifies
each input's amount against the funding transaction the package carries — and
re-derives ownership from the device's own key. None of them trusts the previous
one having been called, so skipping a step weakens the UI, never the signing
guarantees.

## Versioning

Pre-1.0, so under Cargo's rules the minor version is the breaking one: `0.6.x`
releases are compatible with each other and `0.7.0` need not be. These bump the
minor even when no Rust signature moves:

- **A change to any derived key or address.** A restored seed has to produce
  the same wallet on every version that claims compatibility.
- **The airgap wire format.** The decoders accept exactly one
  `airgap::FORMAT_VERSION` and one `airgap::MESSAGE_FORMAT_VERSION`, so a
  signer and a companion on different minors may stop understanding each other.
- **A policy constant's value** — `MAX_INPUTS`, `MAX_OUTPUTS`,
  `MAX_INPUTS_PER_SSTX`, `MAX_PACKAGE_BYTES`, `MAX_MESSAGE_BYTES`,
  `MAX_SCRIPT_BYTES`, `FEE_ALWAYS_ALLOWED_ATOMS`, `MAX_FEE_FRACTION_DIVISOR`.
  A device's accept/refuse behaviour is built on them.
- **A semver-incompatible `secp256k1`.** It is re-exported and its types appear
  in this crate's signatures, so its semver-compatible range (currently
  `0.29`) is part of this crate's API.

Raising `rust-version` also takes a minor release. Changes are listed in
[CHANGELOG.md](CHANGELOG.md).

## Feature flags

| feature      | default | effect                                                                                     |
|--------------|---------|--------------------------------------------------------------------------------------------|
| `std`        | yes     | std in dependencies + `std::error::Error` impl                                             |
| `mnemonic`   | yes     | BIP39 (`ExtPrivKey::from_entropy` / `from_phrase`) via `bip39`                             |
| `airgap`     | yes     | CBOR sign-request and message-signing packages via `minicbor` (manual codec, no proc-macro)|
| `digest-011` | yes     | `sha2 0.11`, `hmac 0.13`, `ripemd 0.2` with `zeroize`-on-drop hash/HMAC state              |
| `digest-010` | no      | Legacy `sha2 0.10`, `hmac 0.12`, `ripemd 0.1` compatibility (hash/HMAC state not wiped)    |

With `default-features = false` the crate is `#![no_std]` and needs only
`alloc`, **provided one digest backend feature is enabled** (for example
`default-features = false, features = ["digest-011", "airgap"]`, or
`digest-010` for workspaces pinning pre-release digest 0.11 crates). CI
cross-checks both backends on `thumbv7em-none-eabihf`.

## Correctness

Every algorithm was written against dcrd source and is pinned by oracles that
the live network already validated:

- BLAKE-256 known-answer vectors generated from dcrd `crypto/blake256`,
  covering every padding path, plus incremental-vs-one-shot consistency at
  every split point.
- BIP32 chains (`dprv`/`dpub`, private and public CKD) from dcrd
  `hdkeychain/extendedkey_test.go`.
- Address vectors for mainnet/testnet/regnet from dcrd
  `txscript/stdaddr/address_test.go`; the simnet and remaining regnet rows are
  regression pins over address IDs read from dcrd `chaincfg`, not an independent
  oracle.
- Decred message-signing known-answer vectors (digests and 65-byte compact
  recoverable signatures across empty, short, and multi-byte-varint messages)
  generated from dcrd `wire.WriteVarString`, `chainhash.HashB`, and
  `dcrec/secp256k1/v4/ecdsa.SignCompact`, and `SStx` voting/change/reward
  commitment scripts (P2PKH and P2SH with fee limits) cross-checked against
  dcrd `txscript/v4/stdaddr` and `blockchain/stake/v5`.
- A **real mainnet transaction** whose embedded signatures must verify against
  our recomputed sighash (`tests/onchain_sighash.rs`) — one wrong byte in the
  sighash or wire layout and this fails — plus its txid and a byte-exact
  serialize round-trip.
- Golden CBOR bytes pin the airgap format against layout drift, alongside
  property tests asserting the byte-string headers directly. For format version 1
  these came from the KeyOS `decred-core` encoder and were a genuine
  cross-implementation check; the version 3 bytes are generated by dcr-rs itself,
  so interop with KeyOS/Keystone is **unverified** until those encoders speak
  version 3.

```
cargo test --all-features
```

## Security notes

- Private key material is overwritten on drop: `ExtPrivKey` secrets and chain
  codes (including every intermediate along a derivation path), BIP32 HMAC
  outputs, BIP39 mnemonics and seeds, `Blake256` chaining/message-word buffers,
  and the buffers used to serialize and parse `dprv` strings. All are volatile
  writes behind a barrier; the `ExtPrivKey` secret is filled with `0x01` rather
  than zeros, since the all-zero scalar is not a valid key. None of it reaches
  a copy a by-value call has already made — this shrinks the window, it does
  not close it.
- `ExtPrivKey` and `PrivBranchDeriver` deliberately implement neither `Debug`
  nor `Display`.
- Signatures are RFC6979-deterministic and low-S normalized.
- Seeds are bounds-checked (16–64 bytes, per BIP32/dcrd), airgap amounts are
  capped at max supply with exact (non-wrapping) fee arithmetic, and the tx
  parser rejects hostile counts/lengths before allocating.
- The airgap signer requires a depth-0 master key, re-derives each input's key,
  and refuses to sign when the claimed prevout script does not match
  (`Error::ScriptMismatch`). On its own (even if the caller skipped review), it
  refuses out-of-schema derivation paths, non-P2PKH regular inputs, `OP_SSTX`
  voting inputs, non-P2PKH or unsupported stake-tree scripts, and trees `>= 2`,
  while allowing mature stake-tree P2PKH spends (`OP_SSTXCHANGE`, `OP_SSGEN`,
  `OP_SSRTX`). Both the review path *and* the signer re-derive ownership for
  regular change, `OP_SSTXCHANGE`, and any `SStx` reward commitment or voting
  output carrying a derivation path rather than trusting companion flags.
- Every airgap entry point validates independently: none assumes a previous
  step ran, so no ordering mistake by a caller can reach the signing guarantees.
- Untrusted input is bounded before work is done on it: base58 strings are
  length-gated ahead of the quadratic decode, CBOR packages are capped
  (`airgap::MAX_PACKAGE_BYTES`, `airgap::MAX_MESSAGE_BYTES`), unknown trailing
  CBOR fields are skipped in O(1) stack with a fixed nesting/item budget (no
  unbounded skip stack or `minicbor/derive` proc-macro dependency), output
  scripts are capped at `airgap::MAX_SCRIPT_BYTES` (16 KiB), and the tx parser
  rejects hostile counts/lengths and non-canonical varints. Neither the tx
  parser nor the CBOR package decoders accept trailing bytes.
- `#![forbid(unsafe_code)]`.

**Build the consuming firmware with `overflow-checks = true`.** This crate uses
exact `i128` arithmetic for every amount total and caps each amount at max
supply, so it does not rely on overflow checks — but a release profile silently
wraps on any arithmetic slip, and on a signer a wrapped amount is a wrong number
on a screen a user is trusting. A library's own `[profile]` is ignored when it is
a dependency, so this is the application's call to make:

```toml
[profile.release]
overflow-checks = true
```

This library has **not** been independently audited. Use at your own risk.
Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

ISC, matching dcrd and the rest of the Decred ecosystem. See
[LICENSE](LICENSE).
