# TAC-ADDR: Tacit Address Formats and Primitive Audit

```text
Spec:          TAC-ADDR
Title:         Tacit (TAC, SLIP-44 74617) Canonical Address Formats
Type:          Informational
Status:        Draft
Upstream Pin:  z0r0z/tacit @ 18df60f57215585ec21bdb00e00256c12668ec95 (Dec 2026)
Requires:      SLIP-0044, BIP-0173, BIP-0340, BIP-0341, BIP-0350, BIP-0352, FIPS-203, ENSIP-9
```

## Abstract

This specification documents the canonical address wire formats for Tacit (`TAC`, SLIP-44 `74617`): `tacit1…` Bech32m unified v1 addresses, `tacit2:` Starfish V2 and `tacitp2:` Pool v2 hex addresses (both 32-byte Address ID lookup hashes and 1,254-byte payable Full Addresses), ENSIP-9 raw-byte encodings, and a normative audit of the underlying BIP/ERC/cryptographic primitives. It also serves as the single canonical citation registry for the `TAC-*` specification family.

## Motivation

Tacit combines classical Bitcoin/EVM/BabyJub lanes (`v1`) with post-quantum ML-KEM-768 and Poseidon2 lanes (`v2`). Unambiguous wire formats, domain separation, and clear distinctions between payable Full Addresses, unauthenticated Address ID lookup hashes, and raw public keys are required to prevent encoding mismatches, truncation bugs, and payment errors across independent implementations.

The key words "MUST", "MUST NOT", "REQUIRED", "SHOULD", "SHOULD NOT", and "MAY" in this document are to be interpreted as described in RFC 2119.

## Specification

### 1. Unified Address v1 (`tacit1…`, Bech32m / BIP-0350)

- **HRPs:** mainnet `tacit`, signet `tactt`, regtest `tacrt` (`1` is the Bech32 separator, not a version digit).
- **Checksum and length limit:** Bech32m (BIP-0350) with the BIP-0173 90-character segwit cap disabled to match upstream Tacit, which imposes **no length cap** and validates exact payload length and flags instead. Libraries that default to a 90-character limit (such as `@scure/base`) MUST disable that cap (`limit = false`). Although the Bech32m checksum remains valid at any length, its 4-error detection guarantee is designed for ≤90 characters, so implementations MUST validate exact payload length and lane structure.
- **Case:** MUST be all-lowercase or all-uppercase; mixed case MUST be rejected.
- **Payload layout:** `[version: 0x00][flags: 1B][lanes in ascending flag-bit order]`

| Bit | Lane | Bytes | Payload |
|---|---|---:|---|
| `0x01` | BTC (required) | 66 | `btcSpendPub(33) ‖ btcScanPub(33)` |
| `0x02` | EVM explicit (optional; conflicts with `0x80`) | 33 | `evmOwnerPub` |
| `0x04` | Pool (optional) | 97 | `viewKey(33) ‖ A(32) ‖ N(32)` (same bytes as `bp1…`) |
| `0x08` | Chain (optional) | 32 | `chainHash` |
| `0x10` | PQ (optional; requires `0x04`) | 32 | `SHA-256("tacit-evm-pool-kem-v1" ‖ ek)` |
| `0x80` | EVM-is-spend marker (optional; conflicts with `0x02`) | 0 | EVM owner key equals `btcSpendPub` |

Bits `0x20` and `0x40` are reserved for future lanes. Decoders MUST reject missing BTC lane (`0x01`), conflicting `0x02 | 0x80`, `0x10` without `0x04`, mismatched lengths, and invalid curve points.

**Encoding length (HRP `tacit`):** `6 + ceil(8N/5) + 6 = 12 + ceil(8N/5)` characters.

| Flags | Lanes | Bytes | Chars |
|---|---|---:|---:|
| `0x01` / `0x81` | BTC (+ EVM-is-spend) | 68 | 121 |
| `0x03` | BTC + explicit EVM (legacy V0) | 101 | 174 |
| `0x85` | BTC + Pool + EVM-is-spend (current standard) | 165 | 276 |
| `0x8d` | `0x85` + Chain | 197 | 328 |
| `0x07` | BTC + explicit EVM + Pool | 198 | 329 |
| `0x9d` | `0x85` + Chain + PQ | 229 | 379 |
| `0x1f` | All defined lanes + explicit EVM | 262 | 432 |
| `0x3f` (hyp.) | `0x1f` + `0x20` (32B) | 294 | 483 |
| `0x7f` (hyp.) | `0x1f` + `0x20` + `0x40` (64B) | 326 | 534 |

### 2. Starfish V2 (`tacit2:`) and Pool v2 (`tacitp2:`)

Both families share Suite `1'` derivation path and `v2Seed`, separated by HMAC domain labels (`TAC-HD` §4, `TAC-KEYS` §4). Each defines two disjoint hex forms:

- **Address ID (`32B`, 71-72 chars):** `<prefix><64 hex>` = `SHA-256(domain ‖ fullAddress[0..1254])`. This is an unauthenticated lookup hash with no checksum; senders MUST resolve and validate the Full Address before paying.
- **Full Address (`1,254B`, 2,515-2,516 chars):** payable wire format carrying the version byte, keys, and 4-byte checksum.
  - **Starfish V2 (`tacit2:`):** `version(1) ‖ ownerKey(32) ‖ scanKey(33, compressed secp256k1) ‖ mlKem768Ek(1,184) ‖ checksum(4)`. Address ID domain: `"tacit-v2-address-id"`.
    - `version = 0x01` (alpha: chain `1`, `ALPHA_LANDER = 0x0000000000000c9e1d42cbd694a1dd3715e22d83`): `checksum = SHA-256("tacit-v2-address" ‖ body[0..1250])[0..4]`.
    - `version = 0x02` (other deployments): `checksum = SHA-256("tacit-v2-address" ‖ chain_binding ‖ body[0..1250])[0..4]`, where `chain_binding = SHA-256("tacit-v2-chain" ‖ uint256(chainId) ‖ landerAddress)`.
  - **Pool v2 (`tacitp2:`):** `version(1 = 0x01) ‖ npk(32) ‖ scanKey(33) ‖ mlKem768Ek(1,184) ‖ checksum(4)`. Checksum: `SHA-256("tacit-pool-v2-address" ‖ body[0..1250])[0..4]`. Address ID domain: `"tacit-pool-v2-address-id"`.
- **Hex rationale:** the 1,184B ML-KEM-768 encapsulation key would exceed ~2 KB in Bech32m, far outside BIP-0350's <90-character error-detection design.

### 3. Name Resolution and ENSIP-9 (`74617`)

- **Current text records** (`.wei` / `.gwei` / `.eth` via `confidential-names.js` and the v2 wallet):
  - `finance.tacit` -> `tacit1…` unified Full Address
  - `finance.tacit.box` -> `<64 hex>:<128 hex>` deposit-box record
  - `tacit2` -> `tacit2:<64 hex>` Starfish V2 Address ID
- **ENSIP-9 / SLIP-0044 `74617` raw bytes (`addr(node, 74617)`):** compact binary encoding; lengths and leading bytes are disjoint:

| Raw length | First byte | Text form |
|---:|---|---|
| `32` | any | `tacit2:<64 hex>` Address ID (32B hash) |
| `1254` | `0x01` or `0x02` | `tacit2:<2508 hex>` Full Address (v1 checksum verified locally; v2 requires `chain_binding`) |
| `>= 68` (uncapped) | `0x00` | `tacit1…` Unified Full Address (Bech32m) |

- **SLIP-0173:** `tacit2:` and `tacitp2:` are hex, not Bech32/Bech32m. `tacit`/`tactt`/`tacrt` are HRP proposals only.
- **Stealth meta-addresses (ERC-5564 / ERC-6538, scheme 1):** `st:eth:0x` + 132 hex = two compressed secp256k1 keys (`P_spend ‖ P_view`); scheme 3 (ERC-8441) is `0x` + 2500 hex.
- **Related Bech32/Bech32m formats:** `bp…` / `tbp…` pool addresses use Bech32m with no 90-char cap (97B payload = 178 chars); `sp…` / `tsp…` silent-payment addresses follow BIP-352 (version word 0 = `q`, 66B payload, 1023-char recommended limit; upstream regtest uses `sprt…`); `bc1q…` P2WPKH is BIP-0173 Bech32 (v0), not Bech32m.

### 4. Primitive and BIP Normative Audit

| Primitive / standard | Where used | Mixups to avoid |
|---|---|---|
| BIP-340 `TaggedHash(tag,m) = SHA256(SHA256(tag) ‖ SHA256(tag) ‖ m)` | BIP-352 scan key only (`"BIP0352/ScanKey"`) | Distinct from `hsL`; Tacit does **not** use `BIP0352/SpendKey` (uses `k` directly as spend key) |
| BIP-352 Silent Payments | `sp1q…`/`tsp1q…` address (`version 0` word `q`, 66B `scanPub ‖ spendPub`, 1023-char recommended limit); scan key tag above | `sprt…` regtest HRP is an upstream Tacit extension, not in BIP-352; outputs are P2TR one-time tweaked keys from sender ECDH, not a static BIP-86 address |
| BIP-173 Bech32 (const `1`) | `bc1q…` P2WPKH (`RIPEMD160(SHA256(pub))`, witness v0) | Actual upstream BTC P2WPKH address from `k`; not emitted inside `unifiedAddress`; not BIP-86 |
| BIP-341 Taproot | Upstream BTC wallet reuses `k` for P2TR outputs/script-path spends (`bitcoin-taproot-wallet.js`, `crossout-notes.js`) | No BIP-86 `m/86'/…` path; same `k` is reused across P2WPKH/Taproot/EVM/pool; BIP-340 synthetic nonces are mandatory (see `TAC-KEYS` Security Considerations) |
| BIP-350 Bech32m (const `0x2bc830a3`) | `tacit1…`, `bp1…`/`tbp1…`, `sp1q…` | Bech32m is not SegWit; `tacit1` leading `0x00` is Tacit payload version, not witness version; long strings exceed the ≤90-char error-detection target |
| BIP-173/350 90-char cap | Libraries default to 90; upstream is uncapped (`limit = false`) | Checksum works at any length, but error-detection guarantees are designed for ≤90 chars; v2 (`tacit2:`) uses hex for 1,254B |
| Tacit `prf(key, label ‖ parts) = HMAC-SHA256(key, label ‖ parts)` | Starfish V2 sub-keys, pool seed (with `k`), deployment seed, spend randomness | Label is the HMAC message prefix, not a hash; `prf64` = `prf(…‖0) ‖ prf(…‖1)` |
| Tacit `hsL(tag, parts…) = BE(SHA256(tag‖parts‖0) ‖ SHA256(tag‖parts‖1)) mod L_BJJ` | BabyJub `a`, `n` pool keys | Concatenated two-block SHA-256, **not** BIP-340 tagged hash (does not prehash `tag`) |
| `Hs(parts) = keccak256(concat(parts)) mod n` | Pool secp256k1 `v`, `vInt` | Keccak-256, not SHA-256/SHA3-256 |
| Keccak-256 | EVM address suffix; pool `exitRoot` | Not SHA3-256 |
| SHA-256 domain hashes | V2 checksum (`"tacit-v2-address"`), Address ID (`"tacit-v2-address-id"`), `chain_binding` (`"tacit-v2-chain"`), PQ lane (`"tacit-evm-pool-kem-v1"`) | Keep domains distinct; v2 checksum v1 vs v2 differs by `chain_binding` |
| FIPS 203 ML-KEM-768 | V2 `d ‖ z = prf64(dSeed, "tacit-v2-kem")` (64B), `ek` 1,184B | `KeyGen_internal` per FIPS 203 |

## Security Considerations

- **Unauthenticated Address IDs:** `tacit2:<64 hex>` and `tacitp2:<64 hex>` carry no checksum and do not authenticate key contents. Clients MUST resolve the 1,254-byte Full Address, recompute the domain-separated SHA-256 digest, and verify the version, curve points, ML-KEM-768 modulus, and 4-byte checksum before sending funds.
- **Long Bech32m strings:** Because `tacit1…` and `bp1…` disable the 90-character cap, decoders MUST enforce exact flag-derived payload lengths and curve-point validity in addition to the Bech32m checksum.
- **Key reuse and signing:** Full key-map, reuse, rotation, and BIP-340/Ledger `< 2.6.0` nonce considerations are centralized in `TAC-KEYS` (`KEYS.md`).

## References

This section is the canonical citation registry for the `TAC-*` specification family.

- **SLIP-0044:** <https://github.com/satoshilabs/slips/blob/master/slip-0044.md>; TAC/Tacit `74617`: <https://github.com/satoshilabs/slips/pull/2111> (merged Dec 7, 2026).
- **SLIP-0173:** <https://github.com/satoshilabs/slips/blob/master/slip-0173.md> (`tacit`/`tactt`/`tacrt` HRP proposal, currently unregistered).
- **SLIP-0010:** <https://github.com/satoshilabs/slips/blob/master/slip-0010.md> (Ed25519 hardened-only derivation).
- **BIP-0032 / BIP-0039 / BIP-0043 / BIP-0044:** <https://github.com/bitcoin/bips/tree/master> (`bip-0032`, `bip-0039`, `bip-0043`, `bip-0044`).
- **BIP-0049 / BIP-0084 / BIP-0086:** Bitcoin script-type purposes (not applicable to Tacit).
- **BIP-0173 / BIP-0340 / BIP-0341 / BIP-0350 / BIP-0352:** Bech32; Schnorr synthetic nonces; Taproot; Bech32m; Silent Payments (`sp`/`tsp`, version 0).
- **ZIP-0032:** Zcash Sapling `m/32'/133'/account'`.
- **FIPS 203 / FIPS 204 / FIPS 205:** ML-KEM-768; ML-DSA; SLH-DSA (NIST).
- **EIP-191 / ENSIP-9 / ERC-6538 / ERC-5564 / ERC-8441:** Ethereum `personal_sign`; ENS address coin type `74617` (`addr(bytes32,uint256)` binary channel); stealth meta-address registry; scheme-1 stealth; post-quantum scheme 3.
- **Ledger Taproot nonce advisory (Dec 11, 2026):** Bitcoin app `< 2.6.0` biased BIP-340 nonces (~50-55 signatures on a reused Taproot key; fixed in 2.6.0). Technical analysis: <https://wizardsardine.com/blog/ledger-taproot-nonce-flaw>.
- **Upstream `z0r0z/tacit` (pinned `18df60f57215585ec21bdb00e00256c12668ec95`):**
  - v1 addresses/pool: `dapp/tacit-address.js`, `dapp/tacit-unified.js`, `dapp/btc-shielded-pool.js`, `dapp/bip352.js`
  - v2 Starfish: `contracts/starfish/wallet/src/keys.rs`, `contracts/starfish/wallet/src/boxes.rs`, `contracts/starfish/node/src/addresses.rs`
  - roots/signing: `dapp/identity-message.js`, `dapp/evm-wallet.js`, `dapp/prf-wallet.js`, `dapp/evm-account.js`, `dapp/tacit-chain-lane.js`, `dapp/tacit-chain-wallet.js`, `dapp/tacit-chain-memo.js`
  - other key families: `dapp/evm-pool-pq.js`, `dapp/pool-v2/keys.js`, `dapp/btc-pool-zk.js`, `dapp/bitcoin-taproot-wallet.js`, `dapp/crossout-notes.js`
  - names/records: `dapp/confidential-names.js`, `dapp/starfish/wallet/starfish-v2-wallet.js`
  - pinned vectors: `tests/tacit-address-pool.mjs`, `contracts/starfish/wallet/src/tests.rs`, `tests/tacit-chain-lane.test.mjs`
- **Sibling specifications:** `HD.md` (`TAC-HD`), `KEYS.md` (`TAC-KEYS`), `CID.md` (`TAC-CID`), `V3.md` (`TAC-V3`).
