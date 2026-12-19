# Tacit (`TAC`, SLIP-44 `74617`) Reference

Reviewed against `z0r0z/tacit` @ `main` (`18df60f`, Dec 2026), SatoshiLabs SLIPs, ENSIP-9, CAIP, and ERC stealth standards.

## References (canonical citation list)

This is the single citation source for these specs; other files reference these keys instead of repeating URLs.

- **SLIP-0044:** <https://github.com/satoshilabs/slips/blob/master/slip-0044.md>; TAC/Tacit `74617`: <https://github.com/satoshilabs/slips/pull/2111> (merged Dec 7, 2026).
- **SLIP-0173:** <https://github.com/satoshilabs/slips/blob/master/slip-0173.md> - `tacit`/`tactt`/`tacrt` HRP proposal (currently unregistered).
- **SLIP-0010:** <https://github.com/satoshilabs/slips/blob/master/slip-0010.md> (Ed25519 hardened-only derivation).
- **BIP-0032 / BIP-0039 / BIP-0043 / BIP-0044:** <https://github.com/bitcoin/bips/tree/master> (`bip-0032`, `bip-0039`, `bip-0043`, `bip-0044`; BIP-44 requires non-hardened `change`/`address_index`).
- **BIP-0049 / BIP-0084 / BIP-0086:** Bitcoin P2SH-SegWit / native SegWit / Taproot script-type purposes (not applicable to Tacit).
- **BIP-0173 / BIP-0340 / BIP-0341 / BIP-0350 / BIP-0352:** Bech32; Schnorr synthetic nonces; Taproot; Bech32m; Silent Payments (`sp`/`tsp`, version 0).
- **ZIP-0032:** Zcash Sapling `m/32'/133'/account'`.
- **FIPS 203 / FIPS 204 / FIPS 205:** ML-KEM-768; ML-DSA; SLH-DSA (NIST).
- **EIP-191 / ENSIP-9 / ERC-6538 / ERC-5564 / ERC-8441:** Ethereum personal_sign; ENS address coin type `74617`; stealth meta-address registry; scheme-1 stealth meta-address/announcer; post-quantum scheme 3. ENSIP-9 `addr(bytes32,uint256)` returns native binary (`bytes`), with `setAddr`/`AddressChanged`; it is not a CID text channel.
- **Ledger Taproot nonce advisory (Dec 11, 2026):** Bitcoin app `< 2.6.0` biased BIP-340 nonces; ~50-55 signatures on a reused Taproot key; fixed in 2.6.0. Summaries: <https://wizardsardine.com/blog/ledger-taproot-nonce-flaw> (technical analysis; see also Ledger advisory / SlowMist / Galaxy coverage).
- **Upstream `z0r0z/tacit` (pinned `18df60f57215585ec21bdb00e00256c12668ec95`):**
  - v1 addresses/pool: `dapp/tacit-address.js`, `dapp/tacit-unified.js`, `dapp/btc-shielded-pool.js`, `dapp/bip352.js`
  - v2 Starfish: `contracts/starfish/wallet/src/keys.rs`, `contracts/starfish/wallet/src/boxes.rs`, `contracts/starfish/node/src/addresses.rs`
  - roots/signing: `dapp/identity-message.js`, `dapp/evm-wallet.js`, `dapp/prf-wallet.js`, `dapp/evm-account.js`, `dapp/tacit-chain-lane.js`, `dapp/tacit-chain-wallet.js`, `dapp/tacit-chain-memo.js`
  - other key families: `dapp/evm-pool-pq.js`, `dapp/pool-v2/keys.js`, `dapp/btc-pool-zk.js`, `dapp/bitcoin-taproot-wallet.js`, `dapp/crossout-notes.js`
  - names/records: `dapp/confidential-names.js`, `dapp/starfish/wallet/starfish-v2-wallet.js`
  - pinned vectors: `tests/tacit-address-pool.mjs`, `contracts/starfish/wallet/src/tests.rs`, `tests/tacit-chain-lane.test.mjs`

## 1. Address Formats

### A. `tacit1…` - Unified Address v1 (Bech32m, BIP-0350)

- **HRPs:** mainnet `tacit`, signet `tactt`, regtest `tacrt` (`1` is the Bech32 separator, not a version digit).
- **Checksum/limit:** Bech32m (BIP-0350) with the BIP-0173 90-char segwit cap disabled to match upstream Tacit, which has **no length cap** (it validates exact payload length/flags instead). `@scure/base` defaults to a 90-char limit; pass `limit = false` to match upstream. Bech32m's checksum works at any length, but its 4-error detection guarantee is designed for ≤90 chars, so long strings still need exact payload/lane validation.
- **Case:** all-lowercase or all-uppercase only.
- **Payload:** `[version: 0x00][flags: 1B][lanes in flag-bit order]`

| Bit | Lane | Bytes | Payload |
|---|---|---:|---|
| `0x01` | BTC (required) | 66 | `btcSpendPub(33) ‖ btcScanPub(33)` |
| `0x02` | EVM explicit (optional; conflicts with `0x80`) | 33 | `evmOwnerPub` |
| `0x04` | Pool (optional) | 97 | `viewKey(33) ‖ A(32) ‖ N(32)` (same bytes as `bp1…`) |
| `0x08` | Chain (optional) | 32 | `chainHash` |
| `0x10` | PQ (optional; requires `0x04`) | 32 | `SHA-256("tacit-evm-pool-kem-v1" ‖ ek)` |
| `0x80` | EVM-is-spend marker (optional; conflicts with `0x02`) | 0 | EVM owner key equals `btcSpendPub` |

`0x20` and `0x40` are reserved for future lanes. Decoding rejects missing BTC lane, `0x02 | 0x80` together, `0x10` without `0x04`, wrong lengths, and invalid points.

**Encoding length:** `6 + ceil(8N/5) + 6 = 12 + ceil(8N/5)` chars for HRP `tacit`.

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

### B. `tacit2:` (Starfish V2) & `tacitp2:` (Pool v2) - Hex Formats

Both share Suite `1'` path/`v2Seed` with separate HMAC labels (`HD.md` §5, `KEYS.md` §4/§7) and define two disjoint hex shapes:

- **Address ID (`32B`, 71-72 chars):** `<prefix><64 hex>` = `SHA-256(domain ‖ fullAddress[0..1254])`. Unauthenticated lookup hash (no checksum); senders resolve and verify the Full Address before paying.
- **Full Address (`1,254B`, 2,515-2,516 chars):** payable wire format carrying the version byte, keys, and 4-byte checksum.
  - **Starfish V2 (`tacit2:`):** `version(1) ‖ ownerKey(32) ‖ scanKey(33, compressed secp256k1) ‖ mlKem768Ek(1,184) ‖ checksum(4)`. Domain for Address ID: `"tacit-v2-address-id"`.
    - `version = 0x01` (alpha: chain `1`, `ALPHA_LANDER = 0x0000000000000c9e1d42cbd694a1dd3715e22d83`): `checksum = SHA-256("tacit-v2-address" ‖ body[0..1250])[0..4]`.
    - `version = 0x02` (other deployments): `checksum = SHA-256("tacit-v2-address" ‖ chain_binding ‖ body[0..1250])[0..4]`, where `chain_binding = SHA-256("tacit-v2-chain" ‖ uint256(chainId) ‖ landerAddress)`.
  - **Pool v2 (`tacitp2:`):** `version(1 = 0x01) ‖ npk(32) ‖ scanKey(33) ‖ mlKem768Ek(1,184) ‖ checksum(4)`. Checksum: `SHA-256("tacit-pool-v2-address" ‖ body[0..1250])[0..4]`. Domain for Address ID: `"tacit-pool-v2-address-id"`.
- **Why hex:** the 1,184B ML-KEM key makes a Bech32m string ~2 KB, outside BIP-0350's <90-char error-detection design.

## 2. Name Resolution & ENSIP-9

- **Current text records** (`.wei` / `.gwei` / `.eth` through `confidential-names.js` and the v2 wallet):
  - `finance.tacit` → `tacit1…` unified string
  - `finance.tacit.box` → `<64 hex>:<128 hex>` deposit-box record
  - `tacit2` → `tacit2:<64 hex>` short Starfish address
- **ENSIP-9 / SLIP-0044 `74617` raw bytes (`addr(node, 74617)`):** compact on-chain encoding; byte shapes are disjoint:

| Raw length | First byte | Text form |
|---:|---|---|
| `32` | any | `tacit2:<64 hex>` Address ID (32B hash) |
| `1254` | `0x01` or `0x02` | `tacit2:<2508 hex>` Full Address (v1 checksum verified locally; v2 needs `chain_binding`) |
| `>= 68` (no hard cap; upstream is uncapped) | `0x00` | `tacit1…` Unified Full Address (Bech32m) |

- **SLIP-0173:** `tacit2:` / `tacitp2:` are hex, not Bech32/Bech32m. `tacit`/`tactt`/`tacrt` HRP proposal only.
- **Stealth meta-addresses (ERC-5564 / ERC-6538, scheme 1):** `st:eth:0x` + 132 hex = two compressed secp256k1 keys (`P_spend ‖ P_view`); scheme 3 (ERC-8441) is `0x` + 2500 hex (the app's recognition boundary is in `APP.md`).
- `bp…` / `tbp…` pool addresses use Bech32m with no 90-char cap (97B payload is 178 chars); `sp…` / `tsp…` silent-payment addresses follow BIP-352 (version word 0 = `q`, 66B payload; BIP-352 recommends a 1023-char limit; upstream regtest uses `sprt…`). `bc1q…` P2WPKH is BIP-0173 Bech32 (v0), not Bech32m.

## 3. BIP & Primitive Audit

| Primitive / standard | Where used | Mixups to avoid |
|---|---|---|
| BIP-340 `TaggedHash(tag,m) = SHA256(SHA256(tag) ‖ SHA256(tag) ‖ m)` | BIP-352 scan key only (`"BIP0352/ScanKey"`) | Not the same as `hsL`; Tacit does **not** use `BIP0352/SpendKey` (uses `k` directly as spend key), unlike standard BIP-352 wallet derivation |
| BIP-352 Silent Payments | `sp1q…`/`tsp1q…` address (`version 0` word `q`, 66B `scanPub ‖ spendPub`, 1023-char recommended limit); scan key tag above | `sprt…` regtest HRP is an upstream Tacit extension, not in BIP-352; BIP-352 outputs are P2TR one-time tweaked keys from sender ECDH, not a static BIP-86 address |
| BIP-173 Bech32 (const `1`) | `bc1q…` P2WPKH (`RIPEMD160(SHA256(pub))`, witness v0) | Actual upstream BTC P2WPKH address from `k`; not emitted inside `unifiedAddress`; not BIP-86 |
| BIP-341 Taproot | Upstream BTC wallet reuses `k` for P2TR outputs/script-path spends (`bitcoin-taproot-wallet.js`, `crossout-notes.js`) | No BIP-86 `m/86'/…` path; same `k` is reused across P2WPKH/Taproot/EVM/pool; BIP-340 synthetic nonces mandatory - full Ledger `<2.6.0` nonce/address-reuse edge in `KEYS.md` §8 (`[BIP-0340/0341]`, `[Ledger-2026]`) |
| BIP-350 Bech32m (const `0x2bc830a3`) | `tacit1…`, `bp1…`/`tbp1…`, `sp1q…` | Bech32m ≠ SegWit; `tacit1` leading `0x00` is Tacit payload version, not a witness version; BIP-350 checksum is designed for <90 chars, so long Bech32m strings should be treated as non-standard |
| BIP-173/350 90-char cap | `@scure/base` defaults to 90; pass `limit = false` and upstream is uncapped | Bech32m checksum is valid at any length, but error-detection properties are designed for ≤90 chars; v2 (`tacit2:`) uses hex because 1,254B is far beyond that design target; no arbitrary 512 cap |
| Tacit `prf(key, label ‖ parts) = HMAC-SHA256(key, label ‖ parts)` | All Starfish V2 sub-keys, pool seed (with `k`), deployment seed, spend randomness | Label is the HMAC message prefix, not a hash; `prf64` = `prf(…‖0) ‖ prf(…‖1)` |
| Tacit `hsL(tag, parts…) = BE(SHA256(tag‖parts‖0) ‖ SHA256(tag‖parts‖1)) mod L_BJJ` | BabyJub `a`, `n` pool keys | Concatenated two-block SHA-256, **not** BIP-340 tagged hash (does not prehash `tag`) |
| `Hs(parts) = keccak256(concat(parts)) mod n` | Pool secp256k1 `v`, `vInt` | Keccak-256, not SHA-256/SHA3-256 |
| Keccak-256 | EVM address suffix; pool `exitRoot` | Not SHA3-256 |
| SHA-256 domain hashes | V2 address checksum (`"tacit-v2-address"`), fingerprint (`"tacit-v2-address-id"`), `chain_binding` (`"tacit-v2-chain"`), PQ lane hash (`"tacit-evm-pool-kem-v1"`) | Keep domains distinct; v2 checksum v1 vs v2 differs by `chain_binding` |
| FIPS 203 ML-KEM-768 | V2 `d ‖ z = prf64(dSeed, "tacit-v2-kem")` (64B), `ek` 1,184B | `KeyGen_internal` is FIPS 203 |

**Key map/reuse/signing edge:** full derivation map, reuse matrix, rotation rules and Taproot/Ledger nonce edge are centralized in `KEYS.md` §6-§8 (no duplicate copy here).

## 4. Related Specs

- `HD.md` - BIP-39/BIP-32 derivation profile.
- `KEYS.md` - upstream key map, reuse/rotation and signing edges, pinned vectors.
- `CID.md` - CIDv1/multibase/CARv1/IPFS/keystore profile and interop.
- `APP.md` - standalone converter UI/Inspector/QR/PWA behavior.

This file defines address formats only.
