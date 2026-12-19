# TAC-KEYS: Tacit Upstream Key Map, Reuse Audit, and Vectors

```text
Spec:          TAC-KEYS
Title:         Upstream z0r0z/tacit Key Generation, Reuse Audit, and Pinned Vectors
Type:          Informational
Status:        Draft
Upstream Pin:  z0r0z/tacit @ 18df60f57215585ec21bdb00e00256c12668ec95 (Dec 2026)
Requires:      TAC-ADDR, TAC-HD, BIP-0340, BIP-0341, BIP-0352, FIPS-203
```

## Abstract

This specification documents how upstream `z0r0z/tacit` derives its two isolated 32-byte roots `(k, r)` and every v1, shielded-pool, chain-lane, Starfish V2, and Pool v2 sub-key from them. It also defines private-key representation boundaries, compares key backends, audits key reuse and signing edges, and pins canonical test vectors.

## Motivation

Upstream Tacit does not use BIP-39/BIP-32; it relies on EIP-191 signatures or WebAuthn PRF salts. Independent implementations (including the `TAC-HD` BIP-39 profile) require an exact map of every domain-separated label, curve constant, reuse boundary, and test vector so that derived addresses remain byte-identical and security assumptions stay explicit.

The key words "MUST", "MUST NOT", "REQUIRED", "SHOULD", "SHOULD NOT", and "MAY" in this document are to be interpreted as described in RFC 2119.

## Specification

The two roots `k` and `r` **MUST** remain cryptographically isolated: every `tacit1…` address publishes `secp256k1(k)`, so recovering `k` (e.g., via Shor's algorithm or nonce bias) MUST NOT reveal `r` or any Starfish V2 / Pool v2 PQ key.

### 1. Upstream Root Key `k` - `tacit1…` (32B)

- **EVM signature sign-in (`dapp/evm-wallet.js`, `dapp/identity-message.js`):**
  1. Sign `identityMessage({ netName })` with EIP-191 `personal_sign`.
  2. Verify 65-byte signature, low-`s`, and `ecrecover` matching the active account.
  3. `k = prfBytesToScalar(SHA-256(sig))` (`prfBytesToScalar` accepts `1 <= value < curve.n`; otherwise recursively hashes `raw ‖ "tacit-prf-recovery"` until valid).
- **Passkey WebAuthn PRF (`dapp/prf-wallet.js`):**
  - Salt 1: `SHA-256("tacit-prf-v1")` -> `prfBytesToScalar(raw32)` -> `k`.

### 2. Upstream Root Key `r` - `tacit2:` / Starfish V2 (32B)

- **EVM signature sign-in (`dapp/identity-message.js`, `dapp/evm-wallet.js`):**
  - Sign a **separate** `v2IdentityMessage({ netName })` (`purpose: tacit-v2-wallet-seed`).
  - `r = HMAC-SHA256(sig2, "tacit-v2-identity-root")` (65-byte low-`s` signature, `v ∈ {27, 28}`, signer verified). Smart-contract wallets / ERC-1271 and non-deterministic signers cannot reproduce `r`.
- **Passkey WebAuthn PRF (`dapp/prf-wallet.js`):**
  - Salt 2: `SHA-256("tacit-chain-root-v1")` -> raw 32B PRF output is `r` (not scalar-normalized). Enabled only when the authenticator backup-state bit (`flags & 0x10`) is set.

### 3. Sub-Keys Derived from `k`

Let `N = secp256k1.n` and `TaggedHash(tag, m) = SHA256(SHA256(utf8(tag)) ‖ SHA256(utf8(tag)) ‖ m)` (BIP-0340/0352).

| Key / Lane | Primitive | Derivation |
|---|---|---|
| BTC spend key | secp256k1 | `btcSpendPub = compress(k)` |
| BTC scan key (BIP-352) | secp256k1 | `scanPriv = BE(TaggedHash("BIP0352/ScanKey", k)) mod N` (reject 0) -> `compress(scanPriv)` |
| EVM confidential identity | secp256k1 | `pubHex = compress(k)`; note `secret = keccak256(k ‖ "tacit-evm-cnote-secret-v1")`, `owner = keccak256(secret ‖ "tacit-native-owner-v1")`; per-note keys via `SHA256(k ‖ "tacit-evm-cnote-v1" ‖ assetId ‖ index)` (0/1 = secret/blinding) |
| EVM derived account `0x…` | sha256 + secp + keccak | `evmPriv = toValidScalar(SHA256("tacit-evm-account-v1" ‖ utf8(network) ‖ k))`; address = `keccak256(uncompressed(evmPriv·G)[1..])[-20..]` (per network; distinct from confidential identity) |
| BTC P2WPKH `bc1q…` | Bech32 v0 (BIP-0173) | `bc1` + segwit v0 `ripemd160(sha256(spendPub))` |
| BTC silent payment `sp1q…` | Bech32m (BIP-0350/0352) | version word `0` + `scanPub(33) ‖ spendPub(33)`, uncapped (1023-char recommended limit) |
| Pool seed | HMAC-SHA256 | `poolSeed = HMAC-SHA256(k, "tacit-btc-pool-seed-v1")` |

**Shielded Pool Wallet (`bp1…` / `tbp1…`, 97B; `dapp/btc-shielded-pool.js`, `dapp/btc-pool-zk.js`):**
Let `net = utf8("mainnet")`, `Hs(parts) = keccak256(concat(parts)) mod N` (reject 0), and `hsL(tag, parts…) = (SHA256(tag‖parts‖0x00) ‖ SHA256(tag‖parts‖0x01))_BE mod L_BJJ` (reject 0).

| Key | Derivation |
|---|---|
| `v` external view scalar | `Hs("tacit-btc-pool-wallet-view-v1" ‖ net ‖ poolSeed)` |
| `vInt` internal view scalar | `Hs("tacit-btc-pool-wallet-view-internal-v1" ‖ net ‖ poolSeed)` |
| `exitRoot` | `keccak256("tacit-btc-pool-wallet-exit-v1" ‖ net ‖ poolSeed)` |
| `a` BabyJub spend scalar | `hsL("tacit-btc-pool-zk-wallet-spend-v1", "mainnet", poolSeed)` |
| `n` BabyJub nullifier scalar | `hsL("tacit-btc-pool-zk-wallet-nk-v1", "mainnet", poolSeed)` |
| `V` (33B) | `compress(v · G_secp)` |
| `A`, `N` (32B each) | `packPoint(mulB8(a))`, `packPoint(mulB8(n))` |
| Address | Bech32m HRP `bp` (mainnet) / `tbp` (signet), payload `V ‖ A ‖ N` (97B) |

BabyJub constants:
- `P_FR = 21888242871839275222246405745257275088548364400416034343698204186575808495617`
- `ORDER = 21888242871839275222246405745257275088614511777268538073601725287587578984328`, `L_BJJ = ORDER / 8`
- `A_TE = 168700`, `D_TE = 168696`
- `BASE8 = (5299619240641551281634865583518297030282874472190772894086521144482721001553, 16950150798460657717958625567821834550301663161624707787222815936182638968203)`
- `packPoint` = 32B little-endian `y` with `x`-sign (`x > (P_FR - 1) / 2`) in MSB of byte 31.

**Unified `tacit1…` (`dapp/tacit-unified.js`):** Flag bits and byte lengths are canonical in `TAC-ADDR` §1 (`0x85` standard 165B / 276 chars; `0x03` legacy V0 101B; `0x81` short 68B; `0x07` explicit 198B; optional `0x08` chainHash and `0x10` pqHash). No upstream Address ID exists for v1.

**Additional lanes:**
- **EVM pool PQ keys (lane `0x10`):** derived from `r` (not `k`/`v2Seed`), `h(tag, x) = HMAC-SHA256(r, tag ‖ x)`: ML-KEM-768 seed `h("tacit-evm-pool-kem-v1", 0) ‖ h(..., 1)` (`ek` 1,184B, `dk`); `self = h("tacit-evm-pool-self-v1")`, `ent = h("tacit-evm-pool-kem-rand-v1")`, `eph = h("tacit-evm-pool-eph-pq-v1")`, `box = h("tacit-evm-pool-receive-key-pq-v1")`, `tornado = h("tacit-wei-tornado-v1")`; `pqHash = SHA256("tacit-evm-pool-kem-v1" ‖ ek)` (requires pool lane `0x04`).
- **Tacit chain lane (`0x08`):** legacy `chainSeed(k) = HMAC-SHA256(k, "tacit-chain-seed-v1")`; PQ ID `rootSeed(r) = HMAC-SHA256(r, "tacit-chain-seed-v2")`; chain wallet subkeys from `seed`: BabyJub `a = hsL("tacit-btc-pool-zk-wallet-spend-v1", "mainnet", seed)`, `n = hsL("tacit-btc-pool-zk-wallet-nk-v1", "mainnet", seed)` -> affine `A = B8·a`, `N = B8·n`; memo `scan = scalarOf("tacit-chain-memo-scan-v1", seed)`, `ML-KEM-768(sha256("tacit-chain-memo-kem-v1" ‖ seed ‖ 0/1))` -> `kemPub(1,184B)`; lane `hash = SHA256("tacit-chain-address-v1" ‖ A.x ‖ A.y ‖ N.x ‖ N.y ‖ scanPub ‖ kemPub)`.

### 4. Sub-Keys Derived from `r`

Let `prf(key, label ‖ x) = HMAC-SHA256(key, label ‖ x)` and `prf64(key, label) = prf(key, label ‖ 0x00) ‖ prf(key, label ‖ 0x01)` (64B).

**Starfish V2 (`tacit2:`; `contracts/starfish/wallet/src/keys.rs`, `boxes.rs`):**
1. `v2Seed = prf(r, "tacit-v2-seed")` (`keys::seed_from_root(r)`). Shared with Pool v2 under separate HMAC labels (`TAC-HD` §2/§4).
2. Deployment seed `dSeed`:
   - Alpha (`version = 0x01`, chain `1`, `ALPHA_LANDER = 0x0000000000000c9e1d42cbd694a1dd3715e22d83`): `dSeed = v2Seed`.
   - Other deployment (`version = 0x02`): `dSeed = prf(v2Seed, "tacit-v2-deployment-seed" ‖ chain_binding)`.
3. Sub-keys from `dSeed` (except `boxRoot`):

| Key | Primitive | Derivation |
|---|---|---|
| Spend secret | 8 KoalaBear felts | `prf64(dSeed, "tacit-v2-spend-key")`, each 8B BE mod `2130706433` |
| Bind key | 8 KoalaBear felts | `prf64(dSeed, "tacit-v2-bind-key")`, same packing |
| Nullifier key `nk` | Poseidon2 hash | `nullifier_key(spendSecret)` |
| Owner key | Poseidon2 compress | `owner_of(bindKey, spendSecret)` = `compress(bind_hash(bind), nk)` (32B in address) |
| Scan key | secp256k1 | `BE(prf64(dSeed, "tacit-v2-scan")) mod (N - 1) + 1` -> 33B compressed pubkey |
| ML-KEM-768 keypair | FIPS 203 | `KeyGen_internal(d ‖ z)` with 64B `d ‖ z = prf64(dSeed, "tacit-v2-kem")`; `ek` 1,184B |
| Spend randomness | 32B | `prf(dSeed, "tacit-v2-spend-rand")` |
| Boxes root | HMAC-SHA256 | **`prf(v2Seed, "tacit-v2-box")` - wallet seed on every deployment, not `dSeed`** |
| Box `i` owner | secp256k1 (EVM) | `BE(prf64(boxRoot, "tacit-v2-box-owner" ‖ u32be(i))) mod (N - 1) + 1`; EVM address is keccak256 of uncompressed pubkey |

**Pool v2 (`tacitp2:`; `dapp/pool-v2/keys.js`, `memo.js`, `model.js`):**
Shares Suite `1'` path and `v2Seed` with Starfish V2, isolated by `tacit-pool-v2-*` labels:
- `nk = prf64(v2Seed, "tacit-pool-v2-nk") mod r_field`
- `npk = h2(NPK; nk, 0)` (Poseidon2 BLS12-381)
- `scanPriv = prf64(v2Seed, "tacit-pool-v2-scan") mod (n - 1) + 1`
- `ML-KEM-768(prf64(v2Seed, "tacit-pool-v2-kem"))` -> `ek` (1,184B)
- `spend = prf(v2Seed, "tacit-pool-v2-spend-rand")`
- `depositRoot = prf(v2Seed, "tacit-pool-v2-deposit")`
- `depositAt = prf(depositRoot, "tacit-pool-v2-deposit-at" ‖ chainId(32B) ‖ pool(20B))`
- `depositRho(k) = prf64(depositAt, "tacit-pool-v2-deposit-rho" ‖ u32be(k)) mod r_field`, `inner = innerOf(npk, depositRho)`
- `cache = prf(v2Seed, "tacit-pool-v2-cache" ‖ chainId(32B) ‖ pool(20B))`
- Address encoding (`version 0x01`, checksum `"tacit-pool-v2-address"`, Address ID `"tacit-pool-v2-address-id"`): `TAC-ADDR` §2.

### 5. Private key representation formats

Private keys are never CID/multibase/IPFS/QR payloads. Content addressing applies strictly to public addresses and domain-separated public preimages; encoding a private key into a CID or QR turns a bearer secret into a network lookup item and MUST NOT be permitted.

| Key | Canonical display | Other representations (research) | Notes |
|---|---|---|---|
| Tacit v1 `k` | 64-char lowercase hex | decimal; Bitcoin WIF (compressed, mainnet) | `k` is a secp256k1 scalar. WIF is a Bitcoin-only encoding, not a Tacit wallet format. |
| Derived EVM account private key | 64-char lowercase hex | `0x` + 64 hex; decimal | Standard EVM raw private-key form. No WIF. |
| `scanPriv` (v1/v2) | 64-char lowercase hex | decimal; Bitcoin WIF (compressed, mainnet) for secp256k1 scan keys | Same scalar-form caveat as `k`. |
| Box owner private key (v2) | 64-char lowercase hex | `0x` + 64 hex; decimal | EVM-style secp256k1 key; no WIF. |
| Pool `v` / `vInt` | 64-char hex | decimal | secp256k1 field scalars; no WIF. |
| BabyJub `a` / `n` | 32-byte packed hex (`A`/`N` are public points) | decimal field element for raw scalars | BabyJub is not secp256k1; WIF does not apply. |
| KoalaBear felts (spendSecret/bindKey) | space-separated decimal list | raw hex byte view | Field elements, not importable wallet strings. |
| v1/v2 seeds, roots, `nk`, spend randomness, exit/box/deposit roots | raw hex | decimal for 32-byte values | Opaque bearer secrets; no WIF/address encoding. |
| ML-KEM-768 `d‖z` seed / `ek` | hex bytes | - | `d‖z` is secret; `ek` is public. No CID/QR for the secret seed. |

Only public addresses, CIDs, and stealth meta-addresses are eligible for QR or CID transport; private keys MUST NOT be CID- or QR-encoded.

## Rationale

| Property | Passkey PRF (`prf-wallet.js`) | EVM signature (`evm-wallet.js`) | BIP-39 seed (`TAC-HD`) |
|---|---|---|---|
| Root source | Salts `SHA-256("tacit-prf-v1")` -> `k`; `SHA-256("tacit-chain-root-v1")` -> raw `r` | Two EIP-191 `personal_sign` messages: `k = prfBytesToScalar(SHA-256(sig))`; `r = HMAC-SHA256(sig2, "tacit-v2-identity-root")` | BIP-39 mnemonic (+ passphrase) -> hardened `m/44'/74617'/account'/suite'/index'` |
| Determinism | Requires WebAuthn PRF stability per credential/salt | Requires RFC 6979 deterministic EOA signing, low-`s`, matching `ecrecover` | Deterministic from mnemonic + passphrase; device-independent |
| Backup / recovery | Durable only with synced passkey (`flags & 0x10`) | Requires same EOA key and deterministic signer | Mnemonic (+ passphrase) restores all accounts/suites offline |
| Hardware / offline | Platform authenticator or security key; no raw export | Wallet extension prompt; rarely offline | Hardware wallets, air-gapped signers, software |
| `k` -> `r` isolation | Two distinct PRF salts | Two distinct messages/HMAC | Hardened sibling paths |
| Network binding | Fixed salts (`net` bound in pool keys) | `netName` in signed messages | No path network segment (`account'`/`chain_binding` isolate) |
| Key rotation | New credential/salt | New EOA/message | Explicit `account'` / `index'` |
| Cross-method identity | Distinct from EVM/BIP-39 | Distinct from passkey/BIP-39 | Distinct unless roots explicitly imported |

## Security Considerations

### Key Reuse and Rotation Audit

- **v1 key reuse (`k`):** One secp256k1 scalar `k` is intentionally reused across BTC spend (`compress(k)`), BIP-352 scan (`TaggedHash("BIP0352/ScanKey", k)`), EVM confidential identity (`0x80`), and `poolSeed` (`bp1…`), as well as upstream BTC P2WPKH (`bc1q…`) and BIP-341 Taproot (`bitcoin-taproot-wallet.js`, `crossout-notes.js`). Leaking `k` compromises **all** v1 lanes and pool keys derived from `k`, but does not compromise isolated v2 root `r`.
- **BIP-352 deviation:** Standard BIP-352 derives spend keys via `TaggedHash("BIP0352/SpendKey", seed)` at `m/352'`; Tacit uses `k` directly as spend key.
- **v2 reuse (`v2Seed` / `dSeed`):** Losing `v2Seed` compromises Starfish V2 and Pool v2 keys derived from it. `scanPriv` recovery does not reveal `dSeed`/spend/KEM keys (HMAC isolation). `boxRoot` is shared across deployments by design.
- **Rotation:** Addresses are immutable. Rotate by moving funds/notes to a fresh `account'`/`index'` (or new mnemonic).
- **Cross-backend checklist:** Never derive `r` from `k`; never reuse Tacit `k` at BTC/ETH paths; treat roots, PRF outputs, signatures, mnemonics, passphrases, and seeds as bearer secrets; JS/DOM zeroization is best-effort only.

### Signing, Taproot, and Ledger `< 2.6.0` Nonce Disclosure

- **Disclosure (Dec 11, 2026):** Ledger Bitcoin app `< 2.6.0` generated BIP-340 Schnorr nonces from biased raw randomness rather than synthetic keyed nonces. Roughly 50-55 signatures from a reused Taproot (`bc1p…`) key enable Hidden Number Problem / lattice recovery of the private key. Fixed in Bitcoin app 2.6.0 (Nov 12, 2026).
- **Tacit amplification:** Recovering a Taproot key equal to `k` compromises every v1 lane (BTC, EVM confidential/account, shielded pool, legacy chain lane). Isolated v2 root `r` remains unaffected.
- **Required mitigations:**
  1. Always use BIP-340 synthetic nonces for Schnorr and deterministic RFC 6979 for ECDSA; verify signatures after signing.
  2. Rotate keys/addresses regularly; avoid signing dozens of inputs with a single reused Taproot/Tacit v1 key.
  3. Do not reuse `k` at `m/86'/…` or across unrelated protocols (avoid cross-protocol ECDSA/Schnorr nonce reuse).
  4. Keep hardware wallet firmware/apps current; treat all v1 lanes as compromised if `k` exposure is suspected.

## Test Vectors

From upstream `tests/tacit-address-pool.mjs` for `k = 0x07…07` (`new Uint8Array(32).fill(7)`):

```text
V0       = tacit1qqps9xyupdmvk43ew87un0hnrmqxcdtq7vjf6mhfuhvrc4mz2ktwqhm0qdk5lnmv6yyy73yd0mccau2em5n66y5a0pyh3xfuhzwmf8g39kctxq5cns9hdj6k89clmjd77v0vqmp4vrejf8twa8jas0zhvf2edczlduk6e0c7
BP       = bp1qf5rdn2trtk94rqya5637yeqyvp5qllkeztth8dfesrc5x9tvqluqlahm5yyv7km9tq9s9spmdqqukkw46zudgxu7aawem8fyey0kseqh6xr40k26x7ew8zqujenn45kk2kh47aqzxxj3pp8q2rukjss02vszf7eaa
UNIFIED  = tacit1qzzs9xyupdmvk43ew87un0hnrmqxcdtq7vjf6mhfuhvrc4mz2ktwqhm0qdk5lnmv6yyy73yd0mccau2em5n66y5a0pyh3xfuhzwmf8g39kctxqngxmx5kxhvt2xqfmf4rufjqgcrgplldjykhww6nnq83gv2kcplcplm0hgggeadk2kqtqtqrk6qpedvat59c6sdeam6ankwjfjgldpjp05v82lv45dajuwype9n88tfdv4d0ta6qyvd9zzzwq58ed9pq75emyyf75
EXPLICIT = tacit1qqrs9xyupdmvk43ew87un0hnrmqxcdtq7vjf6mhfuhvrc4mz2ktwqhm0qdk5lnmv6yyy73yd0mccau2em5n66y5a0pyh3xfuhzwmf8g39kctxq5cns9hdj6k89clmjd77v0vqmp4vrejf8twa8jas0zhvf2edczldupxsdkdfvdwck5vqnkn28cnyq3sxsrl7myfdwua48xq0zsc4dsrlsrlklwss3n6mv4vqkqkq8d5qrj6e6hgt34qmnmh4m8vayny376ryzlgcw47etgmm9cugrjtxwwkj6e267hm5qgc62yyyupg0j62zpafjgjz2hf
sp1q     = sp1qqdk5lnmv6yyy73yd0mccau2em5n66y5a0pyh3xfuhzwmf8g39kctxq5cns9hdj6k89clmjd77v0vqmp4vrejf8twa8jas0zhvf2edczldu3e6xta
bc1q     = bc1q50rtrmj2f8vl9tem8qpfw36ylw5jg9j29e5za5
EVM 0x   = 0x4a62316623ad457f02cdc5d997ded67a383ec569
```

Starfish V2 alpha vector for `v2Seed = 0x07…07` (post-`seed_from_root` 32B seed, from `contracts/starfish/wallet/src/tests.rs`):
- Address ID: `tacit2:603e6363623c602a9e82c9890ce4b162799a873fab2269c97caae4195971ad31`
- `ownerKey`: `194867931f917c48650abf5d163aa3a32bbf25c35d4e416d34f114d35c1202aa`
- `scanPub`: `0349aeef329bbc7c14fdc0196e7bd03e5cc7091ad57e667b7e551a41e033e0f7e0`
- `spendSecret` felts: `114972297 679666205 2062615749 445999138 541355406 880564598 908948928 1737438543`
- `bindKey` felts: `1735529567 73867338 2110205090 931777025 565864425 1108492355 1272220913 1815691032`

## References

- Canonical citations (BIP/SLIP/FIPS/EIP/ENSIP/ERC, upstream paths, Ledger advisory): `ADDR.md` (`TAC-ADDR` References).
- Upstream `contracts/starfish/wallet/src/keys.rs` rustdoc is authoritative for v2 labels and deployment/box-root exceptions.
- Sibling specifications: `HD.md` (`TAC-HD`), `CID.md` (`TAC-CID`), `V3.md` (`TAC-V3`).
