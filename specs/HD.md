# TAC-HD: Tacit BIP-39 / BIP-32 Key Derivation Profile

```text
Spec:          TAC-HD
Title:         Tacit BIP-39 / BIP-32 / SLIP-0044 (74617) Key Derivation
Type:          Standards Track
Status:        Draft (pre-standardization)
Coin Type:     74617 (SLIP-0044, TAC / Tacit - satoshilabs/slips#2111)
Upstream Pin:  z0r0z/tacit @ 18df60f57215585ec21bdb00e00256c12668ec95 (Dec 2026)
Requires:      BIP-0032, BIP-0039, BIP-0043, BIP-0173, BIP-0340, BIP-0341, BIP-0350, BIP-0352, SLIP-0044, FIPS-203, TAC-ADDR, TAC-KEYS
```

## Abstract

This specification defines a deterministic, all-hardened BIP-39 / BIP-32 hierarchical derivation profile under SLIP-0044 coin type `74617'` that outputs the exact 32-byte root pair `(k, r)` expected by upstream `z0r0z/tacit`. All downstream v1 (`tacit1…`), shielded-pool (`bp1…`), Starfish V2 (`tacit2:`), and Pool v2 (`tacitp2:`) key and address derivations are reused verbatim with no contract, circuit, or wire-format changes.

## Motivation

Upstream `z0r0z/tacit` defines two deterministic root-acquisition backends (`TAC-KEYS` §1-§2):

1. **WebAuthn Passkey PRF** (`dapp/prf-wallet.js`): derives `k = prfBytesToScalar(SHA-256("tacit-prf-v1"))` and raw `r = SHA-256("tacit-chain-root-v1")` (gated by the authenticator backup bit `flags & 0x10`).
2. **EIP-191 deterministic EVM signatures** (`dapp/evm-wallet.js`, `dapp/identity-message.js`): signs `identityMessage` for `k = prfBytesToScalar(SHA-256(sig))`, and signs a separate `v2IdentityMessage` (`purpose: tacit-v2-wallet-seed`) for `r = HMAC-SHA256(sig2, "tacit-v2-identity-root")` (requiring RFC 6979 low-`s` determinism).

Both backends tie recovery to a synced passkey provider or a specific EOA signer. Hardware wallets, air-gapped recovery, and cross-vendor backups require a portable BIP-39 mnemonic profile that drops into the exact same `(k, r)` seam while preserving strict cryptographic isolation between classical `v1` and post-quantum `v2` keys.

The key words "MUST", "MUST NOT", "REQUIRED", "SHOULD", "SHOULD NOT", and "MAY" in this document are to be interpreted as described in RFC 2119.

## Specification

### 1. Master Seed, Upstream Root Seam, and Hardened Path

**Upstream copy/reuse boundary:** `TAC-HD` replaces *only* root acquisition (passkey PRF or EIP-191 signature) with BIP-39/BIP-32 hardened derivation to produce `(k, r)`:

| Upstream input | Passkey PRF (`dapp/prf-wallet.js`) | EIP-191 Sig (`dapp/evm-wallet.js`) | `TAC-HD` replacement |
|---|---|---|---|
| `k` (32B v1 scalar) | Salt 1 `"tacit-prf-v1"` -> `prfBytesToScalar` | `identityMessage` -> `prfBytesToScalar(SHA-256(sig))` | `m/44'/74617'/account'/0'/index'` (valid secp256k1 scalar) |
| `r` (32B v2 root) | Salt 2 `"tacit-chain-root-v1"` -> raw 32B | `v2IdentityMessage` -> `HMAC-SHA256(sig2, "tacit-v2-identity-root")` | `m/44'/74617'/account'/1'/index'` (raw 32B child key) |

Every downstream function in upstream `z0r0z/tacit` (`dapp/tacit-unified.js`, `dapp/btc-shielded-pool.js`, `dapp/btc-pool-zk.js`, `dapp/evm-account.js`, `dapp/evm-pool-pq.js`, `dapp/tacit-chain-lane.js`, `contracts/starfish/wallet/src/keys.rs`, `boxes.rs`, and `dapp/pool-v2/keys.js`) is reused unchanged.

1. **BIP-39 seed:** Validate mnemonic wordlist and checksum (`ENT/32` checksum bits for 128-256-bit entropy). Normalize mnemonic whitespace to single spaces, NFKD-normalize mnemonic and passphrase, then compute:
   ```text
   S = PBKDF2-HMAC-SHA512(NFKD(mnemonic), utf8("mnemonic" ‖ NFKD(passphrase)), 2048, 64)
   ```
2. **BIP-32 master key:** Compute `I = HMAC-SHA512(key = "Bitcoin seed", data = S)`. Parse `I_L` as master private key (reject if `I_L = 0` or `I_L >= n_secp256k1`) and `I_R` as chain code. Hardened child derivation uses `HMAC-SHA512(c_par, 0x00 ‖ ser256(k_par) ‖ ser32(i + 2^31))`. Non-hardened derivation MUST NOT be used.
3. **Derivation path:**

```text
m / 44' / 74617' / account' / suite' / index'
```

| Level | Role | Meaning |
|---|---|---|
| `44'` | purpose | Purpose constant `44'` borrowed from BIP-0043/0044 (Tacit profile, not strict BIP-0044) |
| `74617'` | coin type | TAC / Tacit registered in SLIP-0044 |
| `account'` | account | Account / identity separation (`0'` = first; `0..2147483647`) |
| `suite'` | suite slot | Key suite: `0'` = Tacit v1 classical, `1'` = Starfish V2 PQ + Pool v2, `2'+` reserved |
| `index'` | index | Key index within an account + suite (`0..2147483647`) |

**BIP-0044 vs SLIP-0044:** BIP-0044 defines `m/44'/coin_type'/account'/change/address_index` with non-hardened `change` and `address_index`; SLIP-0044 registers only the `coin_type` number (`74617`). Because this profile hardens every level and repurposes the change slot as `suite'`, it is a **Tacit-specific HD profile**, not BIP-0044-compliant. Standard BIP-0044 parsers MUST NOT assume non-hardened derivation.

**Hardening requirement:** Every level MUST be hardened:
- Post-quantum schemes (ML-KEM-768, KoalaBear, BabyJub) do not support algebraic non-hardened child derivation.
- Hardened HMAC-SHA512 one-way steps isolate suites so publishing `secp256k1(k)` on `0'` does not expose the parent or sibling `1'`.

**Path isolation requirement:** Implementations MUST NOT reuse BTC (`44'/0'`, `84'/0'`, `49'/0'`, `352'/0'`) or ETH (`44'/60'`) paths. Generic BTC wallets treat TAC note UTXOs as spendable sats and burn them, and cross-path reuse links unrelated assets to private Tacit keys.

**Mnemonic entropy and post-quantum security:** BIP-39 English entropy is 12 words = 128 bits, 15 = 160, 18 = 192, 21 = 224, and 24 = 256. No entropy is lost in derivation: `PBKDF2-HMAC-SHA512` outputs 512 bits and BIP-32 hardened `HMAC-SHA512` preserves the full 256 bits from a 24-word mnemonic. The claim "12 words = 24 words" holds only for classical secp256k1 (Pollard's rho ~128-bit cap). For post-quantum Tacit v2 (`ML-KEM-768`) and Grover search (12 -> ~64b, 18 -> ~96b, 24 -> ~128b), implementations SHOULD recommend **24 words (256-bit)**; 18 words (192-bit) is the minimum aligning with ML-KEM-768's security target.

### 2. Key-Suite Registry

| Suite | Purpose | Output root | Boundary |
|---|---|---|---|
| `0'` | Tacit v1 (`tacit1…`, `bp1…`, `sp1q…`, `bc1q…`, `0x…`) | `k` (32B secp256k1 scalar) | Classical; pubkey published in `tacit1…` |
| `1'` | Starfish V2 PQ (`tacit2:`) **and** Pool v2 (`tacitp2:`) | `r` -> `v2Seed = prf(r, "tacit-v2-seed")` | PQ; isolated by hardened HMAC-SHA512; families separated by HMAC labels |
| `2'` | Reserved future PQ signatures | `ξ` (32B) | e.g. FIPS 204 ML-DSA / FIPS 205 SLH-DSA |

**Suite `1'` shared-root design:** Starfish V2 and Pool v2 intentionally share `m/44'/74617'/account'/1'/index'` and `v2Seed = prf(r, "tacit-v2-seed")` (matching upstream `contracts/starfish/wallet/src/keys.rs` and `dapp/pool-v2/keys.js`). Isolation relies on domain-separated HMAC labels (`tacit-v2-*` vs `tacit-pool-v2-*`; `TAC-KEYS` §4). Pool v2 is NOT placed in `suite 2'` because a distinct suite would break restoring both v2 families from one account/index. Use a fresh `account'` or mnemonic/passphrase for independent identities.

### 3. Suite `0'` - Tacit v1 (`k = m/44'/74617'/account'/0'/index'`)

`k` is the 32-byte private key at that path (`1 <= k < n_secp256k1`). Exact upstream derivation rules (`dapp/tacit-unified.js`, `dapp/btc-shielded-pool.js`, `dapp/btc-pool-zk.js`, `dapp/evm-account.js`):

- **BTC spend pub:** `btcSpendPub = compress(k)` (33B).
- **BTC scan key (BIP-0352):** with BIP-0340 `TaggedHash(tag, m) = SHA256(SHA256(utf8(tag)) ‖ SHA256(utf8(tag)) ‖ m)`, `btcScanPriv = BE(TaggedHash("BIP0352/ScanKey", k)) mod n` (reject `0`); `btcScanPub = compress(btcScanPriv)`.
- **EVM confidential identity:** `pubHex = compress(k)` (flag `0x80` = EVM-is-spend); `cnoteSecret = keccak256(k ‖ "tacit-evm-cnote-secret-v1")`, `owner = keccak256(cnoteSecret ‖ "tacit-native-owner-v1")`.
- **EVM derived account (`0x…`):** `evmPriv = toValidScalar(SHA256("tacit-evm-account-v1" ‖ utf8(network) ‖ k))` (`toValidScalar`: mod `n`; if zero, `SHA256(bytes ‖ 0x01) mod n || 1`); address = `keccak256(uncompressed(evmPriv·G)[1..65])[12..32]` (Keccak-256, not SHA3-256). Distinct key from the confidential identity.
- **BTC P2WPKH (`bc1q…`):** Bech32 (BIP-0173, const `1`) `"bc"`, `[0, ...toWords(RIPEMD160(SHA256(btcSpendPub)))]`. Upstream also reuses `k` for BTC P2TR Taproot outputs/script-path spends (BIP-0341; no BIP-0086 path).
- **BTC silent payment (`sp1q…`):** Bech32m (BIP-0350) HRP `"sp"` (testnets `"tsp"`; upstream regtest extension `"sprt"`), data words `[0, ...toWords(btcScanPub ‖ btcSpendPub)]` (version word 0 = `q`, 1023-char recommended limit). Tacit uses `k` directly as spend key (no `BIP0352/SpendKey` / `m/352'` path).

**Shielded Pool (`bp1…`, 97B):**
- `poolSeed = HMAC-SHA256(k, "tacit-btc-pool-seed-v1")` (32B), `net = utf8("mainnet")`.
- `v = BE(keccak256("tacit-btc-pool-wallet-view-v1" ‖ net ‖ poolSeed)) mod n` (reject 0) -> `V = compress(v·G)` (33B).
- `vInt = BE(keccak256("tacit-btc-pool-wallet-view-internal-v1" ‖ net ‖ poolSeed)) mod n` (reject 0).
- `exitRoot = keccak256("tacit-btc-pool-wallet-exit-v1" ‖ net ‖ poolSeed)` (32B).
- `a = hsL("tacit-btc-pool-zk-wallet-spend-v1", "mainnet", poolSeed)`, `n = hsL("tacit-btc-pool-zk-wallet-nk-v1", "mainnet", poolSeed)` on BabyJub, where `hsL(tag, ...parts) = BE(SHA256(tag‖parts‖0x00) ‖ SHA256(tag‖parts‖0x01)) mod L_BJJ` (reject 0).
- `A = packPoint(mulB8(a))`, `N = packPoint(mulB8(n))` (32B each); `poolKeys = V(33) ‖ A(32) ‖ N(32)`.
- Encode with Bech32m `"bp"` (mainnet) / `"tbp"` (signet), uncapped.

**Unified `tacit1…`:** Payload `[0x00][flags][lanes]`; standard `flags = 0x85` (165B -> 276 chars): `[0x00, 0x85] ‖ btcSpendPub(33) ‖ btcScanPub(33) ‖ poolKeys(97)`. Encode with Bech32m `"tacit"`, uncapped (`TAC-ADDR` §1). Additional upstream lanes `0x08` (chain) and `0x10` (EVM pool PQ, derived from `r`) are detailed in `TAC-KEYS` §3.

### 4. Suite `1'` - Starfish V2 and Pool v2 (`r = m/44'/74617'/account'/1'/index'`)

Let `r` be the 32-byte hardened root at that path, `prf(key, label ‖ x…) = HMAC-SHA256(key, label ‖ x…)`, `prf64(key, label) = prf(key, label ‖ 0x00) ‖ prf(key, label ‖ 0x01)` (64B), and `KOALABEAR = 2130706433` (`0x7f000001`).

- `v2Seed = prf(r, "tacit-v2-seed")` (shared by Starfish V2 `tacit-v2-*` and Pool v2 `tacit-pool-v2-*`; `TAC-KEYS` §4).
- Deployment seed `dSeed` (`contracts/starfish/wallet/src/keys.rs`):
  - Alpha (`version = 0x01`, chain `1`, `ALPHA_LANDER`): `dSeed = v2Seed`.
  - Other deployment (`version = 0x02`): `dSeed = prf(v2Seed, "tacit-v2-deployment-seed" ‖ chain_binding)`, where `chain_binding = SHA-256("tacit-v2-chain" ‖ uint256(chainId) ‖ landerAddress)`.

**Sub-keys from `dSeed`:**
- `spendSecret`: 8 KoalaBear felts, each 8B BE of `prf64(dSeed, "tacit-v2-spend-key")` mod `KOALABEAR`.
- `bindKey`: 8 KoalaBear felts from `prf64(dSeed, "tacit-v2-bind-key")`.
- `nk = nullifier_key(spendSecret)`, `ownerKey = owner_of(bindKey, spendSecret) = compress(bind_hash(bindKey), nk)` (32B; Poseidon2 algebra).
- `scanPriv = BE(prf64(dSeed, "tacit-v2-scan")) mod (n_secp256k1 - 1) + 1` -> `scanPub` (33B compressed).
- **ML-KEM-768 (FIPS-203):** `(ek, dk) = ML-KEM-768.KeyGen_internal(d, z)` where `d ‖ z = prf64(dSeed, "tacit-v2-kem")` (64B).
- `spendRand = prf(dSeed, "tacit-v2-spend-rand")` (32B).

**Deployment-independent boxes root (`boxes.rs`):**
- `boxRoot = prf(v2Seed, "tacit-v2-box")` (32B) derives from `v2Seed` on **every** deployment, not `dSeed`.
- Box `i` (`u32` big-endian) owner key: `boxPriv[i] = BE(prf64(boxRoot, "tacit-v2-box-owner" ‖ u32be(i))) mod (n_secp256k1 - 1) + 1`; EVM `0x…` = `keccak256(uncompressed(boxPriv[i]·G)[1..65])[-20..]`.

**Addresses:** Canonical wire formats (`tacit2:` / `tacitp2:` 1,254B Full Address and 32B Address ID) are defined in `TAC-ADDR` §2. Pool v2 Poseidon2 BLS12-381 sub-keys are specified in `TAC-KEYS` §4. Pinned Starfish V2 alpha vectors (`v2Seed = [0x07; 32]`) live in `TAC-KEYS` Test Vectors.

## Rationale

| Chain / class | Typical path | Hardened levels | Change / index use | Watch-only export |
|---|---|---|---|---|
| **Bitcoin (BIP-44/49/84/86)** | `m/44'/0'/a'/c/i`, `m/49'/0'/a'/c/i`, `m/84'/0'/a'/c/i`, `m/86'/0'/a'/c/i` | purpose, coin, account | `c = 0` external, `c = 1` change; gap-limit scan | Account xpub |
| **Ethereum / EVM** | `m/44'/60'/a'/0/i` | purpose, coin, account | change fixed `0`; index enumerates accounts | Public address list / xpub |
| **Cosmos app chains** | `m/44'/118'/a'/0/i` | purpose, coin, account | change `0`; index enumerates accounts | Public keys / address list |
| **Solana / Ed25519** | `m/44'/501'/a'/0'` | all hardened (SLIP-0010) | no change chain | Public keys |
| **Zcash Sapling (ZIP-0032)** | `m/32'/133'/a'` | all hardened | account-based | UFVK |
| **Monero** | `m/44'/128'/…` | hardened accounts | account/subaddress indices | Static view + spend pub |
| **Post-quantum (FIPS-203/204/205)** | hardened seed / domain-separated PRF | hardened only | index selects keypair | Static scan/view + PQ pub |
| **Tacit (`74617`) - TAC-HD** | `m/44'/74617'/a'/suite'/i'` | **all hardened** | `suite'` selects key family; no gap-limit | Static scan/view/PQ pubkeys |

- Dedicated coin type `74617'` isolates Tacit from BTC `0'` and ETH `60'`.
- Single purpose `44'` plus `suite'` replaces Bitcoin script-type purposes (`49'/84'/86'`), which do not apply to Tacit's account/pool/note keys.
- All-hardened PQ derivation matches the FIPS-203/204/205 pattern: hardened root -> domain-separated PRF -> fixed-size seeds (`d ‖ z` 64B, future `ξ` 32B, `SK.seed ‖ SK.prf ‖ PK.seed`).
- ENSIP-9 (`addr(node, 74617)`) raw-byte mapping is defined in `TAC-ADDR` §3.

## Security Considerations

- Zero intermediate secrets (`S`, `M`, `k`, `r`, `v2Seed`, `dSeed`, `poolSeed`) immediately after deriving public outputs.
- Reject zero scalars on secp256k1 and BabyJub (`L_BJJ`).
- Reject mixed-case Bech32/Bech32m strings; emit lowercase only.
- Validate `tacit2:` v1 (`0x01`) 4-byte checksum on encode and decode; v2 requires the deployment's `chain_binding`.
- Never expose a non-hardened parent xpub alongside a descendant private key.
- `boxRoot` MUST always derive from `v2Seed`, never from `dSeed`.
- **Cross-method / network binding:** BIP-39, Passkey PRF, and EIP-191 signature roots produce independent identities (`TAC-KEYS` Rationale). Because this path has no network segment, the same mnemonic/passphrase/account yields the same `(k, r)` on mainnet and signet (pool keys bind `net`; v2 deployment keys bind `chain_binding`). Use distinct `account'` or passphrase for network isolation.
- **Input validation:** Implementations MUST reject invalid mnemonics and mismatched passphrases with no derivation, normalize mnemonic whitespace to single spaces, and NFKD-normalize mnemonic/passphrase before PBKDF2.
- **Memory zeroization:** JS/DOM runtimes cannot guarantee memory zeroization; production wallets require native/HSM memory handling.
- **Upstream key reuse and signing edges:** Centralized in `TAC-KEYS` Security Considerations (including Ledger `< 2.6.0` biased-nonce / reused-Taproot disclosure).
- **Bech32m length:** `tacit1…` and `bp1…` are uncapped (`limit = false`); implementations MUST validate exact payload/lane structure beyond the checksum (`TAC-ADDR` §4).

## References

- Canonical citations (BIP-0032/0039/0043/0044/0049/0084/0086/0173/0340/0341/0350/0352, SLIP-0010/0044, ZIP-0032, FIPS-203/204/205, EIP-191, ENSIP-9, upstream `z0r0z/tacit` paths, Ledger advisory): `ADDR.md` (`TAC-ADDR` References).
- Sibling specifications: `KEYS.md` (`TAC-KEYS`), `CID.md` (`TAC-CID`), `V3.md` (`TAC-V3`).
