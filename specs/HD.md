# Tacit HD Wallet & BIP-39 Derivation Specification (Draft)

```text
Title:      Tacit BIP-39 / BIP-32 / SLIP-0044 (74617) Key Derivation
Status:     Draft research profile (standalone reference implementation)
Coin type:  74617 (SLIP-0044, TAC / Tacit - satoshilabs/slips#2111)
HRP:        tacit (Bech32m / BIP-0350; no hard length cap, matching upstream)
```

## 1. Scope

Upstream `z0r0z/tacit` derives roots `(k, r)` from two EIP-191 signatures or two WebAuthn PRF salts (`KEYS.md`). This profile defines a portable BIP-39 → BIP-32 hardened → SLIP-0044 `74617'` tree yielding the identical 32-byte `(k, r)` pair with no contract or circuit changes.

## 2. Master Seed & Path

1. **BIP-39 seed:** Validate the mnemonic (wordlist + checksum: ENT/32 checksum bits for 128-256-bit entropy); NFKD-normalize mnemonic and passphrase, then
   `S = PBKDF2-HMAC-SHA512(NFKD(mnemonic), utf8("mnemonic" ‖ NFKD(passphrase)), 2048, 64)`.
2. **BIP-32 master:** `I = HMAC-SHA512(key = "Bitcoin seed", data = S)`; parse `I_L` as master private key (invalid if `I_L = 0` or `>= n_secp256k1`) and `I_R` as chain code.
   Hardened child derivation uses `HMAC-SHA512(c_par, 0x00 ‖ ser256(k_par) ‖ ser32(i + 2³¹))`; no non-hardened derivation is used.
3. **Canonical Tacit HD path** (BIP-32 hardened; purpose `44'` borrowed from BIP-44; `coin_type'` from SLIP-0044):

```text
m / 44' / 74617' / account' / suite' / index'
```

| Level | Role | Meaning |
|---|---|---|
| `44'` | purpose | Purpose constant `44'` from BIP-43/44 (Tacit profile, not strict BIP-44) |
| `74617'` | coin type | TAC / Tacit registered in **SLIP-0044** |
| `account'` | account | Account / identity separation (`0'` = first) |
| `suite'` | change slot | Key suite: `0'` = Tacit v1 classical, `1'` = Starfish V2 PQ, `2'+` reserved |
| `index'` | index | Key index within an account + suite |

**BIP-44 vs SLIP-0044:** BIP-44 is the full five-level path convention `m/44'/coin_type'/account'/change/address_index` (with non-hardened `change` and `address_index`); SLIP-0044 only registers the `coin_type` number (`74617` for TAC / Tacit). Tacit borrows purpose `44'` and the SLIP-0044 coin type but hardens every level and repurposes the change slot as `suite'`, so this is a **Tacit-specific HD profile**, not BIP-44-compliant; standard BIP-44 path parsers/hardware should not be expected to treat `m/44'/74617'/account'/suite'/index'` as BIP-44.

**MUST** be hardened at every level:
- PQ schemes (ML-KEM-768, KoalaBear, BabyJub) cannot use algebraic non-hardened child derivation anyway.
- Hardened HMAC-SHA512 one-way steps give **post-quantum isolation** between suites: publishing `secp256k1(k)` on `0'` does not let an attacker reach the parent or sibling `1'`.

**MUST NOT** reuse BTC (`44'/0'`, `84'/0'`, `49'/0'`, `352'/0'`) or ETH (`44'/60'`) paths:
- Normal BTC wallets treat TAC note UTXOs as plain spendable sats and burn them.
- Cross-path reuse exposes unrelated BTC/ETH assets to Tacit apps and links public addresses to private Tacit keys.

One `account'` is one Tacit identity: it yields both a v1 key (`suite 0'`) and a **shared Suite `1'` v2 identity root** (`r` → `v2Seed`) for Starfish V2 and Pool v2.

### Mnemonic entropy and post-quantum use

BIP-39 English mnemonic entropy: 12 words = 128 bits, 15 = 160, 18 = 192, 21 = 224, 24 = 256. **No entropy is lost in derivation:** `PBKDF2-HMAC-SHA512` outputs 512 bits and BIP-32 hardened `HMAC-SHA512` produces a 256-bit key (`I_L`) and 256-bit chain code (`I_R`), preserving the full 256 bits from a 24-word mnemonic.

The common "12 words = 24 words" claim holds **only for classical secp256k1** (Tacit v1, BTC, EVM), where Pollard's rho caps effective security at ~128 bits regardless of seed length (assuming random generation). It does **not** hold for post-quantum Tacit v2 (`ML-KEM-768`) or quantum brute-force (Grover search), which roughly halves symmetric seed security (12 words → ~64-bit, 18 → ~96-bit, 24 → ~128-bit). Prefer **24 words (256-bit)** for post-quantum / long-term use; 18 words (192-bit) is the minimum matching ML-KEM-768's security target. 12 words is acceptable only for test vectors and non-PQ research use.

**Suite `1'` path reuse (Starfish V2 + Pool v2):** both address families deliberately use the same path `m/44'/74617'/account'/1'/index'` and the same `v2Seed = prf(r, "tacit-v2-seed")`. Upstream `dapp/pool-v2/keys.js` (`seedFromRoot(root) = prf(root, "tacit-v2-seed")`) and `contracts/starfish/wallet/src/keys.rs` (`seed_from_root`) derive both from one v2 root; isolation is by domain-separated HMAC labels, not a separate BIP-44 suite: Starfish V2 uses `tacit-v2-*` labels (`KEYS.md` §4), Pool v2 uses `tacit-pool-v2-*` labels (`KEYS.md` §7). Pool v2 is **not** a `suite 2'` because a different suite would change `r`/`v2Seed` and break restoring the same v2 identity from the same account/index; for independent key trees use a fresh `account'` or mnemonic/passphrase.

## 3. Key-Suite Registry

| Suite | Purpose | Output root | Boundary |
|---|---|---|---|
| `0'` | Tacit v1 (`tacit1…`, `bp1…`, `sp1q…`, `bc1q…`, `0x…`) | `k` (32B secp256k1 scalar) | Classical; pubkey published in `tacit1…` |
| `1'` | Starfish V2 PQ (`tacit2:…`) **and** Pool v2 (`tacitp2:…`) | `r` → `v2Seed = prf(r, "tacit-v2-seed")` | PQ; isolated by hardened HMAC-SHA512; sub-trees separated by HMAC labels |
| `2'` | Reserved future PQ signatures | `ξ` (32B) | e.g. FIPS 204 ML-DSA / FIPS 205 SLH-DSA |

## 4. Suite `0'` - Tacit v1 (`k = m/44'/74617'/account'/0'/index'`)

`k` is the 32-byte private key at that path (`1 <= k < n_secp256k1`).

### 4.1 Classical Keys
- **BTC spend pub:** `btcSpendPub = compress(k)` (`secp256k1.getPublicKey(k, true)`, 33B).
- **BTC scan key (BIP-352):** with BIP-340 `TaggedHash(tag, m) = SHA256(SHA256(utf8(tag)) ‖ SHA256(utf8(tag)) ‖ m)`,
  `btcScanPriv = BE(TaggedHash("BIP0352/ScanKey", k)) mod n` (reject `0`); `btcScanPub = compress(btcScanPriv)`.
- **EVM confidential identity:** `pubHex = compress(k)` (encoded in `tacit1…` with flag `0x80` = EVM-is-spend); `cnoteSecret = keccak256(k ‖ "tacit-evm-cnote-secret-v1")`, `owner = keccak256(cnoteSecret ‖ "tacit-native-owner-v1")`.
- **EVM derived account (`0x…`):** `evmPriv = toValidScalar(SHA256("tacit-evm-account-v1" ‖ utf8(network) ‖ k))` (`toValidScalar`: mod `n`; if zero, `SHA256(bytes ‖ 0x01) mod n || 1`), address = `keccak256(uncompressed(evmPriv·G)[1..65])[12..32]` (Keccak-256, not SHA3-256); per-network and a **different key** from the confidential identity.
- **BTC P2WPKH (`bc1q…`):** Bech32 (BIP-173, constant `1`) `"bc"`, `[0, ...toWords(RIPEMD160(SHA256(btcSpendPub)))]`; upstream also reuses `k` for BTC P2TR Taproot outputs/script-path spends (BIP-341; no BIP-86 path).
- **BTC silent payment (`sp1q…`):** Bech32m (BIP-350) HRP `"sp"` (BIP-352; testnets use `"tsp"`; `"sprt"` is an upstream Tacit regtest extension, not in BIP-352), data words `[0, ...toWords(btcScanPub ‖ btcSpendPub)]` (version 0 is the first 5-bit word, encoded as `q`); no 90-char cap, BIP-352 recommends a 1023-character limit. Tacit uses `k` directly as the spend key (no `BIP0352/SpendKey` tagged hash / `m/352'` path); BIP-352 outputs are per-payment tweaked P2TR keys, not a BIP-86 Taproot address.

### 4.2 Shielded Pool (`bp1…`, 97B)
- `poolSeed = HMAC-SHA256(k, "tacit-btc-pool-seed-v1")` (32B), `net = utf8("mainnet")`.
- `v = BE(keccak256("tacit-btc-pool-wallet-view-v1" ‖ net ‖ poolSeed)) mod n` (reject 0) → `V = compress(v·G)` (33B).
- `vInt = BE(keccak256("tacit-btc-pool-wallet-view-internal-v1" ‖ net ‖ poolSeed)) mod n` (reject 0).
- `exitRoot = keccak256("tacit-btc-pool-wallet-exit-v1" ‖ net ‖ poolSeed)` (32B).
- `a = hsL("tacit-btc-pool-zk-wallet-spend-v1", "mainnet", poolSeed)`,
  `n = hsL("tacit-btc-pool-zk-wallet-nk-v1", "mainnet", poolSeed)` on BabyJub,
  where `hsL(tag, ...parts) = BE(SHA256(tag‖parts‖0x00) ‖ SHA256(tag‖parts‖0x01)) mod L_BJJ` (reject 0).
- `A = packPoint(mulB8(a))`, `N = packPoint(mulB8(n))` (32B each).
- `poolKeys = V(33) ‖ A(32) ‖ N(32)`.
- **Pool address:** Bech32m `"bp"` (mainnet) / `"tbp"` (signet) over `poolKeys`, no cap → `bp1…`.

### 4.3 Unified `tacit1…`
Payload `[0x00][flags][lanes in flag-bit order]`; standard `flags = 0x85` (165B → 276 chars):
`[0x00, 0x85] ‖ btcSpendPub(33) ‖ btcScanPub(33) ‖ poolKeys(97)`.
Encode with Bech32m `"tacit"`, no hard length cap (matches upstream; BIP-350 checksum works at any length, though its 4-error guarantee is designed for ≤90 chars). Other flag layouts: `ADDR.md`.

## 5. Suite `1'` - Starfish V2 PQ + Pool v2 (`r = m/44'/74617'/account'/1'/index'`)

Let `r` be the 32-byte hardened root at that path, and:
`prf(key, label ‖ x…) = HMAC-SHA256(key, label ‖ x…)`;
`prf64(key, label) = prf(key, label ‖ 0x00) ‖ prf(key, label ‖ 0x01)` (64B);
`KOALABEAR = 2130706433` (`0x7f000001`).

- `v2Seed = prf(r, "tacit-v2-seed")` - upstream `keys::seed_from_root(r)`. This same `v2Seed` feeds both Starfish V2 (`tacit-v2-*` labels below) and Pool v2 (`tacit-pool-v2-*` labels, `KEYS.md` §7 / upstream `dapp/pool-v2/keys.js`); separate labels keep their keys/addresses disjoint.
- Deployment seed `dSeed`:
  - Alpha (`version = 0x01`, chain `1`, `ALPHA_LANDER`): `dSeed = v2Seed`.
  - Other deployment (`version = 0x02`): `dSeed = prf(v2Seed, "tacit-v2-deployment-seed" ‖ chain_binding)`,
    `chain_binding = SHA-256("tacit-v2-chain" ‖ uint256(chainId) ‖ landerAddress)`.

### Sub-keys from `dSeed`
- `spendSecret`: 8 KoalaBear felts, each 8B BE of `prf64(dSeed, "tacit-v2-spend-key")` mod `KOALABEAR`.
- `bindKey`: 8 KoalaBear felts, same from `prf64(dSeed, "tacit-v2-bind-key")`.
- `nk = nullifier_key(spendSecret)`, `ownerKey = owner_of(bindKey, spendSecret) = compress(bind_hash(bindKey), nk)` (32B; requires upstream Starfish/Poseidon2 algebra, in practice via `tacit_wallet_v2` WASM).
- `scanPriv = BE(prf64(dSeed, "tacit-v2-scan")) mod (n_secp256k1 - 1) + 1` → `scanPub` (33B compressed).
- **ML-KEM-768 (FIPS 203):** `(ek, dk) = ML-KEM-768.KeyGen_internal(d, z)` where `d ‖ z = prf64(dSeed, "tacit-v2-kem")` (64B).
- `spendRand = prf(dSeed, "tacit-v2-spend-rand")` (32B).

### Deployment-independent boxes root
- `boxRoot = prf(v2Seed, "tacit-v2-box")` (32B) - uses `v2Seed` on **every** deployment, not `dSeed`.
- Box `i` (`u32` big-endian) owner key:
  `boxPriv[i] = BE(prf64(boxRoot, "tacit-v2-box-owner" ‖ u32be(i))) mod (n_secp256k1 - 1) + 1`.
  Its EVM `0x…` address is `keccak256(uncompressed(boxPriv[i]·G)[1..65])[-20..]`.

### Addresses
- **Full Address (1,254B → 2,515 chars, payable):** `tacit2:` + hex(`version(1) ‖ ownerKey(32) ‖ scanPub(33) ‖ ek(1,184) ‖ checksum(4)`).
  - v1 checksum: `SHA-256("tacit-v2-address" ‖ body[0..1250])[0..4]`.
  - v2 checksum: `SHA-256("tacit-v2-address" ‖ chain_binding ‖ body[0..1250])[0..4]`.
- **Address ID (32B → 71 chars, lookup hash):** `tacit2:` + hex(`SHA-256("tacit-v2-address-id" ‖ fullAddress[0..1254])`).

### Reference vector
Pinned Starfish V2 alpha vectors (`v2Seed = [0x07;32]`, whole v1 / whole v2) live in `KEYS.md` §9 and `../test/tacit-bip39.test.ts`.

## 6. Standalone App

The standalone research converter implementing this profile is specified in `APP.md` (tabs, Inspector, QR, PWA, responsive rules). Build/test instructions are in `../README.md`.

## 7. Comparison With Other Chains

| Chain / class | Typical path | Hardened levels | Change / index use | Watch-only export |
|---|---|---|---|---|
| **Bitcoin (legacy / BIP-49 / BIP-84 / BIP-86)** | `m/44'/0'/a'/c/i`, `m/49'/0'/a'/c/i`, `m/84'/0'/a'/c/i`, `m/86'/0'/a'/c/i` | purpose, coin, account hardened; change/index usually non-hardened | `c = 0` external, `c = 1` internal change; gap-limit address scanning | Account xpub (non-hardened children) |
| **Ethereum / EVM** | `m/44'/60'/a'/0/i` (common) | purpose/coin/account hardened; change/index often non-hardened | change slot fixed to `0`; index enumerates accounts | Public address list / xpub where supported |
| **Cosmos app chains** | `m/44'/118'/a'/0/i` (common) | purpose/coin/account hardened | change `0`; index enumerates accounts | Public keys / address list |
| **Solana / Ed25519 chains** | `m/44'/501'/a'/0'` (common) | **all hardened** (SLIP-0010 Ed25519 supports hardened only) | no BIP-44 change chain; account/index variants | Public keys / address lists; no xpub-style derivation |
| **Zcash Sapling (ZIP-32)** | `m/32'/133'/a'` | all hardened | account-based, not UTXO change | Unified/static viewing key (UFVK) |
| **Monero** | `m/44'/128'/…` (wallet conventions vary) | hardened account keys | account/subaddress indices | Static view key + spend public key |
| **Post-quantum (FIPS 203/204/205)** | no settled BIP-44 convention; use hardened seed / BIP-85 / domain-separated PRF | hardened only | index selects generated keypair | Static scan/view key + PQ public key; no algebraic xpub |
| **Tacit (`74617`) - Tacit HD profile** | `m/44'/74617'/a'/suite'/i'` | **all hardened** at every level | change slot repurposed as **key suite** (`0'` v1, `1'` PQ); fixed index, no gap-limit | Static keys: BIP-352 scan key, pool view key `V`, Starfish `scanPub` / `nk` |

**Why Tacit differs:**
- **Own coin type `74617'`** isolates Tacit from BTC `0'` and ETH `60'`; reusing those would burn TAC note UTXOs or expose unrelated assets.
- **All-hardened path** is required because PQ suites (ML-KEM-768, KoalaBear, BabyJub) cannot use algebraic non-hardened child derivation, and it isolates the `tacit1…` secp256k1 key from the `tacit2:` PQ root.
- **No Bitcoin script-type purposes:** Tacit has account/pool/note keys, not P2PKH/P2SH/P2WPKH/Taproot script types. BIP-49/84/86 are therefore inapplicable; a single purpose `44'` plus suite selection covers all Tacit key types.
- **No change outputs / gap-limit scanning:** `suite'` selects key family, `index'` is a deterministic key index. Watch-only scanning uses the protocol's static view/scan keys, like Zcash/Monero and PQ wallets.
- **Single v1 root `k`** derives BTC spend/scan, EVM confidential, and shielded-pool keys via domain-separated `HMAC-SHA256` / `TaggedHash`, whereas generic multi-chain wallets derive BTC, ETH, and pool keys from separate BIP-44/BIP-352 paths.
- **PQ key generation:** v2 follows the standard PQ pattern - hardened `r` → domain-separated PRF tree → fixed-size seeds for FIPS 203 `ML-KEM-768.KeyGen_internal(d ‖ z)` (64B), future FIPS 204 `ξ` (32B) and FIPS 205 `SK.seed ‖ SK.prf ‖ PK.seed` (48/72/96B), and KoalaBear/BabyJub field scalars via PRF mod prime. Each deployment binds its keys and v2 addresses via `chain_binding`, except the seed-owned boxes root.

Citations: `ADDR.md` §References (`[BIP-0044]`, `[BIP-0049]`, `[BIP-0084]`, `[BIP-0086]`, `[SLIP-0044]`, `[SLIP-0010]`, `[ZIP-0032]`, `[FIPS-203]`-`[FIPS-205]`); upstream key map/edges in `KEYS.md` §6-§8.

## 8. ENSIP-9 (`addr(node, 74617)`) Raw-Byte Matrix

Canonical raw-byte matrix (`32B` short, `1,254B` whole, `>= 68B` v1 unified) is defined in `ADDR.md` §2.

## 9. Security Checklist

- Zero intermediate secrets (`S`, `M`, `k`, `r`, `v2Seed`, `dSeed`, `poolSeed`) after deriving public outputs.
- Reject zero scalars on secp256k1 and BabyJub (`L_BJJ`).
- Reject mixed-case Bech32/Bech32m strings; use all-lowercase for output.
- Validate `tacit2:` v1 (`0x01`) 4-byte checksum on encode and decode; v2 requires the deployment's `chain_binding`.
- Keep every derivation level hardened; never expose a non-hardened parent xpub with a descendant private key.
- `boxRoot` always derives from `v2Seed`, never from a deployment seed.
- **Cross-method identity / network binding:** BIP-39, Passkey PRF, and EVM-signature roots are independent identities; switching backend changes addresses. This path has no network segment: same mnemonic/passphrase/account gives same `k`/`r` on mainnet/signet (pool keys bind `net`; v2 deployment keys bind `chain_binding`) - use distinct `account'`/passphrase for network isolation. Details: `KEYS.md` §5.
- **BIP-39 inputs:** validate wordlist + checksum, normalize mnemonic to single spaces, NFKD mnemonic/passphrase before PBKDF2. Both the research app and production wallets reject invalid mnemonics and mismatched passphrases with no derivation.
- **Reset/cleanup:** browser JS/DOM cannot guarantee zeroization; DO NOT USE THIS TOOL FOR REAL FUNDS.
- **Upstream key reuse / rotation / Taproot signing edges:** centralized in `KEYS.md` §6-§8 (including Ledger `<2.6.0` biased-nonce / reused-Taproot edge where leaked `k` compromises all v1 lanes; v2 `r` isolated). Do not duplicate or expand `k` reuse.
- **Bech32m length / checksum:** `tacit1…`/`bp1…` match upstream uncapped Bech32m (`limit = false`); BIP-350 90-char/4-error guarantee is designed for ≤90 chars, so exact payload/lane validation matters; v2 uses hex for 1,254B (`ADDR.md` §3).

## 10. References

- Canonical citations: `ADDR.md` §References.
- `KEYS.md` - upstream keys/full key map, reuse/rotation + signing edges, pinned vectors.
- `CID.md` - CIDv1/multihash/multibase profile, IPFS/CARv1 and onchain keystore storage, interop findings, and remaining research questions.
- `APP.md` - standalone app UI/Inspector/QR/PWA specification.
- `../dist/index.html` - built offline single-file PWA; `../test/tacit-bip39.test.ts`; `../README.md`.
