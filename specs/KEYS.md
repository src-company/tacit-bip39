# Tacit Key Generation Reference (Upstream `z0r0z/tacit`)

How `z0r0z/tacit` derives its two isolated 32-byte roots and every address key from them. No BIP-39/BIP-32 is used upstream; the proposed mnemonic derivation is in `HD.md`.

The two roots **must stay isolated**: every `tacit1…` address publishes `secp256k1(k)`, so recovering `k` (e.g. with Shor's algorithm) must not reveal `r` or any Starfish V2 / PQ key.

## 1. Root Key `k` - `tacit1…` (32B)

### EVM signature sign-in (`dapp/evm-wallet.js`, `dapp/identity-message.js`)

1. Sign `identityMessage({ netName })` with EIP-191 `personal_sign`.
2. Verify 65-byte signature, low-`s`, and `ecrecover` matches the account.
3. `k = prfBytesToScalar(SHA-256(sig))`. `prfBytesToScalar` returns the 32B value if `1 <= value < curve.n`; otherwise it recursively hashes `raw ‖ "tacit-prf-recovery"` until valid.

### Passkey WebAuthn PRF (`dapp/prf-wallet.js`)

- Salt 1: `SHA-256("tacit-prf-v1")` → `prfBytesToScalar(raw32)` → `k`.
- Authenticator-bound, so `k` reveals nothing about the second salt's output.

## 2. Root Key `r` - `tacit2:` / Starfish V2 (32B)

### EVM signature sign-in (`dapp/identity-message.js`, `dapp/evm-wallet.js`)

- Sign a **separate** `v2IdentityMessage({ netName })` (`purpose: tacit-v2-wallet-seed`).
- `r = HMAC-SHA256(sig2, "tacit-v2-identity-root")` (65-byte low-`s` signature, `v ∈ {27,28}`, signer verified).
- Caveat: requires deterministic signing; smart-contract wallets / ERC-1271 and non-deterministic signers cannot reproduce the same root.

### Passkey WebAuthn PRF (`dapp/prf-wallet.js`)

- Salt 2: `SHA-256("tacit-chain-root-v1")` → raw 32B PRF output is `r` (not scalar-normalized).
- Requested in the same ceremony as Salt 1; only enabled when the authenticator's backup-state bit (`flags & 0x10`) is set (synced passkey), and kept locally per device via `tacit-chain-root.js`.

## 3. Sub-Keys Derived from `k` (`dapp/tacit-unified.js`)

Let `N = secp256k1.n` and `TaggedHash(tag, m) = SHA256(SHA256(utf8(tag)) ‖ SHA256(utf8(tag)) ‖ m)` (BIP-340/352).

| Key / Lane | Primitive | Derivation |
|---|---|---|
| BTC spend key | secp256k1 | `btcSpendPub = compress(k)` |
| BTC scan key (BIP-352) | secp256k1 | `scanPriv = BE(TaggedHash("BIP0352/ScanKey", k)) mod N` (reject 0) → `compress(scanPriv)` |
| EVM confidential identity | secp256k1 | `pubHex = compress(k)`; note `secret = keccak256(k ‖ "tacit-evm-cnote-secret-v1")`, `owner = keccak256(secret ‖ "tacit-native-owner-v1")`; per-note keys via `SHA256(k ‖ "tacit-evm-cnote-v1" ‖ assetId ‖ index)` (0/1 = secret/blinding) |
| EVM derived account `0x…` | sha256 + secp + keccak | `evmPriv = toValidScalar(SHA256("tacit-evm-account-v1" ‖ utf8(network) ‖ k))`; address = `keccak256(uncompressed(evmPriv·G)[1..])[-20..]` (per network; different key from confidential identity) |
| BTC P2WPKH `bc1q…` | Bech32 v0 (BIP-173) | `bc1` + segwit v0 `ripemd160(sha256(spendPub))` |
| BTC silent payment `sp1q…` | Bech32m (BIP-350/352) | version word `0` + `scanPub(33) ‖ spendPub(33)`, no 90-char cap (BIP-352 recommends 1023-char limit) |
| Pool seed | HMAC-SHA256 | `poolSeed = HMAC-SHA256(k, "tacit-btc-pool-seed-v1")` |

### Shielded Pool Wallet (`bp1…` / `tbp1…`, 97B)

From `dapp/btc-shielded-pool.js` + `dapp/btc-pool-zk.js`; `net = utf8("mainnet")`:
`Hs(parts) = keccak256(concat(parts)) mod N` (reject 0);
`hsL(tag, parts…) = (SHA256(tag‖parts‖0x00) ‖ SHA256(tag‖parts‖0x01))_BE mod L_BJJ` (reject 0).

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

BabyJub: `P_FR = 21888242871839275222246405745257275088548364400416034343698204186575808495617`,
`L_BJJ = ORDER/8`, `ORDER = 21888242871839275222246405745257275088614511777268538073601725287587578984328`,
`A_TE = 168700`, `D_TE = 168696`, `BASE8 = (5299619240641551281634865583518297030282874472190772894086521144482721001553, 16950150798460657717958625567821834550301663161624707787222815936182638968203)`.
`packPoint` = 32B little-endian `y` with `x`-sign (`x > (P_FR-1)/2`) in MSB of byte 31.

### Unified `tacit1…` (`tacit-unified.js`)

- Standard `0x85` (165B → 276 chars): `[0x00, 0x85] ‖ spendPub(33) ‖ scanPub(33) ‖ poolKeys(97)`.
- Legacy `0x03` (101B): `[0x00, 0x03] ‖ spendPub ‖ scanPub ‖ evmOwnerPub(=spendPub)`.
- Short `0x81` (68B): `[0x00, 0x81] ‖ spendPub ‖ scanPub`.
- Explicit `0x07` (198B): `0x03` layout plus pool lane (valid, not produced by apps).
- Pass optional 32B `chainHash` (`0x08`) and `pqHash` (`0x10`, requires pool lane) to `unifiedAddress(k, chainHash, pqHash)`.

## 4. Sub-Keys Derived from `r` (`contracts/starfish/wallet/src/keys.rs`, `boxes.rs`)

Definitions:
`prf(key, label ‖ x) = HMAC-SHA256(key, label ‖ x)`;
`prf64(key, label) = prf(key, label ‖ 0x00) ‖ prf(key, label ‖ 0x01)` (64B).

1. `v2Seed = prf(r, "tacit-v2-seed")` - `keys::seed_from_root(r)`. **Path/suite reuse:** Starfish V2 and Pool v2 both use Suite `1'` (`m/44'/74617'/account'/1'/index'`) and this same `v2Seed`; Pool v2 is not a separate BIP-44 suite. Upstream `dapp/pool-v2/keys.js` derives its keys from `seedFromRoot(root) = prf(root, "tacit-v2-seed")` and separates them with `tacit-pool-v2-*` labels (vs `tacit-v2-*` here); see `HD.md` §3/§5.
2. Deployment seed `dSeed`:
   - Alpha (`version = 0x01`, chain `1`, `ALPHA_LANDER = 0x0000000000000c9e1d42cbd694a1dd3715e22d83`): `dSeed = v2Seed`.
   - Other deployment (`version = 0x02`): `dSeed = prf(v2Seed, "tacit-v2-deployment-seed" ‖ chain_binding)`.
3. Sub-keys from `dSeed` (except boxes root):

| Key | Primitive | Derivation |
|---|---|---|
| Spend secret | 8 KoalaBear felts | `prf64(dSeed, "tacit-v2-spend-key")`, each 8B BE mod `2130706433` |
| Bind key | 8 KoalaBear felts | `prf64(dSeed, "tacit-v2-bind-key")`, same packing |
| Nullifier key `nk` | Poseidon2 hash | `nullifier_key(spendSecret)` |
| Owner key | Poseidon2 compress | `owner_of(bindKey, spendSecret)` = `compress(bind_hash(bind), nk)` (32B in address) |
| Scan key | secp256k1 | `BE(prf64(dSeed, "tacit-v2-scan")) mod (N-1) + 1` → 33B compressed pubkey |
| ML-KEM-768 keypair | FIPS 203 | `KeyGen_internal(d ‖ z)` with 64B `d ‖ z = prf64(dSeed, "tacit-v2-kem")`; `ek` 1,184B |
| Spend randomness | 32B | `prf(dSeed, "tacit-v2-spend-rand")` |
| Boxes root | HMAC-SHA256 | **`prf(v2Seed, "tacit-v2-box")` - wallet seed itself on every deployment, not `dSeed`** |
| Box `i` owner | secp256k1 (EVM) | `BE(prf(boxRoot, "tacit-v2-box-owner" ‖ u32be(i) ‖ 0x00) ‖ prf(boxRoot, "tacit-v2-box-owner" ‖ u32be(i) ‖ 0x01)) mod (N-1) + 1`; EVM address is keccak256 of its uncompressed pubkey |

Full Address: `tacit2:` + hex(`version(1) ‖ ownerKey(32) ‖ scanPub(33) ‖ ek(1,184) ‖ checksum(4)`).
Address ID (32B lookup hash): `tacit2:` + hex(`SHA-256("tacit-v2-address-id" ‖ fullAddress)`).

## 5. Key Backend Comparison & Edge Review

| Property | Passkey PRF (`prf-wallet.js`) | EVM signature (`evm-wallet.js`) | BIP-39 seed (this proposal) |
|---|---|---|---|
| Root source | Authenticator PRF output, salts `SHA-256("tacit-prf-v1")` → `k`; `SHA-256("tacit-chain-root-v1")` → raw `r` | EIP-191 `personal_sign` of two distinct messages: `k = prfBytesToScalar(SHA-256(sig))`; `r = HMAC-SHA256(sig2, "tacit-v2-identity-root")` | One BIP-39 mnemonic (+ optional passphrase) → BIP-32 hardened path `m/44'/74617'/account'/suite'/index'` → `k` / `r` |
| Determinism | Requires authenticator with WebAuthn PRF; outputs must be stable per credential/salt | Requires deterministic EOA signing (RFC 6979), low-`s`, `ecrecover` = account; smart-contract/ERC-1271/non-deterministic signers cannot reproduce | Deterministic given wordlist mnemonic + passphrase; independent of device/wallet vendor |
| Backup / recovery | Only durable when passkey is backed up (authenticator backup bit `flags & 0x10`); v2 root is otherwise disabled to prevent loss | Recoverable only with the same EOA key and deterministic signer; wallet loss = identity loss | Mnemonic (+ passphrase) restores all accounts/suites offline; passphrase loss = identity loss |
| Hardware / offline | Platform authenticator or security key; no raw seed export | Browser/extension wallet prompts; not offline unless signer supports raw message signing | Hardware wallets, offline/air-gapped signers, pure software |
| `k` → `r` isolation | Two separate PRF salts over authenticator-internal secret; `k` reveals nothing about `r` | Separate messages; `k = H(sig)` and `r = HMAC(sig2, label)`; recovering `k` does not yield `sig2`/`r` | Hardened sibling paths; publishing `secp256k1(k)` cannot invert HMAC-SHA512 to reach `r` |
| Network binding | PRF salts are fixed - same roots on mainnet/signet; pool keys still bind `net` tag | `identityMessage({ netName })` and `v2IdentityMessage({ netName })` include network, so roots differ mainnet vs signet | Path has no network segment - same `account'` gives same `k`/`r` on mainnet/signet; pool keys bind `net`; use distinct `account'`/passphrase for network separation |
| Edge / failure modes | Authenticator mishandles second salt → device marked and falls back to first salt (`tacit-pq-second`), so no v2 root; backup bit missing disables PQ ID | High-`s`/malformed signature rejected; wrong active account rejected; signature is a bearer secret; signing both messages exposes both roots | Invalid mnemonics and mismatched passphrases are rejected with no derivation; whitespace is normalized to single spaces before validation/seed; passphrase spaces are significant; no xpub watch-only (all-hardened) |
| Cross-method identity | Different from EVM/BIP-39 roots for the same user | Different from passkey/BIP-39 roots | **Not** the same addresses as passkey/EVM roots unless the roots are explicitly imported; no in-place migration |
| Key rotation | One root per passkey credential/salt set (new passkey or new message required for another identity) | One root per EOA/network message (new account or network changes identity) | Explicit `account'` + `suite'` + `index'` derivations from one mnemonic provide deterministic rotation/accounts |

**Security notes**
- Treat every root (`k`, `r`, PRF outputs, signatures, mnemonic, passphrase, seed) as a bearer secret: anyone holding it derives all spend keys.
- The two EVM messages must never collapse into one; a signature of `identityMessage` must not derive v2 keys.
- For BIP-39, zeroization is best-effort only in browser JS/DOM (strings and rendered DOM/clipboard cannot be reliably erased); production wallets should use audited native/HSM paths.
- `boxRoot` is intentionally shared across deployments (derived from wallet seed `v2Seed`); other v2 keys and v2 address checksums bind the deployment `chain_binding`.

## 6. Key Reuse, Rotation & Cross-Chain Isolation Audit

### v1 key reuse (`k`)

- One secp256k1 scalar `k` is deliberately reused across:
  - BTC spend key (`btcSpendPub = compress(k)`) and BIP-352 scan key (`TaggedHash("BIP0352/ScanKey", k) mod n`);
  - EVM owner/confidential key (flag `0x80` means EVM owner = `btcSpendPub`, default `0x85` address);
  - shielded-pool seed `poolSeed = HMAC-SHA256(k, "tacit-btc-pool-seed-v1")` → `v`, `vInt`, `a`, `n`, `exitRoot`.
- **Consequences:** leaking `k` or recovering it (e.g. quantum discrete log against the `tacit1…` published pubkey, or a bad ECDSA/Schnorr nonce) compromises **all** v1 lanes and the pool keys derived from `k`. It does not compromise the isolated v2 root `r` (upstream separate signature/PRF salt; BIP39 hardened sibling `1'`).
- **Taproot / BTC reuse:** upstream does **not** use a BIP-86 `m/86'/…` derivation path, but it **does reuse `k` directly** for BTC P2WPKH (`bc1q…` = `RIPEMD160(SHA256(compress(k)))`) and BIP-341 Taproot outputs/script-path spends (`bitcoin-taproot-wallet.js`, `crossout-notes.js` use x-only `compress(k)[1..]`, TapTweak/script-path sign with `k`). `tacit1` BIP-352 silent-payment outputs are separately per-payment tweaked P2TR keys from sender ECDH. All of these same-key uses couple BTC/EVM/Tacit risk.
- **BIP-352 deviation:** standard BIP-352 wallets derive spend key with `TaggedHash("BIP0352/SpendKey", seed)` and use a dedicated `m/352'` path; Tacit uses `k` directly as spend and only tags the scan key. Do not assume generic BIP-352 wallet paths reproduce Tacit keys.
- **Ethereum / EVM account / zk:** the confidential identity is `{priv: k, pubHex: compress(k), secret: keccak256(k ‖ "tacit-evm-cnote-secret-v1"), owner: keccak256(secret ‖ "tacit-native-owner-v1")}`; encrypted-note keys derive per index via `SHA256(k ‖ "tacit-evm-cnote-v1" ‖ assetId ‖ index)` (0/1 for secret/blinding). The **derived EVM account is a different key**: `evmPriv = toValidScalar(SHA256("tacit-evm-account-v1" ‖ utf8(network) ‖ k))`, address = `keccak256(uncompressed(evmPriv·G)[1..])[-20..]`, per network (mainnet/signet). Public activity on that `0x…` account and the confidential identity both depend on `k`, so mixing a normal ETH account with Tacit couples assets/linkability.
- **Pool isolation:** pool keys live on secp256k1/BabyJub and are not post-quantum; compromise of `k` derives `poolSeed`; compromise of a pool key does not reveal `k` (HMAC/keccak one-way), but they share the same root fate.

### v2 reuse (`v2Seed` / `dSeed`)

- All keys of one deployment and address (owner, scan, ML-KEM-768, spend secret, bind, nk, `spend_key`) come from `v2Seed`/`dSeed` via HMAC domain separation; losing `v2Seed` compromises that deployment's v2 keys (including PQ spend).
- `scanPriv` is published as `scanPub`; recovering `scanPriv` (discrete log) does not reveal `dSeed`/ML-KEM or spend keys because it is an HMAC output under a distinct label.
- Per-deployment `dSeed = prf(v2Seed, "tacit-v2-deployment-seed" ‖ chain_binding)` separates spend/bind/nk/scan/KEM keys across deployments (alpha uses `v2Seed` directly).
- **Exceptions shared on purpose:**
  - `boxRoot = prf(v2Seed, "tacit-v2-box")` is the same on every deployment; box owner EVM addresses/key `i` are therefore reused across deployments, though box contract addresses differ per chain/contract. This links a wallet's box owner addresses if reused; upstream considers box signatures/addresses already carry chain/boxes contract.
  - Alpha keys are `v2Seed` itself; non-alpha deployment seeds change keys.
- **Spend randomness:** `spend_key = prf(dSeed, "tacit-v2-spend-rand")` is deterministic, but each spend derives per-plan randomness `prf(spend_key, "tacit-v2-spend" ‖ plan_intent)`; same plan reproduces same bytes, different plans do not share memo/salt randomness (no random nonce reuse).
- **Rotation:** address/key pairs are immutable. Move to a fresh `index'`/`account'` (new `k` and `r`) or a new mnemonic for unlinkability; BIP39 gives explicit indexed rotation, while upstream passkey/EVM sign-in roots are one identity per fixed message/credential. Deprecating an old address requires moving notes/funds to the new index; rotation cannot preserve the old address.

### Cross-backend/wallet reuse checklist

- Never derive `r` from `k` or reuse `k` as `r`: v2 PQ isolation depends on separate roots (hardened siblings / separate salts/signatures).
- Never reuse one `tacit1` key as an additional generic BTC/Taproot/ETH account beyond what upstream already does, or a standard BIP-352 path key, unless you accept the cross-protocol key reuse and linkability.
- Same BIP-39 mnemonic may be used with other coin types (`0'`, `60'`) at their own paths without sharing keys with Tacit `74617'`, but never derive Tacit keys at BTC/ETH paths (dust-burn and cross-wallet exposure).
- EVM signature signer, passkey authenticator, mnemonic, and passphrase are independent root sources; losing/rotating one does not rotate the others.

## 7. Full Key Map: BTC / EVM / Pool / Chain / Starfish V2

**Lane types (`tacit1…`):** canonical flag bits, byte lengths, and payload layouts are defined in `ADDR.md` §1.A. - **v1 (`0x01`, `0x85`, `0x9d`):** Bech32m payloads (`ADDR.md` §1.A). No upstream Address ID exists for v1.
- **v2 (`tacit2:`, `tacitp2:`):** `1,254B` Full Address (payable) and `32B` Address ID (unauthenticated lookup hash; `ADDR.md` §1.B).

**From v1 key `k`:** see §3 for BTC spend/scan, `bc1q…`, `sp1q…`, EVM confidential identity, derived EVM account (`0x…`), and shielded pool (`bp1…`, 97B). Additional lanes:
- **EVM pool PQ keys (lane `0x10`):** from the v2 root `r`, `h(tag,x) = HMAC-SHA256(r, tag ‖ x)`: ML-KEM-768 seed `h("tacit-evm-pool-kem-v1",0) ‖ h(...,1)` (`ek` 1,184B, `dk`); `self = h("tacit-evm-pool-self-v1")`, `ent = h("tacit-evm-pool-kem-rand-v1")`, `eph = h("tacit-evm-pool-eph-pq-v1")`, `box = h("tacit-evm-pool-receive-key-pq-v1")`, `tornado = h("tacit-wei-tornado-v1")`; `pqHash = SHA256("tacit-evm-pool-kem-v1" ‖ ek)` (requires pool lane `0x04`). Not derived from `k`/`v2Seed`.
- **Tacit chain lane (`0x08`):** legacy chain seed `chainSeed(k) = HMAC-SHA256(k, "tacit-chain-seed-v1")`; PQ ID seed `rootSeed(r) = HMAC-SHA256(r, "tacit-chain-seed-v2")`; chain wallet subkeys from `seed`: BabyJub `a = hsL("tacit-btc-pool-zk-wallet-spend-v1","mainnet",seed)`, `n = hsL("…nk-v1","mainnet",seed)` → affine `A = B8·a`, `N = B8·n`; memo `scan = scalarOf("tacit-chain-memo-scan-v1", seed)`, `ML-KEM-768(sha256("tacit-chain-memo-kem-v1" ‖ seed ‖ 0/1))` → `kemPub(1,184B)`; lane `hash = SHA256("tacit-chain-address-v1" ‖ A.x ‖ A.y ‖ N.x ‖ N.y ‖ scanPub ‖ kemPub)`.

**From v2 root `r`:**
- **Starfish V2 (`tacit2:`):** see §4 (`v2Seed = prf(r, "tacit-v2-seed")`, `dSeed`, spend/bind/nk/owner, scan, ML-KEM-768, `spendRand`, and `boxRoot = prf(v2Seed, "tacit-v2-box")`).
- **Pool v2 (`tacitp2:`):** shares Suite `1'` path/root and `v2Seed` with Starfish V2 (no separate suite), but uses distinct `tacit-pool-v2-*` labels, so its keys/address do not overlap Starfish V2. Upstream refs: `dapp/pool-v2/keys.js` (`seedFromRoot`, `poolKeys`), `dapp/pool-v2/memo.js`, `dapp/pool-v2/model.js`. From `v2Seed`: `nk = prf64(v2Seed,"tacit-pool-v2-nk") mod r_field`, `npk = h2(NPK; nk,0)`, `scanPriv = prf64(v2Seed,"tacit-pool-v2-scan") mod (n-1)+1`, `ML-KEM-768(prf64(v2Seed,"tacit-pool-v2-kem"))`, `spend = prf(v2Seed,"tacit-pool-v2-spend-rand")`, `depositRoot = prf(v2Seed,"tacit-pool-v2-deposit")`, `depositAt = prf(depositRoot,"tacit-pool-v2-deposit-at" ‖ chainId(32B) ‖ pool(20B))`, `depositRho(k) = prf64(depositAt,"tacit-pool-v2-deposit-rho" ‖ u32be(k)) mod r_field`, `inner = innerOf(npk, depositRho)`, `cache = prf(v2Seed,"tacit-pool-v2-cache" ‖ chainId(32B) ‖ pool(20B))`; Full Address version 1 = `npk(32) ‖ scan(33) ‖ ek(1,184) ‖ checksum(4)`, checksum domain `"tacit-pool-v2-address"`, Address ID domain `"tacit-pool-v2-address-id"`, text `tacitp2:<hex>`.

### Private key representation formats

Private keys are never CID/multibase/IPFS/QR payloads. CIDs and keystore keys describe public addresses and their domain-separated preimages; applying content addressing to a private key would turn a bearer secret into a network lookup item and is forbidden.

| Key | Canonical display | Other representations (research) | Notes |
|---|---|---|---|
| Tacit v1 `k` | 64-char lowercase hex | decimal; Bitcoin WIF (compressed, mainnet) | `k` is a secp256k1 scalar. WIF is a Bitcoin-only encoding of the same scalar, not a Tacit address/wallet format; do not use it for seeds, felts, or unrelated keys. |
| Derived EVM account private key | 64-char lowercase hex | `0x` + 64 hex; decimal | Standard EVM raw private-key form. No WIF. |
| `scanPriv` (v1/v2) | 64-char lowercase hex | decimal; Bitcoin WIF (compressed, mainnet) for secp256k1 scan keys | Same scalar-form caveat as `k`. |
| Box owner private key (v2) | 64-char lowercase hex | `0x` + 64 hex; decimal | EVM-style secp256k1 key; no WIF. |
| Pool `v` / `vInt` | 64-char hex | decimal | secp256k1 field scalars; no WIF. |
| BabyJub `a` / `n` | 32-byte packed hex (`A`/`N` are public points) | decimal field element for raw scalars | BabyJub is not secp256k1; WIF does not apply. |
| KoalaBear felts (spendSecret/bindKey) | space-separated decimal list | raw hex byte view | Field elements, not importable wallet strings. |
| v1/v2 seeds, roots, `nk`, spend randomness, exit/box/deposit roots | raw hex | decimal for 32-byte values | Treat as opaque bearer secrets; no WIF/address encoding. |
| ML-KEM-768 `d‖z` seed / `ek` | hex bytes | - | `d‖z` is secret; `ek` is public. No CID/QR for the secret seed. |

Only public addresses/CIDs and stealth meta-addresses may use QR flows. Raw key cells (private or public) open a key-specific Inspector with no QR button or CID action.

**Standalone app and deferred encoder notes:**
- The standalone research app derives mainnet alpha v1 and Pool v2 rows, including chain `0x08` / EVM-pool PQ `0x10` lanes, full `0x9d` unified address, and `tacitp2:` keys/address from `v2Seed`; signet EVM accounts, chain-wallet operations, and scheme-3 PQ stealth remain outside the demo. See `APP.md`.
- Research docs are not audited wallet code.

## 8. Signing, Taproot & Address-Reuse Edge Review

- **Ledger Taproot nonce disclosure (Dec 11, 2026):** Ledger Bitcoin app versions `< 2.6.0` generated BIP-340 Schnorr nonces from biased raw TRNG/SDK randomness instead of BIP-340 synthetic nonces (`k = int(hash_BIP0340/aux(aux_rand ‖ d ‖ m))` style keyed nonce). Repeated signatures from the same reused Taproot (`bc1p…`) key - researchers reported roughly 50-55 signed inputs - enable Hidden Number Problem / lattice recovery of that private key from public signatures; xpub exposure can extend impact to derived addresses. Fix shipped in Bitcoin app 2.6.0 (Nov 12, 2026) with synthetic nonces/verification; recovery phrases were not leaked; affected users must update and move Taproot funds. Sources: Ledger advisory, SlowMist/Wizardsardine/Galaxy summaries.
- **Tacit-specific amplification:** upstream reuses the same secp256k1 `k` for BTC P2WPKH, BIP-341 Taproot outputs/script-path spends, BIP-352 silent payments, EVM confidential identity, and `poolSeed` (`bp1…`). Recovering a Taproot key that is this `k` therefore compromises **all v1 lanes/pool/chain keys**, not just one Taproot address. v2 root `r` remains isolated only if not derived from/reused with `k` (hardened BIP-39 sibling or separate upstream signature/PRF root).
- **Required mitigations:**
  1. Always use BIP-340 synthetic nonces (private key + message + fresh aux randomness) and verify signatures; never use raw RNG as the sole Schnorr nonce; use deterministic RFC 6979 for ECDSA.
  2. Never reuse one Taproot/Tacit key/address across many spends or many deposits; rotate to a fresh `index'/account'` and sweep funds. A single address may be legitimate for convenience, but ~50 signed inputs from one key is the disclosed failure threshold on vulnerable signers.
  3. Do not use the Tacit `k` at `m/86'/…` or as an additional BIP-86 internal key beyond upstream's own Taproot usage; every extra same-key protocol increases both linkability and signing-exposure surface.
  4. Update hardware/firmware apps; do not sign through untrusted or non-deterministic wallets; never expose xprv/seed or an xpub where not required.
  5. If a Taproot key is suspected leaked, treat all v1 keys derived from the same `k` as compromised (including EVM account/cnote secret/poolSeed/chain seed) and migrate BTC, EVM, and Tacit v1 notes to a fresh account/index; v2 unaffected unless its root is separately exposed.
- **Other signing edges:** ECDSA high-`s`/nonce reuse, BIP-352 shared-secret tag misuse, deterministic `spend_key` reuse across differing plan encodings, and cross-protocol signature replay (same `k` used for ECDSA and Schnorr) are all critical; never use one deterministic nonce across protocols/messages.

## 9. Pinned Vectors - `k = 0x07…07` (`new Uint8Array(32).fill(7)`)

From `tests/tacit-address-pool.mjs`:

```text
V0      = tacit1qqps9xyupdmvk43ew87un0hnrmqxcdtq7vjf6mhfuhvrc4mz2ktwqhm0qdk5lnmv6yyy73yd0mccau2em5n66y5a0pyh3xfuhzwmf8g39kctxq5cns9hdj6k89clmjd77v0vqmp4vrejf8twa8jas0zhvf2edczlduk6e0c7
BP      = bp1qf5rdn2trtk94rqya5637yeqyvp5qllkeztth8dfesrc5x9tvqluqlahm5yyv7km9tq9s9spmdqqukkw46zudgxu7aawem8fyey0kseqh6xr40k26x7ew8zqujenn45kk2kh47aqzxxj3pp8q2rukjss02vszf7eaa
UNIFIED = tacit1qzzs9xyupdmvk43ew87un0hnrmqxcdtq7vjf6mhfuhvrc4mz2ktwqhm0qdk5lnmv6yyy73yd0mccau2em5n66y5a0pyh3xfuhzwmf8g39kctxqngxmx5kxhvt2xqfmf4rufjqgcrgplldjykhww6nnq83gv2kcplcplm0hgggeadk2kqtqtqrk6qpedvat59c6sdeam6ankwjfjgldpjp05v82lv45dajuwype9n88tfdv4d0ta6qyvd9zzzwq58ed9pq75emyyf75
EXPLICIT= tacit1qqrs9xyupdmvk43ew87un0hnrmqxcdtq7vjf6mhfuhvrc4mz2ktwqhm0qdk5lnmv6yyy73yd0mccau2em5n66y5a0pyh3xfuhzwmf8g39kctxq5cns9hdj6k89clmjd77v0vqmp4vrejf8twa8jas0zhvf2edczldupxsdkdfvdwck5vqnkn28cnyq3sxsrl7myfdwua48xq0zsc4dsrlsrlklwss3n6mv4vqkqkq8d5qrj6e6hgt34qmnmh4m8vayny376ryzlgcw47etgmm9cugrjtxwwkj6e267hm5qgc62yyyupg0j62zpafjgjz2hf
sp1q    = sp1qqdk5lnmv6yyy73yd0mccau2em5n66y5a0pyh3xfuhzwmf8g39kctxq5cns9hdj6k89clmjd77v0vqmp4vrejf8twa8jas0zhvf2edczldu3e6xta
bc1q    = bc1q50rtrmj2f8vl9tem8qpfw36ylw5jg9j29e5za5
EVM 0x  = 0x4a62316623ad457f02cdc5d997ded67a383ec569
```

Starfish V2 alpha vector, wallet seed `v2Seed = 0x07…07` (from `contracts/starfish/wallet/src/tests.rs` / WASM; this is the post-`seed_from_root` 32B seed passed to `Wallet`):
- `tacit2:603e6363623c602a9e82c9890ce4b162799a873fab2269c97caae4195971ad31` (short)
- ownerKey `194867931f917c48650abf5d163aa3a32bbf25c35d4e416d34f114d35c1202aa`
- scanPub `0349aeef329bbc7c14fdc0196e7bd03e5cc7091ad57e667b7e551a41e033e0f7e0`
- spend secret felts `114972297 679666205 2062615749 445999138 541355406 880564598 908948928 1737438543`
- bind key felts `1735529567 73867338 2110205090 931777025 565864425 1108492355 1272220913 1815691032`

## 10. References

- Canonical citations (BIP/SLIP/FIPS/EIP/ENSIP/ERC + upstream paths + Ledger advisory): `ADDR.md` §References.
- Upstream `contracts/starfish/wallet/src/keys.rs` rustdoc is the source of truth for v2 labels and deployment/box-root exceptions.
- `HD.md` maps seeds/mnemonic paths to these exact `(k, r)` roots.
