# Starfish V2 CIDv1, Multihash & Storage Profile (Research)

Status: research profile for the Tacit v2 Full Address (`1,254B`). Upstream `z0r0z/tacit` keeps `tacit2:` + hex as the canonical wire format; this profile adds self-describing CIDv1 encodings, IPFS raw-block storage, and an onchain keystore layout.

## 1. Design Decision: Full Address Input

The input MUST be the **1,254-byte Full Address**, never the 32-byte `ownerKey`. It binds `version ‖ ownerKey(32) ‖ scanKey(33) ‖ mlKem768Ek(1,184) ‖ checksum(4)`. Hashing only `ownerKey` omits scan/KEM fields, allows distinct valid addresses to collide, and diverges from upstream `tacit2:` Address ID semantics.

`tacit2Cid()` rejects inputs other than a 1,254-byte `Uint8Array`. The Digest CID hashes the upstream **domain-separated preimage**:

```text
preimage = "tacit-v2-address-id" (19B UTF-8) ‖ fullAddress (1,254B) = 1,273B
digest   = hash(preimage)   # sha2-256 -> equals upstream tacit2:<64 hex> Address ID
```

With `sha2-256`, the Digest CID digest and `bytes32` keystore key equal the upstream `tacit2:<64 hex>` Address ID.

## 2. CIDv1 Layout

`CIDv1 = 0x01 ‖ codec-varint ‖ multihash`, `multihash = hash-code-varint ‖ digest-length-varint ‖ digest`.

- Codec: **raw** (`0x55`).
- **Digest CID** (lookup hash): `CIDv1(raw, hash(domain ‖ fullAddress))`; with `sha2-256`, its digest equals the upstream `tacit2:<64 hex>` / `tacitp2:<64 hex>` Address ID.
- **Inline CID** (identity payload): `CIDv1(raw, identity(fullAddress))`, multihash code `0x00`, length `1254` (`0xe6 0x09`). Self-contained transport; still validate version, keys, and checksum after decode.
- Varints must be minimal/canonical; trailing bytes, digest-length mismatches, and non-canonical multibase trailing bits are rejected.

Supported multihash algorithms (selectable in the UI):

| algorithm | multihash code | digest | notes |
|---|---:|---:|---|
| `sha2-256` (default) | `0x12` | 32B | equals upstream `tacit2:<64 hex>` Address ID; IPFS raw-block over 1,273B preimage; `bytes32` EVM key (`sha256(abi.encodePacked("tacit-v2-address-id", whole))`) |
| `sha2-512` | `0x13` | 64B | not a `bytes32` key |
| `sha3-256` | `0x16` | 32B | `bytes32` key; distinct from Keccak-256 |
| `blake2b-256` | `0xb220` | 32B | `bytes32` key; varint `0xa0 0xe4 0x02` |

### Tacit v1 (`tacit1`) alt CID

Tacit v1 addresses are Bech32m text over raw payload bytes (`version 0x00 ‖ flags ‖ lanes`). The research alt prefix is `tacit1` + multibase(CID), using the **raw Bech32m-decoded payload** (HRP and Bech32m text checksum are not part of the payload):

```text
preimage   = "tacit1-address-id" (17B) ‖ rawV1Payload
digest CID = "tacit1" + multibase(CIDv1(raw, hash(preimage)))
inline CID = "tacit1" + multibase(CIDv1(raw, identity(rawV1Payload)))
# digest CID is research-only (no upstream tacit1 Address ID equivalent)
```

Routing note: `tacit1` + multibase prefix is distinguished from Bech32m addresses because Tacit v1 Bech32m data starts with the version-0 word `q`, not a multibase prefix. Inline CID (identity) carries no digest/checksum; payload structure (version/flags/lanes/points) is validated on decode, and the Bech32m checksum is not embedded.

### Pool v2 (`tacitp2`) alt CID

Same profile for Pool v2 Full Addresses (Suite `1'` path/`v2Seed`, separate `tacit-pool-v2-*` labels; `HD.md` §5) with domain `"tacit-pool-v2-address-id"` (24B):

```text
preimage   = "tacit-pool-v2-address-id" (24B) ‖ fullPoolV2Address (1,254B) = 1,278B
digest CID = "tacitp2" + multibase(CIDv1(raw, hash(preimage)))
inline CID = "tacitp2" + multibase(CIDv1(raw, identity(fullPoolV2Address)))
# sha2-256 digest CID == upstream tacitp2:<64 hex> Address ID
```

## 3. Multibase

CID bytes are encoded with a multibase prefix; the `tacit2` literal is prepended to the complete multibase string:

```text
tacit2<multibase(CIDv1)>       e.g. tacit2bafkrei…, tacit2k2cwu…
```

| prefix | encoding | canonical rules |
|---|---|---|
| `b` / `B` | base32 RFC4648 lower / upper, no padding | valid unpadded length; zero trailing bits; case matches prefix |
| `k` / `K` | base36 lower / upper, big-endian | leading zero bytes → leading `0` chars |
| `f` / `F` | base16 lower / upper hex | even length; case matches prefix |
| `z` | base58btc | canonical round-trip |
| `u` | base64url, no padding | canonical round-trip |
| `m` | base64, no padding | canonical round-trip |

All decoders reject empty input, unknown prefixes, invalid characters, non-canonical encodings, and non-zero/extra trailing bits. Base32/base36 are compact text defaults (`b` = 65 chars Digest CID including `tacit2`, 2,022 chars Inline CID; `k` = 62 / 1,954 chars).

## 4. Pinned Vectors

Pinned in `../test/tacit-bip39.test.ts`.

- identity CIDv1(`Hello World`): `bafkqac2imvwgy3zak5xxe3de` (base32), `kedeauz8fw1zd6z2chbwtic` (base36).
- Upstream match: for any 1,254B Full Address, `CIDv1(raw, sha2-256)` digest of `"tacit-v2-address-id" ‖ fullAddress` equals `tacit2:<64 hex>` Address ID (`v2Seed=0x07…07`, v1 → `tacit2:603e6363…1ad31`). Pool v2 follows the same rule with `"tacit-pool-v2-address-id"` and `tacitp2:<64 hex>`.
- sha2-256 CIDv1(`Hello World`): `bafkreiffsgtnic7uebaeuaixgph3pmmq2ywglpylzwrswv5so7m23hyuny`, `k2cwuecrynugkmkr9fh48xgmhy6so0mgkzytt0a3h793n8pqhsir7tke`.
- sha2-256 CIDv1(`0x07` × 32B): `bafkreiclwbxy4tr2o4k5eaovopikuqrxmlsv3k6wdiwaej4puvwmnuuu4a`, `k2cwueajbf4sdjujrp1lbjo1vbpaul26nejw5s6vpvgvgpgxb1p2bxls`.
- sha2-512 CIDv1(`Hello World`): `bafkrgqbmot6rp3np3ahiir5q2rtud3rehn7lotoscsnavmnzerx3ga4c6j7ikpmfqvyz4dthzpna3kupkftrazdblvsfvyt2zmk37mkep5czw`.
- sha3-256 CIDv1(`Hello World`): `bafkrmihbm73i2zld25n3exz2usoct33bfvatkloaaydn47f5mmf3ezs7ke`.
- blake2b-256 CIDv1(`Hello World`): `bafk2bzaceao4af3s5yaxd5pwctdhhy6h7iiqpkgpoj556wtnvwzxt2j4buoqa`.

## 5. Long-Address Storage & Transport

### IPFS (content-addressed block)

For `sha2-256` + raw codec, the **bare base32 CID** (`bafkrei…`, i.e. the Digest CID without the `tacit2` prefix) is a standard IPFS CIDv1 over the **1,273-byte domain-separated preimage** `"tacit-v2-address-id" ‖ fullAddress`. Its digest equals the upstream `tacit2:<64 hex>` Address ID.

```text
block bytes = "tacit-v2-address-id" (19B) ‖ wholeAddress(1,254B) = 1,273B
cid         = CIDv1(raw, sha2-256(block)) = bafkrei…
retrieve    = /ipfs/<cid> (or CAR / pinning service), then verify:
              1. CIDv1 parses; codec raw; multihash matches bytes
              2. block starts with 19-byte domain prefix; inner length == 1,254
              3. version/scan-key/KEM/checksum valid
```

Operational rules:
- **Pin/archive before sharing:** pinning service or local node pin; a bare CID is a lookup key, not a persistence promise. Export a CARv1 (below) for offline/archival handoff.
- **Local gateway test (verified):** on IPFS Desktop/Kubo 0.43.1 with API `http://127.0.0.1:5001` and gateway `http://127.0.0.1:8080`, `bun run ipfs:smoke` (`scripts/ipfs-smoke.ts`) adds+pins the deterministic Pool v2 1,278-byte preimage (`bafkreicd3m7266l4722vg45uznwovorhctgolfc7dyqhcj5ey7j3xncgfe`), confirms `pin/ls` recursive, and retrieves it via `/ipfs/<cid>` with exact bytes/SHA-256 (`43db3faf…4629`). Defaults are those ports; override with `IPFS_API`/`IPFS_GATEWAY` (or `TACIT_IPFS_*`). Unpin with `POST /api/v0/pin/rm?arg=<cid>`.
- **Verify locally:** gateways are untrusted transport; always recompute the multihash and validate the address layout/checksum. Lookup queries leak which CID is being fetched; use local/IPFS node or private retrieval when lookup privacy matters.
- **Inline CID** embeds the payload for offline/self-contained transport; it is not DHT-fetchable. Use Digest CID for DHT/IPFS and Inline CID for self-contained QR/file transport.

### CARv1 transport (`car:base64`)

`src/lib.ts` implements a deterministic single-block CARv1 writer/parser for the domain preimage block (1,273B Starfish V2 / 1,278B Pool v2; so the CAR root CID equals the IPFS/short CID and carries upstream short digest):

```text
CARv1 = varint(headerLen) ‖ dag-cbor { version: 1, roots: [tag42(0x00 ‖ CID)] }
        ‖ varint(blockLen) ‖ CID ‖ blockData
text  = "car:" + base64(no padding) of CARv1
```

- Writer uses `CIDv1(raw, sha2-256(preimage))`; parser validates canonical header, root presence, block digest, and trailing/truncated data, and rejects block CIDs using unsupported multihash codes (unverifiable). Inspector accepts both domain-prefixed preimages for Starfish V2/Pool v2 and a legacy raw 1,254B address block, stripping the domain when present and recursing into the corresponding address validator.
- A 1,273-byte preimage block produces a ~1,370-byte CAR (~1,827-char `car:` text) versus 2,022-char long base32 CID / 2,508-char hex. Inspector accepts `car:` and recurses into the embedded address.
- **QR transport:** not part of the CID/storage encoding; the standalone app's QR behavior is specified in `APP.md` §4.

### Onchain keystore: `bytes32 => bytes`

A contract mapping keyed by the 32-byte multihash digest, storing the whole address bytes:

```solidity
contract TacitV2AddressStore {
    mapping(bytes32 => bytes) private _addresses;
    mapping(bytes32 => bool) public revoked;
    address public owner;
    event AddressStored(bytes32 indexed key, bytes whole, address indexed writer);
    event AddressRevoked(bytes32 indexed key);

    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }

    // sha2-256 variant: key MUST equal upstream short hash; standardize on sha2-256 for EVM verification
    function setAddress(bytes32 key, bytes calldata whole) external onlyOwner {
        require(whole.length == 1254, "bad length");
        require(sha256(abi.encodePacked("tacit-v2-address-id", whole)) == key, "bad digest");
        _addresses[key] = whole;
        revoked[key] = false;
        emit AddressStored(key, whole, msg.sender);
    }

    function revoke(bytes32 key) external onlyOwner {
        delete _addresses[key];
        revoked[key] = true;
        emit AddressRevoked(key);
    }

    function getAddress(bytes32 key) external view returns (bytes memory) {
        return _addresses[key];
    }
}
```

- **Key = digest, not identity:** key is `cid.digest` (32B) = `hash("tacit-v2-address-id" ‖ whole)` from `sha2-256` (recommended, matches upstream `tacit2:<hash>`), `sha3-256`, or `blake2b-256`. EVM has a `sha256` precompile, so only `sha2-256` is trustlessly self-verifiable onchain via `sha256(abi.encodePacked("tacit-v2-address-id", whole))`; the other 32B digests need client verification or a contract that recomputes them. `sha2-512` (64B) does not fit `bytes32`.
- **Access/rotation:** writes should be owner/role-gated or signature-authorized to prevent digest-squatting; emits `AddressStored`/`AddressRevoked`. The key is address-content-derived, so rotation creates a new key (fresh `account'/index'`), while revoke/delete is explicit.
- **Gas:** writing 1,254 bytes costs ~40 storage slots (~800k gas at 20k/gas-slot) plus event/log cost; when cost matters store only the 32B digest (or IPFS CID) onchain and emit/archive bytes in calldata/events/IPFS. Reading is one `eth_call`.
- Client resolution: parse short CID → `bytes32 digest` → `getAddress(key)` → verify `hash("tacit-v2-address-id" ‖ whole)==digest`, length 1,254, version/scan/KEM checks, and checksum before use.

## 6. Interop Findings (checked Dec 2026)

- **EIP-155 chain registry:** `ethereum-lists/chains` has no `_data/chains/eip155-74617.json` (direct raw check returns 404); `74617` is registered as SLIP-0044 TAC but is not an EIP-155 chain entry. Treat `eip155:74617:…` as a proposal requiring collision review before any registration.
- **CAIP:** CAIP-2 syntax is `namespace + ":" + reference` with namespace `[-a-z0-9]{3,8}` and reference `[-_a-zA-Z0-9]{1,32}`; CAIP-10 is `<namespace>:<reference>:<account_address>`. No registered Tacit namespace was found; colon-free `tacit2b…`/`tacit2k…` forms remain a UX proposal, not a standard.
- **ENSIP-9:** `addr(bytes32 node, uint256 coinType) returns (bytes memory)` returns native binary format (not text); `setAddr(bytes32,uint256,bytes)` and `AddressChanged` event are the resolver interface. For Tacit `74617`, store raw `32B`/`1,254B` bytes as documented in `ADDR.md`; CID text would require a separate text record and must not be published as the ENSIP-9 binary value.
- **Hash agility:** every Digest CID uses the same 19-byte `"tacit-v2-address-id"` preimage with the selected hash; with `sha2-256` it matches upstream `tacit2:<64 hex>` Address ID exactly. The chosen multihash is encoded in the CID and displayed as digest/`bytes32` key; it is lookup metadata, not part of upstream address version/layout. For canonical/onchain use standardize `sha2-256`; alternate hashes remain research/inspection options. Inline CID (identity) ignores digest choice (it embeds the Full Address bytes).
- **Pool v2 / stealth:** upstream Pool v2 uses Poseidon2 BLS12-381 labels over the same `v2Seed`; its Full Address is `tacitp2:` v1 with `npk ‖ scan ‖ ek ‖ checksum`, Address ID domain `tacit-pool-v2-address-id`. `dapp/stealth-withdraw.js` confirms scheme-1 `st:eth:` meta is two compressed secp256k1 keys (scheme 3 ERC-8441 PQ meta is 1,250B). Pool v2 keys/address vector matches upstream `pool-v2-wallet.test.mjs` deposit-0 vector; scheme-1 meta parsing/one-time derivation helpers live in `../src/lib.ts`.
- **Upstream pin:** `z0r0z/tacit` `main` moved to `18df60f` (28 commits after `4712c17`: docs/Starfish UI/move files, no key/address/vendor changes); `tacit_wallet_v2.js` / `tacit_wallet_v2_bg.wasm` SHA-256 values remain byte-identical, and deployment vectors from `contracts/starfish/wallet/src/tests.rs` are pinned in tests.
- **Wallet UX/security boundaries:** invalid mnemonics and mismatched passphrases are rejected with no derivation; passphrase plausibility/decoy UX is a design question (not implemented); browser JS/DOM zeroization is best-effort only; hardware signer checks require the signer app/firmware path (Ledger `<2.6.0` nonce advisory in `KEYS.md` §8).

## 7. Standalone App

UI, Inspector routing/validation, QR, PWA/offline behavior, and responsive rules are specified in `APP.md`.

## 8. Remaining Open Research

1. **IPFS operational policy:** choose production pinning/retrieval service(s), CAR archive retention, and private lookup transport beyond the verified local Kubo gateway smoke test.
2. **Registry choices:** whether to pursue CAIP namespace, EIP-155 chain ID `74617`, or ENS text-record conventions, plus collision review; indexer support for `tacit2`/`tacitp2`/CID forms.
3. **Post-quantum v1 migration:** design a future ML-DSA/SLH-DSA suite `2'` migration from compromised classical `k` without address linkability; scheme-3 PQ stealth UX/verification.
4. **Passphrase/wallet UX:** decoy/plausible-passphrase design, memory/DOM zeroization limits, hardware signer checks, and safe copy/QR flows.
5. **v1 alt-CID upstream semantics:** `tacit1-address-id` is an invented research domain (no upstream Address ID); decide whether to propose one, and test cross-wallet/HRP handling for `tacit1` CID prefix vs Bech32m text.
6. **Upstream drift:** pin cadence and regression-vector refresh for `z0r0z/tacit` WASM/glue and any new lanes/address registries.
7. **Future V3 / large artifacts:** `tacit3` CIDv1 over 5+ GB ZK prover DAGs vs native `multicodec` table entries; see `V3.md`.

## 9. References

- Canonical BIP/SLIP/FIPS/EIP/ENSIP/Tacit citations: `ADDR.md` §References.
- multiformats: <https://github.com/multiformats/multiformats> (`CIDv1`, `multihash`, `multibase`, raw codec `0x55`, multihash table).
- IPFS CIDv1 raw blocks: <https://docs.ipfs.tech/concepts/content-addressing/>; CAR: <https://ipld.io/specs/transport/car/>.
- CAIP-2: <https://github.com/ChainAgnostic/CAIPs/blob/main/CAIPs/caip-2.md>; CAIP-10: `caip-10.md`.
- ENSIP-9: <https://github.com/ensdomains/ensips/blob/master/ensips/9.md>.
- ERC-5564 / ERC-6538 / ERC-8441: stealth meta-addresses, registry, and PQ stealth.
- Implementation: `../src/lib.ts` (multiformats/CAR/stealth helpers), `../src/qr.ts` (QR), `../src/app.ts` (UI), `../src/tac-codec.ts` (standalone codec mirror), `../vendor/poseidon2-bls*.js` (Pool v2 Poseidon2); tests in `../test/tacit-bip39.test.ts`; app spec in `APP.md`; future outlook in `V3.md`.
