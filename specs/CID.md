# TAC-CID: Tacit CIDv1, Multihash, and Storage Profile

```text
Spec:          TAC-CID
Title:         CIDv1, Multibase, CARv1, IPFS, and Onchain Keystore Profile for Tacit
Type:          Standards Track
Status:        Draft (research profile)
Requires:      TAC-ADDR, TAC-HD, TAC-KEYS
```

## Abstract

This specification defines a compact CIDv1, multihash, multibase, IPFS raw-block, single-block CARv1, and immutable onchain keystore profile for Tacit v1 (`tacit1`), Starfish V2 (`tacit2`), and Pool v2 (`tacitp2`). The canonical default is **`sha2-256` (`0x12`) + `base32` (`b`)**, matching upstream 32-byte Address IDs and standard IPFS `bafkrei…` raw blocks. Alternate hashes (including `keccak-256` `0x1b`) and multibases are documented as secondary definitions.

## Motivation

Starfish V2 and Pool v2 Full Addresses are 1,254 bytes (dominated by the 1,184B ML-KEM-768 encapsulation key), while their 32-byte Address IDs are bare unauthenticated hex hashes. Wrapping the domain-separated preimage in `CIDv1(raw, sha2-256)` provides standard content addressing, offline CARv1 transport, and deterministic, set-once-and-forget EVM storage without changing upstream wire formats.

The key words "MUST", "MUST NOT", "REQUIRED", "SHOULD", "SHOULD NOT", and "MAY" in this document are to be interpreted as described in RFC 2119.

## Specification

### 1. Full Address Input and Domain Preimages

For `tacit2:` and `tacitp2:`, the hashed input **MUST** be the complete 1,254-byte Full Address (`version ‖ key(32) ‖ scanKey(33) ‖ mlKem768Ek(1,184) ‖ checksum(4)`), never the 32-byte `ownerKey` or `npk`. Encoders MUST reject any length other than 1,254 bytes for v2 families.

```text
Starfish V2:  "tacit-v2-address-id" (19B UTF-8) ‖ fullAddress (1,254B) = 1,273B
Pool v2:      "tacit-pool-v2-address-id" (24B UTF-8) ‖ fullPoolV2Address (1,254B) = 1,278B
Tacit v1:     "tacit1-address-id" (17B UTF-8) ‖ rawV1Payload           # research-only
```

With the default `sha2-256`, the v2 Digest CID digest and `bytes32` keystore key equal the upstream `tacit2:<64 hex>` or `tacitp2:<64 hex>` Address ID.

### 2. CIDv1 and Multihash Layout

```text
CIDv1     = 0x01 ‖ codec-varint ‖ multihash
multihash = hash-code-varint ‖ digest-length-varint ‖ digest
```

- **Codec:** `raw` (`0x55`).
- **Digest CID (default lookup form):** `CIDv1(raw, sha2-256(preimage))`.
- **Inline CID (identity payload):** `CIDv1(raw, identity(payload))`, code `0x00` (1,254B length varint `0xe6 0x09`). Carries no digest; decoders MUST validate payload structure and checksum after decoding.
- **Canonical encoding:** Varints MUST be minimal; decoders MUST reject trailing bytes, digest-length mismatches, and non-canonical multibase bits.

| Algorithm | Code | Digest | Status |
|---|---:|---:|---|
| `sha2-256` | `0x12` | 32B | **Canonical default**; matches upstream Address ID, IPFS raw block, EVM precompile |
| `keccak-256` | `0x1b` | 32B | Secondary; native EVM opcode (`KECCAK256`), distinct from NIST `sha3-256` |
| `sha3-256` | `0x16` | 32B | Secondary; fits `bytes32`, distinct from `keccak-256` |
| `blake2b-256` | `0xb220` | 32B | Secondary; fits `bytes32`, varint `0xa0 0xe4 0x02` |
| `sha2-512` | `0x13` | 64B | Secondary; does not fit `bytes32` |

**Family prefixes:** `tacit2<multibase(CIDv1)>`, `tacitp2<multibase(CIDv1)>`, and research-only `tacit1<multibase(CIDv1)>` (over raw Bech32m-decoded payload; Bech32m starts with version word `q`, not a multibase prefix).

### 3. Multibase Encoding

**Default:** `b` (lowercase RFC 4648 base32, no padding): 65 chars for `tacit2` Digest CID, 2,022 chars for Inline CID.

| Prefix | Encoding | Notes |
|---|---|---|
| `b` / `B` | base32 lower / upper (no padding) | **`b` is canonical default**; zero trailing bits |
| `k` / `K` | base36 lower / upper | Big-endian; leading zero bytes -> `0` |
| `f` / `F` | base16 lower / upper hex | Even length; strict case |
| `z` / `u` / `m` | base58btc / base64url / base64 | Unpadded canonical round-trip |

### 4. Storage and Transport Profiles

#### 4.1 IPFS Raw Block

Bare base32 `CIDv1(raw, sha2-256(domain ‖ fullAddress))` (`bafkrei…`, without family prefix) is a standard IPFS raw block.

- Clients MUST recompute the multihash digest and verify domain prefix, inner length (`1,254`), version, keys, ML-KEM modulus, and checksum locally.
- Verified local interop (Kubo 0.43.1): Pool v2 1,278B preimage pins as `bafkreicd3m7266l4722vg45uznwovorhctgolfc7dyqhcj5ey7j3xncgfe` (SHA-256 `43db3faf…4629`).
- Inline CIDs are offline-only and NOT DHT-fetchable.

#### 4.2 CARv1 Transport (`car:base64`)

```text
CARv1 = varint(headerLen) ‖ dag-cbor { version: 1, roots: [tag42(0x00 ‖ CID)] }
        ‖ varint(blockLen) ‖ CID ‖ blockData
text  = "car:" + base64(no padding) of CARv1
```

- Writers MUST use `CIDv1(raw, sha2-256(preimage))` over the domain-prefixed block (1,273B Starfish V2 / 1,278B Pool v2).
- Parsers MUST validate canonical header, root presence, block digest, and reject unsupported multihash codes or trailing bytes.
- A 1,273B block yields ~1,370B CAR (~1,827-char `car:` text), smaller than the 2,022-char base32 Inline CID and 2,508-char hex Full Address.

#### 4.3 Immutable Onchain Keystore (`bytes32 => bytes`)

Content-addressed storage is **permissionless, deterministic, and set-once-and-forget**: no owner role, no mutation, and no deletion. Multi-hash support binds the `multihashCode` (`0x12` default `sha2-256`, `0x1b` `keccak-256`) directly to the domain preimage (`"tacit-v2-address-id"`; use `"tacit-pool-v2-address-id"` for Pool v2).

```solidity
contract TacitV2AddressStore {
    mapping(bytes32 => bytes) private _addresses;
    uint16 public constant MH_SHA2_256   = 0x12; // default (matches upstream Address ID)
    uint16 public constant MH_KECCAK_256 = 0x1b; // native EVM opcode

    event AddressStored(bytes32 indexed key, uint16 indexed multihashCode, bytes whole);

    function setAddress(uint16 multihashCode, bytes calldata whole) external returns (bytes32 key) {
        require(whole.length == 1254, "bad length");
        bytes memory preimage = abi.encodePacked("tacit-v2-address-id", whole);
        if (multihashCode == MH_SHA2_256) {
            key = sha256(preimage);
        } else if (multihashCode == MH_KECCAK_256) {
            key = keccak256(preimage);
        } else {
            revert("unsupported multihash");
        }
        if (_addresses[key].length != 0) return key; // set-once, immutable
        _addresses[key] = whole;
        emit AddressStored(key, multihashCode, whole);
    }

    function getAddress(bytes32 key) external view returns (bytes memory) {
        return _addresses[key];
    }
}
```

- **Why set-once and permissionless:** Because `key` is a cryptographic hash of the preimage, no attacker can squat or overwrite another address's slot. Once stored, bytes remain permanently immutable.
- **Gas:** Writing 1,254B costs ~40 storage slots (~800k gas at 20k/slot) plus event cost. For minimal gas, emit bytes in events/calldata or pin to IPFS and store only the 32B digest.
- **ENS compatibility (`bytes32 => bytes`):** The same `bytes32 => bytes` layout aligns with future ENSIP-9 (`addr(bytes32 node, uint256 coinType)` for `74617`) and resolver lookups; clients resolve the bytes, then verify digest, length, keys, and checksum locally.

## Rationale

- **Default alignment:** Standardizing on `sha2-256` (`0x12`) + `base32` (`b`) guarantees byte-level equality with upstream `tacit2:`/`tacitp2:` Address IDs, IPFS `bafkrei…` raw blocks, and EVM `sha256` precompile checks while keeping `keccak-256` (`0x1b`), `sha3-256`, `blake2b-256`, and `sha2-512` cleanly defined for interop.
- **Interop status (Dec 2026):** `74617` is registered in SLIP-0044, not EIP-155 (`ethereum-lists/chains` 404); no CAIP-2/CAIP-10 namespace is registered; ENSIP-9 `addr(node, 74617)` is binary `bytes` only (`TAC-ADDR` §3), never CID text. Upstream `z0r0z/tacit` @ `18df60f` keeps `tacit_wallet_v2.js` and `tacit_wallet_v2_bg.wasm` byte-identical to `4712c17`.

### Open Research Items

1. **IPFS policy:** production pinning/retrieval services, CAR retention, and private lookup transport.
2. **Registries:** CAIP namespace, EIP-155 `74617`, ENS text-record conventions, and indexer support.
3. **PQ migration:** future ML-DSA/SLH-DSA suite `2'` migration and scheme-3 PQ stealth UX.
4. **Wallet UX:** decoy-passphrase design, zeroization limits, and hardware signer validation.
5. **v1 alt-CID:** `tacit1-address-id` is research-only (no upstream Address ID equivalent).
6. **Upstream drift:** pin cadence and regression-vector refresh for `z0r0z/tacit`.
7. **Future V3:** `tacit3` CIDv1 over 5+ GB ZK prover DAGs vs native `multicodec` entries (`TAC-V3`).

## Test Vectors

- identity CIDv1(`Hello World`): `bafkqac2imvwgy3zak5xxe3de` (base32), `kedeauz8fw1zd6z2chbwtic` (base36).
- sha2-256 CIDv1(`Hello World`): `bafkreiffsgtnic7uebaeuaixgph3pmmq2ywglpylzwrswv5so7m23hyuny`, `k2cwuecrynugkmkr9fh48xgmhy6so0mgkzytt0a3h793n8pqhsir7tke`.
- sha2-256 CIDv1(`0x07` x 32B): `bafkreiclwbxy4tr2o4k5eaovopikuqrxmlsv3k6wdiwaej4puvwmnuuu4a`, `k2cwueajbf4sdjujrp1lbjo1vbpaul26nejw5s6vpvgvgpgxb1p2bxls`.
- sha2-512 CIDv1(`Hello World`): `bafkrgqbmot6rp3np3ahiir5q2rtud3rehn7lotoscsnavmnzerx3ga4c6j7ikpmfqvyz4dthzpna3kupkftrazdblvsfvyt2zmk37mkep5czw`.
- sha3-256 CIDv1(`Hello World`): `bafkrmihbm73i2zld25n3exz2usoct33bfvatkloaaydn47f5mmf3ezs7ke`.
- blake2b-256 CIDv1(`Hello World`): `bafk2bzaceao4af3s5yaxd5pwctdhhy6h7iiqpkgpoj556wtnvwzxt2j4buoqa`.
- Upstream Address ID match (`v2Seed = 0x07…07`, v1 alpha): `CIDv1(raw, sha2-256("tacit-v2-address-id" ‖ fullAddress))` digest equals `tacit2:603e6363…1ad31`.

## Security Considerations

- **No private material:** Private keys, seeds, passphrases, `nk`, spend randomness, and deposit roots MUST NEVER be CID-encoded, published to IPFS, placed in CAR blocks, or stored onchain.
- **Untrusted transport:** Always verify multihash digest, domain prefix, length, curve points, ML-KEM modulus, and checksum locally after fetching from gateways, CAR files, or onchain stores.
- **Lookup privacy:** Public gateway fetches reveal queried CIDs; prefer a local node or private retrieval where metadata privacy matters.
- **Input validation:** Reject invalid mnemonics and mismatched passphrases with no derivation; JS/DOM zeroization is best-effort only (`TAC-KEYS` Security Considerations).

## References

- Canonical citations: `ADDR.md` (`TAC-ADDR` References).
- Multiformats: <https://github.com/multiformats/multiformats> (`CIDv1`, `multihash`, `multibase`, raw codec `0x55`).
- IPFS raw blocks: <https://docs.ipfs.tech/concepts/content-addressing/>; CARv1: <https://ipld.io/specs/transport/car/>.
- CAIP-2 / CAIP-10: <https://github.com/ChainAgnostic/CAIPs/blob/main/CAIPs/caip-2.md>.
- ENSIP-9: <https://github.com/ensdomains/ensips/blob/master/ensips/9.md>.
- Sibling specifications: `HD.md` (`TAC-HD`), `KEYS.md` (`TAC-KEYS`), `V3.md` (`TAC-V3`).
