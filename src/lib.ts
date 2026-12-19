export type HashName = 'sha2-256' | 'sha2-512' | 'sha3-256' | 'blake2b-256'
export type MbPrefix = 'b' | 'B' | 'k' | 'K' | 'f' | 'F' | 'z' | 'u' | 'm'
export type EvmAccount = { priv: bigint; address: string }
export type PoolWallet = { v: bigint; vInt: bigint; a: bigint; n: bigint; V: Uint8Array; A: Uint8Array; N: Uint8Array; exitRoot: Uint8Array; address: Uint8Array }
export type V1Suite = { path: string; k: Uint8Array; spendPub: Uint8Array; scanPriv: bigint; scanPub: Uint8Array | null; poolSeed: Uint8Array; pool: PoolWallet; chainHash: Uint8Array; chainSeed: Uint8Array; pqHash: Uint8Array | null; addr85: string | null; addr9d: string | null; addr03: string | null; addr07: string | null; addr81: string | null; bp1: string; sp1q: string | null; bc1q: string; evmAccount: EvmAccount; cnoteSecret: Uint8Array; cnoteOwner: Uint8Array }
export type V2Keys = { path: string; v2Seed: Uint8Array; scanPriv: bigint; scanPub: Uint8Array; kemSeed: Uint8Array; kemEk: Uint8Array; spendSecret: bigint[]; bindKey: bigint[]; spendRand: Uint8Array; boxRoot: Uint8Array; box0Priv: bigint; box0Pub: Uint8Array; box0Evm: string }
export type V2Derived = V2Keys & { r: Uint8Array; pqHash: Uint8Array }
export type V2DeploymentKeys = V2Keys & { chainBinding: Uint8Array; dSeed: Uint8Array }
export type PoolV2Deployment = { chainId: number | bigint; pool: string }
export type PoolV2Keys = { nk: bigint; npk: bigint; scanPriv: bigint; scan: Uint8Array; ek: Uint8Array; spend: Uint8Array; depositRoot: Uint8Array; depositAt: Uint8Array | null; cache: Uint8Array | null; depositRho: (k: number) => bigint; depositInner: (k: number) => bigint; wholeBytes: Uint8Array; address: string; short: string }
export type StealthMeta = { PSpend: string; PView: string; meta: string; scheme: 1 }
export type StealthOneTime = { stealthAddress: string; ephemeralPublicKey: string; viewTag: string }
export type CidInfo = { codec: number; hashCode: number; digest: Uint8Array }
export type HashAlgo = { code: number; digest: number; fn: (data: Uint8Array) => Uint8Array }
export type CarBlock = { cid: Uint8Array; data: Uint8Array; parsed: CidInfo }
export type CarV1 = { version: 1; roots: Uint8Array[]; blocks: CarBlock[] }

/**
 * Tacit v1/v2 + Pool v2 pure primitives and multiformats helpers.
 *
 * Reference specs: ../specs/HD.md (BIP-39/32 profile), ../specs/KEYS.md (upstream
 * key map + Pool v2/stealth), ../specs/ADDR.md (address codecs), ../specs/CID.md
 * (CIDv1, multibase/multihash, IPFS/CARv1, onchain keystore).
 */
import { generateMnemonic, mnemonicToSeedSync, validateMnemonic } from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english'
import { HDKey } from '@scure/bip32'
import { secp256k1 } from '@noble/curves/secp256k1'
import { sha256, sha512 } from '@noble/hashes/sha2'
import { keccak_256, sha3_256 } from '@noble/hashes/sha3'
import { blake2b } from '@noble/hashes/blake2'
import { ripemd160 } from '@noble/hashes/ripemd160'
import { hmac } from '@noble/hashes/hmac'
import { bytesToHex, hexToBytes, concatBytes, utf8ToBytes } from '@noble/hashes/utils'
import { bech32, bech32m, base58, base64nopad, base64urlnopad } from '@scure/base'
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js'
import { R as POOL_V2_R, h2 as poolH2, TAG as POOL_V2_TAG } from '../vendor/poseidon2-bls.js'

const N = secp256k1.CURVE.n
const KOALABEAR = 0x7f000001n
const LIMIT = false // match upstream Tacit: no length cap (disables @scure/base's 90-char default)
const SP_LIMIT = 1023 // BIP-352 recommends 1023 chars for silent-payment addresses
const COIN_TYPE = 74617
const TACIT_HRPS = { tacit: 'mainnet', tactt: 'signet', tacrt: 'regtest' }
const POOL_HRPS = { bp: 'mainnet', tbp: 'signet' }
const SP_HRPS = { sp: 'mainnet', tsp: 'testnet/signet', sprt: 'regtest' }

const bytesToBig = (b: Uint8Array): bigint => BigInt('0x' + bytesToHex(b))
const bigTo32 = (x: bigint): Uint8Array => hexToBytes(x.toString(16).padStart(64, '0'))
const u32be = (i: number): Uint8Array => new Uint8Array([(i >>> 24) & 0xff, (i >>> 16) & 0xff, (i >>> 8) & 0xff, i & 0xff])
const modN = (x: bigint): bigint => ((x % N) + N) % N
const evmOf = (pubUncompressed: Uint8Array): string => `0x${bytesToHex(keccak_256(pubUncompressed.slice(1)).slice(-20))}`
const toValidScalar = (bytes: Uint8Array): bigint => {
  let s = bytesToBig(bytes) % N
  if (s === 0n) s = bytesToBig(sha256(concatBytes(bytes, new Uint8Array([1])))) % N || 1n
  return s
}
// upstream dapp/evm-account.js deriveEvmAccount(tacitPriv, network)
/** Derive the per-network EVM account (upstream dapp/evm-account.js). @param {Uint8Array} k @param {string} [network] @returns {EvmAccount} */
const deriveEvmAccount = (k: Uint8Array, network = 'mainnet'): EvmAccount => {
  const priv = toValidScalar(sha256(concatBytes(utf8ToBytes('tacit-evm-account-v1'), utf8ToBytes(network), k)))
  return { priv, address: evmOf(secp256k1.getPublicKey(bigTo32(priv), false)) }
}
const shaDom = (tag: string, ...parts: Uint8Array[]): Uint8Array => sha256(concatBytes(utf8ToBytes(tag), ...parts))
const be32 = (x: bigint): Uint8Array => {
  let v = BigInt(x); const out = new Uint8Array(32)
  for (let i = 31; i >= 0; i--) { out[i] = Number(v & 0xffn); v >>= 8n }
  return out
}
// upstream dapp/evm-pool-pq.js pqKeys(root): root is v2 root r, not v2Seed
/** Derive EVM-pool PQ keys from the v2 root r (upstream dapp/evm-pool-pq.js). @param {Uint8Array} root @returns {{ ek: Uint8Array, hash: Uint8Array }} */
const evmPoolPq = (root: Uint8Array): { ek: Uint8Array; hash: Uint8Array } => {
  const h = (tag, x = new Uint8Array()) => hmac(sha256, root, concatBytes(utf8ToBytes(tag), x))
  const kem = ml_kem768.keygen(concatBytes(h('tacit-evm-pool-kem-v1', Uint8Array.of(0)), h('tacit-evm-pool-kem-v1', Uint8Array.of(1))))
  return { ek: kem.publicKey, hash: sha256(concatBytes(utf8ToBytes('tacit-evm-pool-kem-v1'), kem.publicKey)) }
}
// upstream dapp/tacit-chain-lane.js chainLane(k) / tacit-chain-wallet.js address hash
/** Derive the legacy chain lane hash from v1 key k (upstream dapp/tacit-chain-lane.js). @param {Uint8Array} k @returns {{ seed: Uint8Array, hash: Uint8Array }} */
const chainLaneHash = (k: Uint8Array): { seed: Uint8Array; hash: Uint8Array } => {
  const seed = hmac(sha256, k, utf8ToBytes('tacit-chain-seed-v1'))
  const a = hsL('tacit-btc-pool-zk-wallet-spend-v1', 'mainnet', seed) % L_BJJ
  const n = hsL('tacit-btc-pool-zk-wallet-nk-v1', 'mainnet', seed) % L_BJJ
  const Apt = mulB8(a), Npt = mulB8(n)
  const wideScalar = (tag) => {
    const m = concatBytes(utf8ToBytes(tag), seed)
    const w = concatBytes(sha(m, Uint8Array.of(0)), sha(m, Uint8Array.of(1)))
    return (bytesToBig(w) % (N - 1n)) + 1n
  }
  const scan = wideScalar('tacit-chain-memo-scan-v1')
  const scanPub = secp256k1.getPublicKey(be32(scan), true)
  const kemSeed = concatBytes(
    shaDom('tacit-chain-memo-kem-v1', seed, Uint8Array.of(0)),
    shaDom('tacit-chain-memo-kem-v1', seed, Uint8Array.of(1)),
  )
  const kemPub = ml_kem768.keygen(kemSeed).publicKey
  const addrBytes = concatBytes(be32(Apt[0]), be32(Apt[1]), be32(Npt[0]), be32(Npt[1]), scanPub, kemPub)
  return { seed, hash: sha256(concatBytes(utf8ToBytes('tacit-chain-address-v1'), addrBytes)) }
}

// prf(key, label, parts…) = HMAC-SHA256(key, label ‖ parts…)
const prf = (key: Uint8Array, label: string, ...parts: Uint8Array[]): Uint8Array => hmac(sha256, key, concatBytes(utf8ToBytes(label), ...parts))
// prf64(key, label, ...parts) = prf(key, label ‖ parts ‖ 0x00) ‖ prf(key, label ‖ parts ‖ 0x01)
const prf64 = (key: Uint8Array, label: string, ...parts: Uint8Array[]): Uint8Array => concatBytes(
  prf(key, label, ...parts, new Uint8Array([0])),
  prf(key, label, ...parts, new Uint8Array([1])),
)
const wideToScalar = (w: Uint8Array): bigint => (bytesToBig(w) % (N - 1n)) + 1n
const taggedHash = (tag: string, msg: Uint8Array): Uint8Array => {
  const th = sha256(utf8ToBytes(tag))
  return sha256(concatBytes(th, th, msg))
}
const tacit1 = (flags: number, ...lanes: Uint8Array[]): string =>
  bech32m.encode('tacit', bech32m.toWords(concatBytes(new Uint8Array([0x00, flags]), ...lanes)), LIMIT)

// ── BabyJubJub (projective add-2008-bbjlp) ──
const P_FR = 21888242871839275222246405745257275088548364400416034343698204186575808495617n
const ORDER_BJJ = 21888242871839275222246405745257275088614511777268538073601725287587578984328n
const L_BJJ = ORDER_BJJ / 8n
const BASE8 = [
  5299619240641551281634865583518297030282874472190772894086521144482721001553n,
  16950150798460657717958625567821834550301663161624707787222815936182638968203n,
]
const A_TE = 168700n, D_TE = 168696n
const PM1D2 = (P_FR - 1n) / 2n
type ProjPt = [bigint, bigint, bigint]
const fm = (x: bigint): bigint => { const r = x % P_FR; return r < 0n ? r + P_FR : r }
function pAdd([X1, Y1, Z1]: ProjPt, [X2, Y2, Z2]: ProjPt): ProjPt {
  const A = fm(Z1 * Z2), B = fm(A * A), C = fm(X1 * X2), D = fm(Y1 * Y2)
  const E = fm(D_TE * C % P_FR * D), F = fm(B - E), G = fm(B + E)
  return [fm(A * F % P_FR * fm((X1 + Y1) * (X2 + Y2) - C - D)), fm(A * G % P_FR * fm(D - A_TE * C)), fm(F * G)]
}
function inv(x: bigint): bigint {
  let [a, b, u, v] = [fm(x), P_FR, 1n, 0n]
  while (a !== 0n) { const q = b / a; [a, b] = [b - q * a, a]; [u, v] = [v - q * u, u] }
  return fm(v)
}
const toAffine = ([X, Y, Z]: ProjPt): [bigint, bigint] => { const zi = inv(Z); return [fm(X * zi), fm(Y * zi)] }
const B8_TABLE: ProjPt[] = (() => {
  const t: ProjPt[] = [[BASE8[0], BASE8[1], 1n]]
  for (let i = 1; i < 253; i++) t.push(pAdd(t[i - 1], t[i - 1]))
  return t
})()
const mulB8 = (k: bigint): [bigint, bigint] => {
  let e = BigInt(k) % L_BJJ, r: ProjPt = [0n, 1n, 1n]
  for (let i = 0; e > 0n; i++, e >>= 1n) if (e & 1n) r = pAdd(r, B8_TABLE[i])
  return toAffine(r)
}
const packPoint = (P: [bigint, bigint]): Uint8Array => {
  const buf = new Uint8Array(32)
  let v = P[1]
  for (let i = 0; i < 32; i++) { buf[i] = Number(v & 0xffn); v >>= 8n }
  if (P[0] > PM1D2) buf[31] |= 0x80
  return buf
}
// Validate a compressed BabyJubJub point (32B little-endian y + sign bit in byte 31 MSB).
const powMod = (b: bigint, e: bigint, m: bigint): bigint => { let r = 1n; b %= m; while (e > 0n) { if (e & 1n) r = r * b % m; b = b * b % m; e >>= 1n } return r }
/** Check that 32 packed bytes decode to a point on BabyJubJub. @param {Uint8Array} packed @returns {boolean} */
const isValidBabyJubPacked = (packed: Uint8Array): boolean => {
  if (!(packed instanceof Uint8Array) || packed.length !== 32) return false
  const sign = (packed[31] >> 7) & 1
  const yBytes = Uint8Array.from(packed)
  yBytes[31] &= 0x7f
  const y = bytesToBig(yBytes.slice().reverse())
  if (y >= P_FR) return false
  const y2 = y * y % P_FR
  const den = (A_TE - D_TE * y2 % P_FR + P_FR) % P_FR
  if (den === 0n) return false
  const x2 = (1n - y2 + P_FR) % P_FR * inv(den) % P_FR
  if (x2 === 0n) return sign === 0
  return powMod(x2, (P_FR - 1n) / 2n, P_FR) === 1n
}
/** Encode a 32-byte secp256k1 private key as Bitcoin WIF (research representation; Bitcoin-specific). @param {Uint8Array} key @param {{compressed?: boolean, network?: 'mainnet'|'testnet'}} [opts] @returns {string} */
const wifEncode = (key: Uint8Array, { compressed = true, network = 'mainnet' }: { compressed?: boolean; network?: 'mainnet' | 'testnet' } = {}): string => {
  if (!(key instanceof Uint8Array) || key.length !== 32) throw new Error('wif: private key must be 32 bytes')
  if (network !== 'mainnet' && network !== 'testnet') throw new Error(`wif: unsupported network '${network}'`)
  const payload = concatBytes(Uint8Array.of(network === 'testnet' ? 0xef : 0x80), key, compressed ? Uint8Array.of(1) : new Uint8Array())
  return base58.encode(concatBytes(payload, sha256(sha256(payload)).subarray(0, 4)))
}
const asBytes = (x: string | Uint8Array): Uint8Array => (typeof x === 'string' ? utf8ToBytes(x) : x)
const sha = (...parts: (string | Uint8Array)[]): Uint8Array => sha256(concatBytes(...parts.map(asBytes)))
const wide = (tag: string, ...parts: (string | Uint8Array)[]): bigint => {
  const m = concatBytes(asBytes(tag), ...parts.map(asBytes))
  return bytesToBig(concatBytes(sha(m, new Uint8Array([0])), sha(m, new Uint8Array([1]))))
}
const hsL = (tag: string, ...parts: (string | Uint8Array)[]): bigint => {
  const x = wide(tag, ...parts) % L_BJJ
  if (x === 0n) throw new Error('hsL: zero scalar')
  return x
}
const kk = (...parts: Uint8Array[]): Uint8Array => keccak_256(concatBytes(...parts))
const Hs = (...parts: Uint8Array[]): bigint => {
  const s = modN(bytesToBig(kk(...parts)))
  if (s === 0n) throw new Error('Hs reduced to zero')
  return s
}
function poolWalletFromSeed(seed: Uint8Array): PoolWallet {
  const net = utf8ToBytes('mainnet')
  const v = Hs(utf8ToBytes('tacit-btc-pool-wallet-view-v1'), net, seed)
  const vInt = Hs(utf8ToBytes('tacit-btc-pool-wallet-view-internal-v1'), net, seed)
  const a = hsL('tacit-btc-pool-zk-wallet-spend-v1', 'mainnet', seed)
  const n = hsL('tacit-btc-pool-zk-wallet-nk-v1', 'mainnet', seed)
  const exitRoot = kk(utf8ToBytes('tacit-btc-pool-wallet-exit-v1'), net, seed)
  const V = secp256k1.ProjectivePoint.BASE.multiply(v).toRawBytes(true)
  const A = packPoint(mulB8(a % L_BJJ))
  const Nk = packPoint(mulB8(n % L_BJJ))
  return { v, vInt, a, n, V, A, N: Nk, exitRoot, address: concatBytes(V, A, Nk) }
}
const bp1 = (addressBytes: Uint8Array): string => bech32m.encode('bp', bech32m.toWords(addressBytes), LIMIT)
const sp1q = (scanPub: Uint8Array, spendPub: Uint8Array): string =>
  bech32m.encode('sp', [0, ...bech32m.toWords(concatBytes(scanPub, spendPub))], SP_LIMIT)
const bc1q = (spendPub: Uint8Array): string =>
  bech32.encode('bc', [0, ...bech32.toWords(ripemd160(sha256(spendPub)))])


// ── multiformats: varint + CIDv1 + multihash + multibase (specs/CID.md) ──
const varintEncode = (n: number): Uint8Array => {
  let v = n
  const out: number[] = []
  do {
    let b = v % 128
    v = Math.floor(v / 128)
    if (v) b |= 0x80
    out.push(b)
  } while (v)
  return new Uint8Array(out)
}
const varintDecode = (bytes: Uint8Array, off = 0): [number, number] => {
  let v = 0, shift = 0, i = off
  for (;;) {
    if (i >= bytes.length) throw new Error('varint: truncated')
    const b = bytes[i++]
    v += (b & 0x7f) * 2 ** shift
    if (!(b & 0x80)) return [v, i]
    shift += 7
    if (shift > 49) throw new Error('varint: too long')
  }
}
const B32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567'
const B36_ALPHABET = '0123456789abcdefghijklmnopqrstuvwxyz'
// RFC4648 bit-stream packing (power-of-two alphabets, e.g. base32)
const b32Encode = (bytes: Uint8Array): string => {
  let out = '', acc = 0, nbits = 0
  for (const byte of bytes) {
    acc = ((acc << 8) | byte) & 0xfffff
    nbits += 8
    while (nbits >= 5) {
      nbits -= 5
      out += B32_ALPHABET[(acc >>> nbits) & 0x1f]
    }
    acc &= (1 << nbits) - 1
  }
  if (nbits) out += B32_ALPHABET[(acc << (5 - nbits)) & 0x1f]
  return out
}
const b32Decode = (str: string): Uint8Array => {
  const rem = str.length % 8
  if (rem === 1 || rem === 3 || rem === 6) throw new Error('base32: invalid padded length')
  let acc = 0, nbits = 0
  const out: number[] = []
  for (const c of str) {
    const d = B32_ALPHABET.indexOf(c)
    if (d < 0) throw new Error(`base32: invalid character '${c}'`)
    acc = ((acc << 5) | d) & 0xfffff
    nbits += 5
    if (nbits >= 8) {
      nbits -= 8
      out.push((acc >>> nbits) & 0xff)
    }
    acc &= (1 << nbits) - 1
  }
  if (nbits > 0 && acc !== 0) throw new Error('base32: non-zero trailing bits')
  return new Uint8Array(out)
}
// bigint base conversion (non-power-of-two alphabets, e.g. base36); leading zero bytes map to the zero digit each (base58-style)
const baseEncode = (bytes: Uint8Array, alphabet: string): string => {
  const radix = BigInt(alphabet.length)
  let zeros = 0
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++
  let x = bytes.length ? bytesToBig(bytes) : 0n
  let out = ''
  while (x > 0n) {
    out = alphabet[Number(x % radix)] + out
    x /= radix
  }
  return alphabet[0].repeat(zeros) + out
}
const baseDecode = (str: string, alphabet: string): Uint8Array => {
  const radix = BigInt(alphabet.length)
  let zeros = 0
  while (zeros < str.length && str[zeros] === alphabet[0]) zeros++
  let x = 0n
  for (const c of str) {
    const d = alphabet.indexOf(c)
    if (d < 0) throw new Error(`base${alphabet.length}: invalid character '${c}'`)
    x = x * radix + BigInt(d)
  }
  let hex = x.toString(16)
  if (hex.length % 2) hex = '0' + hex
  const body = x === 0n ? new Uint8Array() : hexToBytes(hex)
  const out = new Uint8Array(zeros + body.length)
  out.set(body, zeros)
  return out
}
const MB_CODECS = {
  b: { label: 'base32 RFC4648 lowercase (no padding)', encode: b32Encode, decode: b32Decode },
  B: {
    label: 'base32 RFC4648 uppercase (no padding)',
    encode: (bytes) => b32Encode(bytes).toUpperCase(),
    decode: (s) => {
      if (s !== s.toUpperCase()) throw new Error('base32: uppercase expected')
      return b32Decode(s.toLowerCase())
    },
  },
  k: {
    label: 'base36 lowercase',
    encode: (bytes) => baseEncode(bytes, B36_ALPHABET),
    decode: (s) => baseDecode(s, B36_ALPHABET),
  },
  K: {
    label: 'base36 uppercase',
    encode: (bytes) => baseEncode(bytes, B36_ALPHABET).toUpperCase(),
    decode: (s) => {
      if (s !== s.toUpperCase()) throw new Error('base36: uppercase expected')
      return baseDecode(s.toLowerCase(), B36_ALPHABET)
    },
  },
  f: {
    label: 'base16 lowercase',
    encode: (bytes) => bytesToHex(bytes),
    decode: (s) => {
      if (s.length % 2 || !/^[0-9a-f]*$/.test(s)) throw new Error('base16: invalid lowercase hex')
      return hexToBytes(s)
    },
  },
  F: {
    label: 'base16 uppercase',
    encode: (bytes) => bytesToHex(bytes).toUpperCase(),
    decode: (s) => {
      if (s.length % 2 || !/^[0-9A-F]*$/.test(s)) throw new Error('base16: invalid uppercase hex')
      return hexToBytes(s.toLowerCase())
    },
  },
  z: {
    label: 'base58btc',
    encode: (bytes) => base58.encode(bytes),
    decode: (s) => {
      const out = base58.decode(s)
      if (base58.encode(out) !== s) throw new Error('base58btc: non-canonical encoding')
      return out
    },
  },
  u: {
    label: 'base64url (no padding)',
    encode: (bytes) => base64urlnopad.encode(bytes),
    decode: (s) => {
      const out = base64urlnopad.decode(s)
      if (base64urlnopad.encode(out) !== s) throw new Error('base64url: non-canonical encoding')
      return out
    },
  },
  m: {
    label: 'base64 (no padding)',
    encode: (bytes) => base64nopad.encode(bytes),
    decode: (s) => {
      const out = base64nopad.decode(s)
      if (base64nopad.encode(out) !== s) throw new Error('base64: non-canonical encoding')
      return out
    },
  },
}
const MB_BASE_INFO = Object.fromEntries(Object.entries(MB_CODECS).map(([prefix, c]) => [prefix, c.label]))
// CIDv1 binary = 0x01 ‖ codec ‖ multihash; multihash = hashCode varint ‖ len varint ‖ digest
const CID_V1 = 0x01, CODEC_RAW = 0x55, MH_SHA256 = 0x12, MH_SHA512 = 0x13, MH_SHA3_256 = 0x16, MH_BLAKE2B_256 = 0xb220, MH_IDENTITY = 0x00
const HASH_ALGOS = {
  'sha2-256': { code: MH_SHA256, digest: 32, fn: sha256 },
  'sha2-512': { code: MH_SHA512, digest: 64, fn: sha512 },
  'sha3-256': { code: MH_SHA3_256, digest: 32, fn: sha3_256 },
  'blake2b-256': { code: MH_BLAKE2B_256, digest: 32, fn: (data) => blake2b(data, { dkLen: 32 }) },
}
const hashAlgo = (name: HashName = 'sha2-256'): HashAlgo => {
  const a = HASH_ALGOS[name]
  if (!a) throw new Error(`hash: unsupported algorithm '${name}' (expected ${Object.keys(HASH_ALGOS).join(', ')})`)
  return a
}
const hashDigest = (data: Uint8Array, hash: HashName = 'sha2-256'): Uint8Array => hashAlgo(hash).fn(data)
/** Build CIDv1(raw, multihash(hash(data))). @param {Uint8Array} data @param {keyof HASH_ALGOS} [hash] @returns {Uint8Array} */
const cidv1RawHash = (data: Uint8Array, hash: HashName = 'sha2-256'): Uint8Array => {
  const a = hashAlgo(hash)
  const digest = a.fn(data)
  return concatBytes(varintEncode(CID_V1), varintEncode(CODEC_RAW), varintEncode(a.code), varintEncode(digest.length), digest)
}
const cidv1RawSha256 = (data: Uint8Array): Uint8Array => cidv1RawHash(data, 'sha2-256')
/** Build CIDv1(raw, identity(data)) with digest length varint. @param {Uint8Array} data @returns {Uint8Array} */
const cidv1RawIdentity = (data: Uint8Array): Uint8Array =>
  concatBytes(varintEncode(CID_V1), varintEncode(CODEC_RAW), varintEncode(MH_IDENTITY), varintEncode(data.length), data)
/** Encode bytes with a multibase prefix (b/B,k/K,f/F,z,u,m). @param {Uint8Array} bytes @param {string} [base] @returns {string} */
const mbEncode = (bytes: Uint8Array, base: MbPrefix = 'b'): string => {
  if (!(bytes instanceof Uint8Array)) throw new Error('multibase: expected Uint8Array')
  const codec = MB_CODECS[base]
  if (!codec) throw new Error(`multibase: unsupported base '${base}' (expected ${Object.keys(MB_CODECS).join(', ')})`)
  return base + codec.encode(bytes)
}
/** Decode canonical multibase text; rejects bad prefix/chars/trailing bits. @param {string} str @returns {Uint8Array} */
const mbDecode = (str: string): Uint8Array => {
  if (typeof str !== 'string' || str.length === 0) throw new Error('multibase: empty input')
  const codec = MB_CODECS[str[0]]
  if (!codec) throw new Error(`multibase: unsupported prefix '${str[0]}' (expected ${Object.keys(MB_CODECS).join(', ')})`)
  const payload = str.slice(1)
  const out = codec.decode(payload)
  if (codec.encode(out) !== payload) throw new Error(`multibase: non-canonical ${codec.label} encoding`)
  return out
}
/** Parse canonical CIDv1 bytes. @param {Uint8Array} bytes @returns {CidInfo} */
const cidv1Parse = (bytes: Uint8Array): CidInfo => {
  if (bytes.length < 4 || bytes[0] !== CID_V1) throw new Error('CID: not a CIDv1')
  const readVarint = (off) => {
    const [v, next] = varintDecode(bytes, off)
    const enc = varintEncode(v)
    if (next - off !== enc.length || !enc.every((b, i) => bytes[off + i] === b)) throw new Error('CID: non-canonical varint')
    return [v, next]
  }
  const [codec, o1] = readVarint(1)
  const [hashCode, o2] = readVarint(o1)
  const [len, o3] = readVarint(o2)
  const digestBytes = bytes.slice(o3, o3 + len)
  if (digestBytes.length !== len || bytes.length !== o3 + len) throw new Error('CID: length mismatch')
  return { codec, hashCode, digest: digestBytes }
}
// Upstream short-address preimage: SHA-256("tacit-v2-address-id" ‖ wholeAddress[1254B])
/** 19-byte ASCII upstream short-address domain prefix. */
const TACIT2_DOMAIN = utf8ToBytes('tacit-v2-address-id')
/** Domain-separated short preimage `"tacit-v2-address-id" ‖ whole` (1,273B). @param {Uint8Array} wholeBytes @returns {Uint8Array} */
const tacit2ShortPreimage = (wholeBytes: Uint8Array): Uint8Array => {
  if (!(wholeBytes instanceof Uint8Array) || wholeBytes.length !== 1254) throw new Error('tacit2 preimage: whole address must be 1,254 bytes')
  return concatBytes(TACIT2_DOMAIN, wholeBytes)
}
/** Upstream short fingerprint hash of the domain-separated preimage. @param {Uint8Array} wholeBytes @param {keyof HASH_ALGOS} [hash] @returns {Uint8Array} */
const tacit2Fingerprint = (wholeBytes: Uint8Array, hash: HashName = 'sha2-256'): Uint8Array =>
  hashDigest(tacit2ShortPreimage(wholeBytes), hash)
// bytes32=>bytes onchain keystore key: digest of the same domain-separated preimage as short CID/upstream short
/** `bytes32=>bytes` keystore key = 32-byte short fingerprint digest. @param {Uint8Array} wholeBytes @param {keyof HASH_ALGOS} [hash] @returns {Uint8Array} */
const keystoreKey = (wholeBytes: Uint8Array, hash: HashName = 'sha2-256'): Uint8Array => {
  const a = hashAlgo(hash)
  if (a.digest !== 32) throw new Error(`keystore key: ${hash} digest is ${a.digest} bytes; bytes32 keystore requires a 32-byte hash`)
  return tacit2Fingerprint(wholeBytes, hash)
}
// Tacit v2 alt text forms (specs/CID.md): 'tacit2' immediately followed by the multibase CID
// short = CIDv1(raw, hash(domain ‖ whole)) matching upstream tacit2:<hash>; long = identity multihash embedding whole
/** Encode Tacit v2 alt CID text (`tacit2` + multibase CID); short hashes domain preimage, long is identity. @param {Uint8Array} wholeBytes @param {'short'|'long'} form @param {string} [base] @param {keyof HASH_ALGOS} [hash] @returns {string} */
const tacit2Cid = (wholeBytes: Uint8Array, form: 'short' | 'long', base: MbPrefix = 'b', hash: HashName = 'sha2-256'): string => {
  if (!(wholeBytes instanceof Uint8Array) || wholeBytes.length !== 1254) throw new Error('tacit2 CID: whole address must be 1,254 bytes')
  if (form !== 'short' && form !== 'long') throw new Error(`tacit2 CID: unsupported form '${form}'`)
  hashAlgo(hash)
  if (form === 'long') return 'tacit2' + mbEncode(cidv1RawIdentity(wholeBytes), base)
  return 'tacit2' + mbEncode(cidv1RawHash(tacit2ShortPreimage(wholeBytes), hash), base)
}

// ── Tacit v1 alt CID helpers (tacit1 + multibase CID; research domain) ──
/** Research domain for Tacit v1 alt CID short digests. */
const TACIT1_DOMAIN = utf8ToBytes('tacit1-address-id')
/** Extract raw v1 Bech32m payload bytes (including version/flags/lanes) from a tacit1 address. @param {string} address @returns {Uint8Array} */
const tacit1PayloadFromAddress = (address: string): Uint8Array => {
  const raw = String(address || '').trim()
  if (raw !== raw.toLowerCase() && raw !== raw.toUpperCase()) throw new Error('tacit1: mixed-case Bech32m')
  const d = bech32m.decode(raw.toLowerCase(), LIMIT)
  if (!(d.prefix in TACIT_HRPS)) throw new Error(`tacit1: unsupported HRP '${d.prefix}'`)
  return new Uint8Array(bech32m.fromWords(d.words))
}
/** Domain-separated Tacit v1 short preimage `"tacit1-address-id" ‖ payload`. @param {Uint8Array} payload @returns {Uint8Array} */
const tacit1ShortPreimage = (payload: Uint8Array): Uint8Array => {
  if (!(payload instanceof Uint8Array) || payload.length < 2) throw new Error('tacit1 preimage: payload must be at least 2 bytes')
  return concatBytes(TACIT1_DOMAIN, payload)
}
/** Research-only Tacit v1 fingerprint digest (no upstream short-address equivalent). @param {Uint8Array} payload @param {keyof HASH_ALGOS} [hash] @returns {Uint8Array} */
const tacit1Fingerprint = (payload: Uint8Array, hash: HashName = 'sha2-256'): Uint8Array => hashDigest(tacit1ShortPreimage(payload), hash)
/** Encode Tacit v1 alt CID text (`tacit1` + multibase CID); short hashes domain preimage, long is identity payload. @param {Uint8Array} payload @param {'short'|'long'} form @param {string} [base] @param {keyof HASH_ALGOS} [hash] @returns {string} */
const tacit1Cid = (payload: Uint8Array, form: 'short' | 'long', base: MbPrefix = 'b', hash: HashName = 'sha2-256'): string => {
  if (!(payload instanceof Uint8Array) || payload.length < 2) throw new Error('tacit1 CID: payload must be at least 2 bytes')
  if (form !== 'short' && form !== 'long') throw new Error(`tacit1 CID: unsupported form '${form}'`)
  hashAlgo(hash)
  if (form === 'long') return 'tacit1' + mbEncode(cidv1RawIdentity(payload), base)
  return 'tacit1' + mbEncode(cidv1RawHash(tacit1ShortPreimage(payload), hash), base)
}

// ── chain binding / deployment keys (v2 version 0x02) ──
/** `chain_binding = SHA-256("tacit-v2-chain" ‖ uint256(chainId) ‖ lander20)`. @param {number|bigint} chainId @param {string} landerAddress @returns {Uint8Array} */
const chainBinding = (chainId: number | bigint, landerAddress: string): Uint8Array => {
  const poolHex = String(landerAddress || '').toLowerCase().replace(/^0x/, '')
  if (!/^[0-9a-f]{40}$/.test(poolHex)) throw new Error('chain_binding: lander must be a 20-byte hex address')
  if (BigInt(chainId) <= 0n) throw new Error('chain_binding: chainId must be positive')
  return sha256(concatBytes(utf8ToBytes('tacit-v2-chain'), bigTo32(BigInt(chainId)), hexToBytes(poolHex)))
}
const v2DeploymentSeed = (v2Seed: Uint8Array, chainId: number | bigint, landerAddress: string): Uint8Array =>
  prf(v2Seed, 'tacit-v2-deployment-seed', chainBinding(chainId, landerAddress))
/** Non-alpha deployment keys: dSeed from chain_binding; box root remains v2Seed. @param {Uint8Array} v2Seed @param {number|bigint} chainId @param {string} landerAddress @param {string} [path] @returns {V2DeploymentKeys} */
function v2DeploymentKeys(v2Seed: Uint8Array, chainId: number | bigint, landerAddress: string, path = ''): V2DeploymentKeys {
  const binding = chainBinding(chainId, landerAddress)
  const dSeed = prf(v2Seed, 'tacit-v2-deployment-seed', binding)
  return { ...v2KeysFromSeed(v2Seed, path, dSeed), chainBinding: binding, dSeed }
}
const v2AddressChecksum = (body: Uint8Array, binding: Uint8Array | null = null): Uint8Array =>
  sha256(concatBytes(utf8ToBytes('tacit-v2-address'), binding || new Uint8Array(), body)).subarray(0, 4)

// ── pool v2 (tacitp2:) keys/address; Poseidon2 BLS12-381 labels from upstream ──
/** Upstream pool-v2 short-address domain prefix (24 bytes ASCII). */
const TACITP2_DOMAIN = utf8ToBytes('tacit-pool-v2-address-id')
/** Domain-separated Pool v2 short preimage `"tacit-pool-v2-address-id" ‖ whole` (1,278B). @param {Uint8Array} wholeBytes @returns {Uint8Array} */
const poolV2ShortPreimage = (wholeBytes: Uint8Array): Uint8Array => {
  if (!(wholeBytes instanceof Uint8Array) || wholeBytes.length !== 1254) throw new Error('tacitp2 preimage: whole address must be 1,254 bytes')
  return concatBytes(TACITP2_DOMAIN, wholeBytes)
}
/** Upstream `tacitp2:<hash>` short fingerprint digest. @param {Uint8Array} wholeBytes @param {keyof HASH_ALGOS} [hash] @returns {Uint8Array} */
const poolV2Fingerprint = (wholeBytes: Uint8Array, hash: HashName = 'sha2-256'): Uint8Array =>
  hashDigest(poolV2ShortPreimage(wholeBytes), hash)
/** Encode Pool v2 alt CID text (`tacitp2` + multibase CID); short hashes domain preimage, long is identity. @param {Uint8Array} wholeBytes @param {'short'|'long'} form @param {string} [base] @param {keyof HASH_ALGOS} [hash] @returns {string} */
const poolV2Cid = (wholeBytes: Uint8Array, form: 'short' | 'long', base: MbPrefix = 'b', hash: HashName = 'sha2-256'): string => {
  if (!(wholeBytes instanceof Uint8Array) || wholeBytes.length !== 1254) throw new Error('tacitp2 CID: whole address must be 1,254 bytes')
  if (form !== 'short' && form !== 'long') throw new Error(`tacitp2 CID: unsupported form '${form}'`)
  hashAlgo(hash)
  if (form === 'long') return 'tacitp2' + mbEncode(cidv1RawIdentity(wholeBytes), base)
  return 'tacitp2' + mbEncode(cidv1RawHash(poolV2ShortPreimage(wholeBytes), hash), base)
}
const poolV2DeploymentBytes = ({ chainId, pool }: { chainId?: number | bigint; pool?: string } = {}): Uint8Array => {
  if (!/^0x[0-9a-fA-F]{40}$/.test(String(pool)) || !(BigInt(chainId ?? 0) > 0n)) throw new Error('pool-v2: deployment requires { chainId, pool }')
  return concatBytes(bigTo32(BigInt(chainId)), hexToBytes(String(pool).slice(2).toLowerCase()))
}
/** Pool v2 (`tacitp2:`) keys/address from v2Seed; optional { chainId, pool } enables deposit helpers. @param {Uint8Array} v2Seed @param {{ chainId: number|bigint, pool: string }|null} [at] @returns {PoolV2Keys} */
function poolV2Keys(v2Seed: Uint8Array, at: PoolV2Deployment | null = null): PoolV2Keys {
  if (!(v2Seed instanceof Uint8Array) || v2Seed.length !== 32) throw new Error('pool-v2: v2Seed must be 32 bytes')
  const nk = bytesToBig(prf64(v2Seed, 'tacit-pool-v2-nk')) % POOL_V2_R
  if (nk === 0n) throw new Error('pool-v2: zero nullifier key')
  const npk = poolH2(POOL_V2_TAG.NPK, nk, 0n)
  const scanPriv = wideToScalar(prf64(v2Seed, 'tacit-pool-v2-scan'))
  const scan = secp256k1.getPublicKey(bigTo32(scanPriv), true)
  const { publicKey: ek } = ml_kem768.keygen(prf64(v2Seed, 'tacit-pool-v2-kem'))
  const spend = prf(v2Seed, 'tacit-pool-v2-spend-rand')
  const depositRoot = prf(v2Seed, 'tacit-pool-v2-deposit')
  const body = concatBytes(Uint8Array.of(1), bigTo32(npk), scan, ek)
  const checksum = sha256(concatBytes(utf8ToBytes('tacit-pool-v2-address'), body)).subarray(0, 4)
  const wholeBytes = concatBytes(body, checksum)
  const address = 'tacitp2:' + bytesToHex(wholeBytes)
  const short = 'tacitp2:' + bytesToHex(poolV2Fingerprint(wholeBytes))
  let depositAt = null
  let cache = null
  if (at) {
    const dep = poolV2DeploymentBytes(at)
    depositAt = prf(depositRoot, 'tacit-pool-v2-deposit-at', dep)
    cache = prf(v2Seed, 'tacit-pool-v2-cache', dep)
  }
  const depositRho = (k) => {
    if (!depositAt) throw new Error('pool-v2: depositRho requires { chainId, pool }')
    return bytesToBig(prf64(depositAt, 'tacit-pool-v2-deposit-rho', u32be(k))) % POOL_V2_R
  }
  const depositInner = (k) => poolH2(POOL_V2_TAG.INNER, npk, depositRho(k))
  return { nk, npk, scanPriv, scan, ek, spend, depositRoot, depositAt, cache, depositRho, depositInner, wholeBytes, address, short }
}

// ── ERC-5564 / ERC-6538 scheme-1 stealth meta-address helpers ──
/** Parse ERC-5564/6538 scheme-1 meta (`st:eth:0x` + 132 hex); scheme-3 PQ is rejected as unsupported. @param {string} input @returns {StealthMeta} */
const parseStealthMeta = (input: string): StealthMeta => {
  const raw = String(input || '').trim().replace(/^st:eth:/i, '').replace(/^0x/i, '')
  if (/^[0-9a-fA-F]{2500}$/.test(raw)) throw new Error('stealth: ERC-8441 scheme-3 PQ meta-address is not supported in this demo')
  if (!/^[0-9a-fA-F]{132}$/.test(raw)) throw new Error('stealth: scheme-1 meta-address is two compressed secp256k1 keys (66 bytes / 132 hex)')
  const PSpend = '0x' + raw.slice(0, 66).toLowerCase()
  const PView = '0x' + raw.slice(66).toLowerCase()
  try { secp256k1.ProjectivePoint.fromHex(PSpend.slice(2)) } catch { throw new Error('stealth: spend public key is not a valid secp256k1 point') }
  try { secp256k1.ProjectivePoint.fromHex(PView.slice(2)) } catch { throw new Error('stealth: view public key is not a valid secp256k1 point') }
  return { PSpend, PView, meta: '0x' + raw.toLowerCase(), scheme: 1 }
}
/** Deterministic scheme-1 one-time address derivation for tests/tools. @param {string} metaInput @param {Uint8Array} ephPrivBytes @returns {StealthOneTime} */
const stealthOneTime = (metaInput: string, ephPrivBytes: Uint8Array): StealthOneTime => {
  const { PSpend, PView } = parseStealthMeta(metaInput)
  if (!(ephPrivBytes instanceof Uint8Array) || ephPrivBytes.length !== 32) throw new Error('stealth: ephemeral private key must be 32 bytes')
  const e = bytesToBig(ephPrivBytes) % N
  if (e === 0n) throw new Error('stealth: zero ephemeral scalar')
  const shared = secp256k1.ProjectivePoint.fromHex(PView.slice(2)).multiply(e).toRawBytes(true)
  const sh = keccak_256(shared)
  const pt = secp256k1.ProjectivePoint.fromHex(PSpend.slice(2)).add(secp256k1.ProjectivePoint.BASE.multiply(bytesToBig(sh) % N))
  const addr = '0x' + bytesToHex(keccak_256(pt.toRawBytes(false).slice(1)).slice(-20))
  return { stealthAddress: addr, ephemeralPublicKey: '0x' + bytesToHex(secp256k1.getPublicKey(bigTo32(e), true)), viewTag: '0x' + bytesToHex(sh.slice(0, 1)) }
}

// ── CARv1 single-block transport (dag-cbor header, raw block) ──
const cborBytes = (bytes: Uint8Array): Uint8Array => {
  const n = bytes.length
  const len = n < 24 ? Uint8Array.of(0x40 | n) : n < 256 ? Uint8Array.of(0x58, n) : Uint8Array.of(0x59, (n >>> 8) & 0xff, n & 0xff)
  return concatBytes(len, bytes)
}
const cborRead = (b: Uint8Array, o = 0): [unknown, number] => {
  if (o >= b.length) throw new Error('car: truncated cbor')
  const ib = b[o++]
  const major = ib >> 5
  const ai = ib & 31
  let val: number
  if (ai < 24) val = ai
  else if (ai === 24) { if (o >= b.length) throw new Error('car: truncated cbor'); val = b[o++] }
  else if (ai === 25) { if (o + 2 > b.length) throw new Error('car: truncated cbor'); val = (b[o] << 8) | b[o + 1]; o += 2 }
  else if (ai === 26) { if (o + 4 > b.length) throw new Error('car: truncated cbor'); val = ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0; o += 4 }
  else throw new Error('car: unsupported cbor additional info')
  if (major === 0) return [val, o]
  if (major === 2) { if (o + val > b.length) throw new Error('car: truncated cbor bytes'); return [b.slice(o, o + val), o + val] }
  if (major === 3) { if (o + val > b.length) throw new Error('car: truncated cbor text'); return [new TextDecoder().decode(b.slice(o, o + val)), o + val] }
  if (major === 4) { const out: unknown[] = []; for (let i = 0; i < val; i++) { const [v, no] = cborRead(b, o); out.push(v); o = no } return [out, o] }
  if (major === 5) { const out: Record<string, unknown> = {}; for (let i = 0; i < val; i++) { const [k, o1] = cborRead(b, o); const [v, o2] = cborRead(b, o1); out[String(k)] = v; o = o2 } return [out, o] }
  if (major === 6) { const [v, no] = cborRead(b, o); return [{ tag: val, value: v }, no] }
  throw new Error('car: unsupported cbor major type')
}
const cidByteLength = (bytes: Uint8Array): number => {
  if (bytes.length < 4 || bytes[0] !== CID_V1) throw new Error('CID: not a CIDv1')
  let [, off] = varintDecode(bytes, 1)
  ;[, off] = varintDecode(bytes, off)
  const [len, o3] = varintDecode(bytes, off)
  return o3 + len
}
/** Encode a deterministic single-block CARv1 with CIDv1(raw, hash(data)). @param {Uint8Array} data @param {keyof HASH_ALGOS} [hash] @returns {Uint8Array} */
const carV1Encode = (data: Uint8Array, hash: HashName = 'sha2-256'): Uint8Array => {
  if (!(data instanceof Uint8Array)) throw new Error('car: block data must be Uint8Array')
  const cid = cidv1RawHash(data, hash)
  const rootTag = concatBytes(Uint8Array.of(0xd8, 0x2a), cborBytes(concatBytes(Uint8Array.of(0x00), cid)))
  const header = concatBytes(
    Uint8Array.of(0xa2),
    Uint8Array.of(0x65), utf8ToBytes('roots'),
    Uint8Array.of(0x81), rootTag,
    Uint8Array.of(0x67), utf8ToBytes('version'),
    Uint8Array.of(0x01),
  )
  const body = concatBytes(cid, data)
  return concatBytes(varintEncode(header.length), header, varintEncode(body.length), body)
}
/** Parse/validate CARv1 header, roots, block CIDs and digests. @param {Uint8Array} carBytes @returns {CarV1} */
const carV1Parse = (carBytes: Uint8Array): CarV1 => {
  if (!(carBytes instanceof Uint8Array)) throw new Error('car: expected Uint8Array')
  const [hLen, hEnd] = varintDecode(carBytes, 0)
  if (hEnd + hLen > carBytes.length) throw new Error('car: truncated header')
  const [header, hUsed] = cborRead(carBytes.subarray(hEnd, hEnd + hLen))
  if (hUsed !== hLen) throw new Error('car: trailing header bytes')
  if (!header || header.version !== 1 || !Array.isArray(header.roots)) throw new Error('car: invalid CARv1 header')
  const roots = header.roots.map((r) => {
    if (!r || r.tag !== 42 || !(r.value instanceof Uint8Array) || r.value[0] !== 0x00) throw new Error('car: invalid root CID')
    const cid = r.value.slice(1)
    cidv1Parse(cid)
    return cid
  })
  const blocks = []
  let off = hEnd + hLen
  while (off < carBytes.length) {
    const [len, start] = varintDecode(carBytes, off)
    const end = start + len
    if (end > carBytes.length) throw new Error('car: truncated block')
    const body = carBytes.subarray(start, end)
    const cLen = cidByteLength(body)
    const cid = body.slice(0, cLen)
    const data = body.slice(cLen)
    const parsed = cidv1Parse(cid)
    const hid = Object.entries(HASH_ALGOS).find(([, a]) => a.code === parsed.hashCode)
    if (parsed.hashCode === MH_IDENTITY) {
      if (parsed.digest.length !== data.length || !parsed.digest.every((b, i) => b === data[i])) throw new Error('car: identity CID does not match block')
    } else if (hid) {
      if (parsed.digest.length !== HASH_ALGOS[hid[0]].digest || !hashDigest(data, hid[0]).every((b, i) => b === parsed.digest[i])) throw new Error('car: block digest does not match CID')
    } else {
      throw new Error(`car: unsupported multihash code 0x${parsed.hashCode.toString(16)}; cannot verify block digest`)
    }
    blocks.push({ cid, data, parsed })
    off = end
  }
  if (!blocks.length) throw new Error('car: no blocks')
  for (const root of roots) {
    if (!blocks.some((b) => b.cid.length === root.length && b.cid.every((x, i) => x === root[i]))) throw new Error('car: root CID missing from blocks')
  }
  return { version: 1, roots, blocks }
}
/** `car:` + base64 (no padding) text form. @param {Uint8Array} carBytes @returns {string} */
const carTextEncode = (carBytes: Uint8Array): string => 'car:' + mbEncode(carBytes, 'm').slice(1)
/** Decode/validate `car:` text. @param {string} text @returns {CarV1} */
const carTextDecode = (text: string): CarV1 => {
  const s = String(text || '').trim()
  if (!/^car:/i.test(s)) throw new Error('car: text must start with car:')
  return carV1Parse(mbDecode('m' + s.slice(4)))
}

/** Canonical all-hardened Tacit HD path. @param {number} account @param {number} suite @param {number} i @returns {string} */
const canonicalPath = (account: number, suite: number, i: number): string => `m/44'/${COIN_TYPE}'/${account}'/${suite}'/${i}'`

/** Derive all v1 lanes/addresses from key k. @param {Uint8Array} k @param {string} path @param {{ pqHash?: Uint8Array }} [extra] @returns {V1Suite} */
function v1SuiteFromKey(k: Uint8Array, path: string, extra: { pqHash?: Uint8Array } = {}): V1Suite {
  const spendPub = secp256k1.getPublicKey(k, true)
  const scanPriv = bytesToBig(taggedHash('BIP0352/ScanKey', k)) % N
  const scanPub = scanPriv === 0n ? null : secp256k1.getPublicKey(bigTo32(scanPriv), true)
  const poolSeed = hmac(sha256, k, utf8ToBytes('tacit-btc-pool-seed-v1'))
  const pool = poolWalletFromSeed(poolSeed)
  const evmAccount = deriveEvmAccount(k, 'mainnet')
  const cnoteSecret = keccak_256(concatBytes(k, utf8ToBytes('tacit-evm-cnote-secret-v1')))
  const cnoteOwner = keccak_256(concatBytes(cnoteSecret, utf8ToBytes('tacit-native-owner-v1')))
  const chain = chainLaneHash(k)
  const pqHash = extra.pqHash ?? null
  return {
    path, k, spendPub, scanPriv, scanPub, poolSeed, pool,
    chainHash: chain.hash, chainSeed: chain.seed, pqHash,
    addr85: scanPub ? tacit1(0x85, spendPub, scanPub, pool.address) : null,
    addr9d: scanPub && pqHash ? tacit1(0x9d, spendPub, scanPub, pool.address, chain.hash, pqHash) : null,
    addr03: scanPub ? tacit1(0x03, spendPub, scanPub, spendPub) : null,
    addr07: scanPub ? tacit1(0x07, spendPub, scanPub, spendPub, pool.address) : null,
    addr81: scanPub ? tacit1(0x81, spendPub, scanPub) : null,
    bp1: bp1(pool.address),
    sp1q: scanPub ? sp1q(scanPub, spendPub) : null,
    bc1q: bc1q(spendPub),
    evmAccount, cnoteSecret, cnoteOwner,
  }
}
/** Derive v1 suite at hardened path `m/44'/74617'/account'/0'/i'`. @param {HDKey} master @param {number} account @param {number} i @returns {V1Suite} */
function deriveV1(master: HDKey, account: number, i: number): V1Suite {
  const path = canonicalPath(account, 0, i)
  const k = master.derive(path).privateKey
  const r = master.derive(canonicalPath(account, 1, i)).privateKey
  return v1SuiteFromKey(k, path, { pqHash: evmPoolPq(r).hash })
}

/** Derive Starfish V2 keys from wallet seed; optional deployment seed overrides dSeed (box root stays v2Seed). @param {Uint8Array} v2Seed @param {string} [path] @param {Uint8Array} [dSeed] @returns {V2Keys} */
function v2KeysFromSeed(v2Seed: Uint8Array, path = '', dSeed: Uint8Array = v2Seed): V2Keys {
  const scanPriv = wideToScalar(prf64(dSeed, 'tacit-v2-scan'))
  const scanPub = secp256k1.getPublicKey(bigTo32(scanPriv), true)
  const kemSeed = prf64(dSeed, 'tacit-v2-kem')
  const feltsOf = (label) => {
    const w = prf64(dSeed, label)
    return Array.from({ length: 8 }, (_, j) => bytesToBig(w.slice(8 * j, 8 * j + 8)) % KOALABEAR)
  }
  const spendRand = prf(dSeed, 'tacit-v2-spend-rand')
  // boxes root uses the wallet seed (v2Seed) on every deployment
  const boxRoot = prf(v2Seed, 'tacit-v2-box')
  const box0Wide = concatBytes(
    prf(boxRoot, 'tacit-v2-box-owner', u32be(0), new Uint8Array([0])),
    prf(boxRoot, 'tacit-v2-box-owner', u32be(0), new Uint8Array([1])),
  )
  const box0Priv = wideToScalar(box0Wide)
  const box0Pub = secp256k1.getPublicKey(bigTo32(box0Priv), true)
  const box0Evm = evmOf(secp256k1.getPublicKey(bigTo32(box0Priv), false))
  const kemEk = ml_kem768.keygen(kemSeed).publicKey
  return {
    path, v2Seed, scanPriv, scanPub, kemSeed, kemEk,
    spendSecret: feltsOf('tacit-v2-spend-key'),
    bindKey: feltsOf('tacit-v2-bind-key'),
    spendRand, boxRoot, box0Priv, box0Pub, box0Evm,
  }
}
/** Derive Starfish V2 row at hardened path `m/44'/74617'/account'/1'/i'`. @param {HDKey} master @param {number} account @param {number} i @returns {V2Derived} */
function deriveV2(master: HDKey, account: number, i: number): V2Derived {
  const path = canonicalPath(account, 1, i)
  const r = master.derive(path).privateKey
  const v2Seed = prf(r, 'tacit-v2-seed')
  return { ...v2KeysFromSeed(v2Seed, path), r, pqHash: evmPoolPq(r).hash }
}



export { N, KOALABEAR, LIMIT, SP_LIMIT, COIN_TYPE, b32Encode, b32Decode, varintEncode, varintDecode, B32_ALPHABET, B36_ALPHABET, baseEncode, baseDecode, MB_BASE_INFO, CID_V1, CODEC_RAW, MH_SHA256, MH_SHA512, MH_SHA3_256, MH_BLAKE2B_256, MH_IDENTITY, HASH_ALGOS, POOL_V2_R, POOL_V2_TAG, TACITP2_DOMAIN, poolV2ShortPreimage, poolV2Fingerprint, poolV2Cid, hashAlgo, hashDigest, cidv1RawHash, cidv1RawSha256, cidv1RawIdentity, mbEncode, mbDecode, cidv1Parse, TACIT2_DOMAIN, tacit2ShortPreimage, tacit2Fingerprint, keystoreKey, tacit2Cid, TACIT1_DOMAIN, tacit1PayloadFromAddress, tacit1ShortPreimage, tacit1Fingerprint, tacit1Cid, chainBinding, v2DeploymentSeed, v2DeploymentKeys, v2AddressChecksum, poolV2Keys, parseStealthMeta, stealthOneTime, carV1Encode, carV1Parse, carTextEncode, carTextDecode, TACIT_HRPS, POOL_HRPS, SP_HRPS, bytesToBig, bigTo32, u32be, modN, evmOf, toValidScalar, deriveEvmAccount, shaDom, be32, evmPoolPq, chainLaneHash, prf, prf64, wideToScalar, taggedHash, tacit1, P_FR, ORDER_BJJ, L_BJJ, BASE8, A_TE, D_TE, PM1D2, fm, pAdd, inv, toAffine, B8_TABLE, mulB8, packPoint, isValidBabyJubPacked, wifEncode, asBytes, sha, wide, hsL, kk, Hs, poolWalletFromSeed, bp1, sp1q, bc1q, canonicalPath, v1SuiteFromKey, deriveV1, deriveV2, v2KeysFromSeed, generateMnemonic, mnemonicToSeedSync, validateMnemonic, wordlist, HDKey, secp256k1, sha256, sha512, keccak_256, sha3_256, ripemd160, hmac, bytesToHex, hexToBytes, concatBytes, utf8ToBytes, bech32, bech32m, ml_kem768 }
