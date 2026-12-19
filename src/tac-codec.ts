import { sha256 } from '@noble/hashes/sha256'
import {
  bytesToHex,
  concatBytes,
  hexToBytes,
  utf8ToBytes,
} from '@noble/hashes/utils'
import { bech32m } from '@scure/base'

/**
 * Tacit (`TAC`, SLIP-44 coin type 74617) address codec.
 *
 * Three disjoint byte shapes are mapped to/from text:
 * - 32 bytes           -> `tacit2:<64 hex>`  (Starfish V2 short fingerprint)
 * - 1,254 bytes (0x01 | 0x02) -> `tacit2:<2508 hex>` (whole V2 address;
 *   the alpha v1 4-byte checksum is verified on encode and decode)
 * - anything else      -> Bech32m with HRP `tacit` and no length cap
 *   (`tacit1...` unified v1 address, payload starts with version 0x00).
 *   `false` disables @scure/base's 90-char default to match upstream Tacit,
 *   which has no cap (BIP-350 checksum works at any length; its 4-error
 *   detection guarantee is designed for <=90 chars, so exact payload/lane
 *   validation still matters for long strings).
 *
 * Reference: ../specs/ADDR.md.
 */
const name = 'tac'
const coinType = 74617

const hrp = 'tacit'
const limit = false as const

const starfishPrefix = 'tacit2:'
const starfishShortBytes = 32
const starfishWholeBytes = 1254
const starfishAlphaDomain = utf8ToBytes('tacit-v2-address')

const tacitBech32mEncode = (bytes: Uint8Array): string => bech32m.encode(hrp, bech32m.toWords(bytes), limit)
const tacitBech32mDecode = (source: string): Uint8Array => {
  const d = bech32m.decode(source, limit)
  if (d.prefix !== hrp) throw new Error(`Invalid HRP: ${d.prefix}`)
  return new Uint8Array(bech32m.fromWords(d.words))
}

const verifyStarfishAlphaChecksum = (bytes: Uint8Array): void => {
  const checksum = sha256(
    concatBytes(starfishAlphaDomain, bytes.subarray(0, 1250)),
  ).subarray(0, 4)
  const expected = bytes.subarray(1250, 1254)
  for (let i = 0; i < 4; i++) {
    if (checksum[i] !== expected[i]) {
      throw new Error('Invalid tacit2 checksum')
    }
  }
}

export const encodeTacAddress = (source: Uint8Array): string => {
  if (source.length === starfishShortBytes) {
    return `${starfishPrefix}${bytesToHex(source)}`
  }
  if (
    source.length === starfishWholeBytes &&
    (source[0] === 0x01 || source[0] === 0x02)
  ) {
    if (source[0] === 0x01) verifyStarfishAlphaChecksum(source)
    return `${starfishPrefix}${bytesToHex(source)}`
  }
  return tacitBech32mEncode(source)
}
export const decodeTacAddress = (source: string): Uint8Array => {
  if (source.toLowerCase().startsWith(starfishPrefix)) {
    const hex = source.slice(starfishPrefix.length)
    if (
      !/^[0-9a-f]+$/i.test(hex) ||
      (hex.length !== starfishShortBytes * 2 &&
        hex.length !== starfishWholeBytes * 2)
    ) {
      throw new Error('Unrecognised address format')
    }
    const bytes = hexToBytes(hex.toLowerCase())
    if (bytes.length === starfishWholeBytes) {
      if (bytes[0] !== 0x01 && bytes[0] !== 0x02) {
        throw new Error('Unsupported tacit2 version')
      }
      if (bytes[0] === 0x01) verifyStarfishAlphaChecksum(bytes)
    }
    return bytes
  }
  return tacitBech32mDecode(source)
}

export const tac = {
  name,
  coinType,
  encode: encodeTacAddress,
  decode: decodeTacAddress,
} as const
