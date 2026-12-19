import {
  N, LIMIT, SP_LIMIT, COIN_TYPE, TACIT_HRPS, POOL_HRPS, SP_HRPS,
  bytesToBig, bytesToHex, hexToBytes, concatBytes, utf8ToBytes,
  secp256k1, sha256, keccak_256, bech32, bech32m, ml_kem768,
  deriveV1, deriveV2, cidv1Parse, mbDecode, mbEncode, tacit2Cid, tacit2ShortPreimage, tacit2Fingerprint, carV1Encode, carV1Parse, carTextEncode,
  poolV2Keys, poolV2Cid, poolV2ShortPreimage, poolV2Fingerprint, parseStealthMeta, POOL_V2_R, isValidBabyJubPacked, wifEncode,
  tacit1Cid, tacit1PayloadFromAddress, tacit1ShortPreimage, tacit1Fingerprint, bp1, sp1q, bc1q,
  CODEC_RAW, MH_IDENTITY, MH_SHA256, MB_BASE_INFO, HASH_ALGOS,
  generateMnemonic, mnemonicToSeedSync, validateMnemonic, wordlist, HDKey,
} from './lib.ts'
import type { V1Suite, V2Derived, PoolV2Keys } from './lib.ts'
import { encodeQr } from './qr.ts'
import { esc, inspectBtn, shortText, shortLink, cell, addrCell, keyCell as keyCellBase } from './ui.ts'
import type { RowCtx } from './ui.ts'

interface StarfishWallet { shortAddress(): string; address(): string; free(): void }
interface StarfishModule {
  initSync(opts: { module: ArrayBuffer }): void
  Wallet: new (
    seed: Uint8Array, chainId: bigint, lander: Uint8Array,
    a: Uint8Array, b: Uint8Array, c: Uint8Array, d: Uint8Array,
    boxes: Uint8Array, salt: Uint8Array,
  ) => StarfishWallet
}
type DecodedBech32 = { prefix: string; words: number[] }

const $ = <T extends HTMLElement = HTMLInputElement>(id: string): T => document.getElementById(id) as T
// ── embedded Starfish V2 WASM (no network) ───────────────────────
const ALPHA_LANDER = hexToBytes('0000000000000c9e1d42cbd694a1dd3715e22d83')
const ALPHA_BOXES = hexToBytes('000000000000405778dce503380cfc52cd3b4116')
let starfish: StarfishModule | null = null
const b64ToBytes = (s: string): Uint8Array => Uint8Array.from(atob(s.trim()), (c) => c.charCodeAt(0))
async function gunzip(bytes: Uint8Array): Promise<ArrayBuffer> {
  if (typeof DecompressionStream === 'undefined') throw new Error('DecompressionStream not supported')
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'))
  return new Response(stream).arrayBuffer()
}
async function loadStarfish(): Promise<void> {
  try {
    const glueB64 = document.getElementById('starfishGlueB64')?.textContent?.trim()
    const wasmGzB64 = document.getElementById('starfishWasmGzB64')?.textContent?.trim()
    if (!glueB64 || !wasmGzB64) throw new Error('embedded Starfish assets missing')
    const glueText = new TextDecoder().decode(b64ToBytes(glueB64))
    const wasmBytes = await gunzip(b64ToBytes(wasmGzB64))
    const glueUrl = URL.createObjectURL(new Blob([glueText], { type: 'text/javascript' }))
    const mod = await import(/* @vite-ignore */ glueUrl) as StarfishModule
    mod.initSync({ module: wasmBytes })
    starfish = mod
    derive()
  } catch {
    // WASM unavailable: v2 addresses show "WASM not loaded"; key material still derives.
  }
}
function starfishAddresses(v2Seed: Uint8Array): { short: string | null; whole: string | null } {
  if (!starfish) return { short: null, whole: null }
  const z20 = new Uint8Array(20), z32 = new Uint8Array(32)
  let w: StarfishWallet | undefined
  try {
    w = new starfish.Wallet(v2Seed, 1n, ALPHA_LANDER, z20, z20, z20, z20, ALPHA_BOXES, z32)
    return { short: w.shortAddress(), whole: w.address() }
  } catch {
    return { short: null, whole: null }
  } finally {
    try { w?.free() } catch {}
  }
}

// ── state ────────────────────────────────────────────────────────
let derivedView = 'addresses'
let altHash = 'sha2-256'
let altBase = 'b'
let altKind = 'tacit2'
let altV1Variant = 'addr85'
type V2Row = V2Derived & { ownerKey: string | null; tacit2Short: string | null; tacit2Whole: string | null; wholeBytes: Uint8Array | null; poolV2: PoolV2Keys }
let v1Rows: V1Suite[] = [], v2Rows: V2Row[] = []
let locked: boolean = true
const INDEX_MAX = 0x7fffffff
const accountOf = () => Math.max(0, Math.min(INDEX_MAX, Math.floor(Number($('accountNum').value) || 0)))
const indexStartOf = () => Math.max(0, Math.min(INDEX_MAX, Math.floor(Number($('indexStart').value) || 0)))
const pageSizeOf = () => { const n = Number($('pageSize').value); return [10, 25, 50, 100].includes(n) ? n : 10 }
const suiteOf = () => Number($('suiteSel').value)
// ── tables ───────────────────────────────────────────────────────
const PRIVATE_KINDS = new Set(['raw', 'raw-secp', 'raw-evm', 'raw-secret', 'raw-scalar', 'raw-felts'])
const keyCell = (v: unknown, kind = 'raw', ctx?: RowCtx): string => (
  ctx ? keyCellBase(v, kind, locked && PRIVATE_KINDS.has(kind), ctx) : keyCellBase(v, kind, locked && PRIVATE_KINDS.has(kind))
)
const keyHeader = (title: string, warning: string): string => `<div class="key-head"><div><h3>${esc(title)}</h3><div class="warn-inline">${esc(locked ? 'Secrets locked. Use any Lock toggle to unlock.' : warning)}</div></div></div>`
const LOCK_ICON = '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="10" width="14" height="10" rx="2"/><path d="M8 10V7a4 4 0 018 0v3"/></svg>'
const UNLOCK_ICON = '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="10" width="14" height="10" rx="2"/><path d="M8 10V7a4 4 0 017-2.6"/></svg>'
function syncLockButtons() {
  const label = locked ? 'Unlock all secrets' : 'Lock all secrets'
  for (const b of document.querySelectorAll('[data-global-lock]')) {
    b.innerHTML = locked ? UNLOCK_ICON : LOCK_ICON
    b.setAttribute('aria-label', label)
    b.title = label
    b.setAttribute('aria-pressed', String(locked))
  }
}
function updatePassStrength(p: string) {
  const bar = $('passStrengthBar'), label = $('passStrengthLabel'), wrap = bar?.closest('.strength')
  if (!bar || !label || !wrap) return
  if (!p) {
    label.textContent = 'Strength: none'
    bar.style.width = '0%'
    wrap.dataset.level = '0'
    return
  }
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(p)).length
  let level = p.length >= 24 && classes >= 2 && new Set(p).size >= 8
    ? 3
    : p.length >= 16 && new Set(p).size >= 6 ? 2 : p.length >= 12 && new Set(p).size >= 4 ? 1 : 0
  if (new Set(p).size < 4) level = 0
  const names = ['weak', 'fair', 'good', 'max']
  label.textContent = `Strength: ${names[level]}`
  bar.style.width = `${[25, 50, 75, 100][level]}%`
  wrap.dataset.level = String(level + 1)
}
function applySecretState() {
  syncLockButtons()
  const mnemonic = $('mnemonic')
  mnemonic.classList.toggle('masked', locked)
  mnemonic.disabled = locked
  const p1 = $('passphrase'), p2 = $('passphrase2')
  p1.disabled = false
  p1.type = locked ? 'password' : 'text'
  p2.disabled = false
  p2.type = locked ? 'password' : 'text'
  updatePassStrength(p1.value)
  for (const id of ['seed', 'xprv', 'acctXprv']) {
    const el = $(id)
    if (el) el.type = locked ? 'password' : 'text'
  }
  renderDerived()
}
function renderV1Addresses(rows: V1Suite[]): string {
  const c = (idx: number, field: string, label: string): RowCtx => ({ suite: 0, idx, field, label })
  return `<h3>Tacit v1 Addresses</h3><table><thead><tr>
    <th>Path</th><th>tacit1… Unified (0x85, 276 chars)</th>
    <th>tacit1… Full (0x9d: +chain+PQ, 379 chars)</th><th>bp1… Pool (EVM + BTC, 97B)</th>
    <th>sp1q… Silent Payment (BIP-352)</th>
  </tr></thead><tbody>${rows.map((r, idx) =>
    `<tr>${cell(r.path)}${addrCell(r.addr85, c(idx, 'addr85', '0x85 Unified'))}${addrCell(r.addr9d, c(idx, 'addr9d', '0x9d Full'))}${addrCell(r.bp1, c(idx, 'bp1', 'bp1… Pool'))}${addrCell(r.sp1q, c(idx, 'sp1q', 'sp1q… Silent'))}</tr>`,
  ).join('')}</tbody></table>`
}
function renderV1Legacy(rows: V1Suite[]): string {
  const c = (idx: number, field: string, label: string): RowCtx => ({ suite: 0, idx, field, label })
  return `<h3>Legacy &amp; Chain Encodings</h3><table><thead><tr>
    <th>Path</th><th>tacit1… Minimal BTC (0x81)</th><th>tacit1… Legacy V0 (0x03)</th>
    <th>tacit1… Explicit EVM (0x07)</th>
    <th>bc1q… BTC P2WPKH</th><th>EVM Account 0x… (derived per network)</th>
  </tr></thead><tbody>${rows.map((r, idx) =>
    `<tr>${cell(r.path)}${addrCell(r.addr81, c(idx, 'addr81', '0x81 Minimal BTC'))}${addrCell(r.addr03, c(idx, 'addr03', '0x03 Legacy V0'))}${addrCell(r.addr07, c(idx, 'addr07', '0x07 Explicit EVM'))}${addrCell(r.bc1q, c(idx, 'bc1q', 'bc1q… BTC P2WPKH'))}${addrCell(r.evmAccount.address, c(idx, 'evmAccount', 'EVM Account 0x…'))}</tr>`,
  ).join('')}</tbody></table>`
}
function renderV1Keys(rows: V1Suite[]): string {
  const c = (idx: number, field: string, label: string): RowCtx => ({ suite: 0, idx, field, label })
  return `${keyHeader('v1 Keys & secrets', 'Private keys visible. Never share or CID/QR encode them.')}<table><thead><tr>
    <th>Path</th><th>v1 k (32B priv)</th><th>BTC Spend Pub</th><th>Confidential EVM Pub</th>
    <th>EVM Account Priv</th><th>Confidential Note Secret</th><th>Confidential Note Owner</th><th>BTC Scan Priv</th>
    <th>BTC Scan Pub</th><th>Pool Seed</th><th>Pool v</th><th>Pool v_int</th>
    <th>Pool V (33B)</th><th>Pool A (32B)</th><th>Pool N (32B)</th><th>Exit Root</th>
    <th>Chain Seed</th><th>Chain Hash (0x08)</th><th>EVM Pool PQ Hash (0x10)</th>
  </tr></thead><tbody>${rows.map((r, idx) =>
    `<tr>${cell(r.path)}${keyCell(bytesToHex(r.k), 'raw-secp', c(idx, 'k', 'v1 k (32B priv)'))}${keyCell(bytesToHex(r.spendPub), 'raw-pub', c(idx, 'spendPub', 'BTC Spend Pub'))}${keyCell(bytesToHex(r.spendPub), 'raw-pub', c(idx, 'evmPub', 'Confidential EVM Pub'))}${keyCell(r.evmAccount.priv.toString(16).padStart(64, '0'), 'raw-evm', c(idx, 'evmPriv', 'EVM Account Priv'))}${keyCell(bytesToHex(r.cnoteSecret), 'raw-secret', c(idx, 'cnoteSecret', 'Confidential Note Secret'))}${keyCell(bytesToHex(r.cnoteOwner), 'raw-secret', c(idx, 'cnoteOwner', 'Confidential Note Owner'))}${keyCell(r.scanPriv.toString(16).padStart(64, '0'), 'raw-secp', c(idx, 'scanPriv', 'BTC Scan Priv'))}${keyCell(r.scanPub && bytesToHex(r.scanPub), 'raw-pub', c(idx, 'scanPub', 'BTC Scan Pub'))}${keyCell(bytesToHex(r.poolSeed), 'raw-secret', c(idx, 'poolSeed', 'Pool Seed'))}${keyCell(r.pool.v.toString(16).padStart(64, '0'), 'raw-scalar', c(idx, 'poolV', 'Pool v'))}${keyCell(r.pool.vInt.toString(16).padStart(64, '0'), 'raw-scalar', c(idx, 'poolVInt', 'Pool v_int'))}${keyCell(bytesToHex(r.pool.V), 'raw-pub', c(idx, 'poolVPub', 'Pool V (33B)'))}${keyCell(bytesToHex(r.pool.A), 'raw-pub', c(idx, 'poolAPub', 'Pool A (32B)'))}${keyCell(bytesToHex(r.pool.N), 'raw-pub', c(idx, 'poolNPub', 'Pool N (32B)'))}${keyCell(bytesToHex(r.pool.exitRoot), 'raw-secret', c(idx, 'exitRoot', 'Exit Root'))}${keyCell(bytesToHex(r.chainSeed), 'raw-secret', c(idx, 'chainSeed', 'Chain Seed'))}${keyCell(bytesToHex(r.chainHash), 'raw-pub', c(idx, 'chainHash', 'Chain Hash (0x08)'))}${keyCell(r.pqHash && bytesToHex(r.pqHash), 'raw-pub', c(idx, 'pqHash', 'EVM Pool PQ Hash (0x10)'))}</tr>`,
  ).join('')}</tbody></table>`
}
function renderV2Addresses(rows: V2Row[]): string {
  const c = (idx: number, field: string, label: string): RowCtx => ({ suite: 1, idx, field, label })
  return `<h3>Starfish V2 Addresses (alpha deployment)</h3><table><thead><tr>
    <th>Path</th><th>tacit2: Address ID (32B hash, 71 chars)</th><th>tacit2: Full Address (1,254B, 2,515 chars)</th>
  </tr></thead><tbody>${rows.map((r, idx) =>
    `<tr>${cell(r.path)}${r.tacit2Short ? addrCell(r.tacit2Short, c(idx, 'tacit2Short', 'tacit2: Address ID')) : '<td class="dim">WASM not loaded</td>'}${addrCell(r.tacit2Whole, c(idx, 'tacit2Whole', 'tacit2: Full Address'))}</tr>`,
  ).join('')}</tbody></table>`
}
const V1_ALT_VARIANTS = [
  ['addr85', '0x85 Unified (standard)'],
  ['addr9d', '0x9d Full (+chain+PQ)'],
  ['addr03', '0x03 Legacy V0'],
  ['addr07', '0x07 Explicit EVM'],
  ['addr81', '0x81 Minimal BTC'],
]
function renderAlt(rows: V1Suite[] | V2Row[], family: 'v1' | 'v2'): string {
  const hashOpts = Object.entries(HASH_ALGOS).map(([name, a]) =>
    `<option value="${esc(name)}"${name === altHash ? ' selected' : ''}>${esc(name)} (0x${a.code.toString(16)}, ${a.digest}B)</option>`).join('')
  const baseOpts = Object.entries(MB_BASE_INFO).map(([prefix, label]) =>
    `<option value="${esc(prefix)}"${prefix === altBase ? ' selected' : ''}>${esc(prefix)} · ${esc(label)}</option>`).join('')
  const controls = `<div class="alt-controls">
    <label>Hash algorithm <select id="altHash">${hashOpts}</select></label>
    <label>Multibase <select id="altBase">${baseOpts}</select></label>
    <button type="button" id="altDefault" title="Reset to sha2-256 and base32">Defaults: sha2-256 + base32</button>
  </div>`
  let nav = ''
  let info = ''
  let body = ''
  if (family === 'v1') {
    if (!V1_ALT_VARIANTS.some(([k]) => k === altV1Variant)) altV1Variant = 'addr85'
    nav = `<div class="tabs sub alt-kinds">${V1_ALT_VARIANTS.map(([k, label]) =>
      `<button type="button" class="alt-kind-btn${k === altV1Variant ? ' active' : ''}" data-alt-v1="${k}">${esc(label)}</button>`).join('')}</div>`
    info = `<div class="info">Tacit v1 raw payload → <code>tacit1</code> + CIDv1. <b>Digest CID</b> hashes <code>"tacit1-address-id" ‖ payload</code> (research-only; no upstream Address ID); <b>Inline CID</b> wraps the raw payload with identity multihash. Private keys are never CID-encoded (specs/CID.md).</div>`
    body = rows.map((r, idx) => {
      const addr = r[altV1Variant]
      if (!addr) return `<tr>${cell(r.path)}<td class="dim" colspan="2">unavailable</td></tr>`
      let payload
      try { payload = tacit1PayloadFromAddress(addr) } catch { return `<tr>${cell(r.path)}<td class="dim" colspan="2">decode error</td></tr>` }
      const shortCid = tacit1Cid(payload, 'short', altBase, altHash)
      const longCid = tacit1Cid(payload, 'long', altBase, altHash)
      return `<tr>${cell(r.path)}${addrCell(shortCid, { suite: 0, idx, field: `${altV1Variant}:cidShort`, label: `${altV1Variant} Digest CID` })}${addrCell(longCid, { suite: 0, idx, field: `${altV1Variant}:cidLong`, label: `${altV1Variant} Inline CID` })}</tr>`
    }).join('')
  } else {
    if (altKind !== 'tacit2' && altKind !== 'tacitp2') altKind = 'tacit2'
    const isPool = altKind === 'tacitp2'
    const label = isPool ? 'Pool v2 (tacitp2)' : 'Starfish V2 (tacit2)'
    nav = `<div class="tabs sub alt-kinds">
      <button type="button" class="alt-kind-btn${!isPool ? ' active' : ''}" data-alt-kind="tacit2">Starfish V2 (tacit2)</button>
      <button type="button" class="alt-kind-btn${isPool ? ' active' : ''}" data-alt-kind="tacitp2">Pool v2 (tacitp2)</button>
    </div>`
    const domain = isPool ? 'tacit-pool-v2-address-id' : 'tacit-v2-address-id'
    info = `<div class="info"><strong>${label}</strong> → <code>${isPool ? 'tacitp2' : 'tacit2'}</code> + CIDv1. <b>Digest CID</b> hashes <code>"${domain}" ‖ fullAddress</code> (sha2-256 matches Address ID / keystore key); <b>Inline CID</b> wraps the 1,254B Full Address (specs/CID.md).</div>`
    body = rows.map((r, idx) => {
      const whole = isPool ? r.poolV2 && r.poolV2.wholeBytes : r.wholeBytes
      if (!whole) return `<tr>${cell(r.path)}<td class="dim" colspan="2">unavailable</td></tr>`
      const shortCid = isPool ? poolV2Cid(whole, 'short', altBase, altHash) : tacit2Cid(whole, 'short', altBase, altHash)
      const longCid = isPool ? poolV2Cid(whole, 'long', altBase, altHash) : tacit2Cid(whole, 'long', altBase, altHash)
      const prefix = isPool ? 'pool' : 'tacit2'
      return `<tr>${cell(r.path)}${addrCell(shortCid, { suite: 1, idx, field: `${prefix}:cidShort`, label: `${label} Digest CID` })}${addrCell(longCid, { suite: 1, idx, field: `${prefix}:cidLong`, label: `${label} Inline CID` })}</tr>`
    }).join('')
  }
  return `<h3>Alt Encoding · CIDv1 / multihash / multibase (research, specs/CID.md)</h3>${controls}${nav}${info}
  <table><thead><tr>
    <th>Path</th><th>Digest CID (${esc(altHash)}, ${esc(altBase)})</th><th>Inline CID (identity, ${esc(altBase)})</th>
  </tr></thead><tbody>${body}</tbody></table>`
}
function renderV2Pool(rows: V2Row[]): string {
  const c = (idx: number, field: string, label: string): RowCtx => ({ suite: 1, idx, field, label })
  return `${keyHeader('Pool v2 (tacitp2:)', 'Private Pool v2 keys visible. Never share or CID/QR encode them.')}
  <div class="info"><strong>Pool v2 (<code>tacitp2:</code>, not <code>tacit2:</code>).</strong> Shares Suite 1' path/<code>v2Seed</code> with Starfish V2 using separate <code>tacit-pool-v2-*</code> labels (specs/HD.md §5, KEYS.md §7). Full Address = 1,254B; Address ID = <code>SHA-256("tacit-pool-v2-address-id" ‖ fullAddress)</code>.</div>
  <table><thead><tr>
    <th>Path</th><th>tacitp2: Address ID (32B hash)</th><th>tacitp2: Full Address (1,254B)</th><th>nk (nullifier key)</th>
    <th>npk (note public key)</th><th>scanPub (33B secp)</th><th>ML-KEM-768 ek (1,184B)</th><th>Spend Rand</th><th>Deposit Root</th>
  </tr></thead><tbody>${rows.map((r, idx) => {
    const p = r.poolV2
    if (!p) return `<tr>${cell(r.path)}<td class="dim" colspan="8">unavailable</td></tr>`
    return `<tr>${cell(r.path)}${addrCell(p.short, c(idx, 'poolShort', 'tacitp2: Address ID'))}${addrCell(p.address, c(idx, 'poolWhole', 'tacitp2: Full Address'))}${keyCell(p.nk.toString(16).padStart(64, '0'), 'raw-secret', c(idx, 'poolNk', 'Pool v2 nk'))}${keyCell(p.npk.toString(16).padStart(64, '0'), 'raw-pub', c(idx, 'poolNpk', 'Pool v2 npk'))}${keyCell(bytesToHex(p.scan), 'raw-pub', c(idx, 'poolScan', 'Pool v2 scanPub'))}${keyCell(bytesToHex(p.ek), 'raw-pub', c(idx, 'poolEk', 'Pool v2 ML-KEM-768 ek'))}${keyCell(bytesToHex(p.spend), 'raw-secret', c(idx, 'poolSpend', 'Pool v2 Spend Rand'))}${keyCell(bytesToHex(p.depositRoot), 'raw-secret', c(idx, 'poolDepositRoot', 'Pool v2 Deposit Root'))}</tr>`
  }).join('')}</tbody></table>`
}
function renderV2Keys(rows: V2Row[]): string {
  const c = (idx: number, field: string, label: string): RowCtx => ({ suite: 1, idx, field, label })
  return `${keyHeader('V2 Keys & secrets', 'Private keys visible. Never share or CID/QR encode them.')}<table><thead><tr>
    <th>Path</th><th>v2Root r (32B)</th><th>v2Seed</th><th>Owner Key (32B)</th><th>Scan Priv</th><th>Scan Pubkey (33B)</th>
    <th>ML-KEM-768 Seed d‖z (64B)</th><th>ML-KEM-768 Ek (1,184B)</th><th>Spend Secret (8 KoalaBear felts, decimal)</th>
    <th>Bind Key (8 KoalaBear felts, decimal)</th><th>Spend Rand</th><th>Box Root</th>
    <th>EVM Pool PQ Hash (0x10)</th>
    <th>Box[0] Owner Priv</th><th>Box[0] Owner Pubkey</th><th>Box[0] EVM 0x…</th>
  </tr></thead><tbody>${rows.map((r, idx) =>
    `<tr>${cell(r.path)}${keyCell(bytesToHex(r.r), 'raw-secret', c(idx, 'r', 'v2Root r (32B)'))}${keyCell(bytesToHex(r.v2Seed), 'raw-secret', c(idx, 'v2Seed', 'v2Seed'))}${r.ownerKey ? keyCell(r.ownerKey, 'raw-pub', c(idx, 'ownerKey', 'Owner Key (32B)')) : '<td class="dim">WASM not loaded</td>'}${keyCell(r.scanPriv.toString(16).padStart(64, '0'), 'raw-secp', c(idx, 'scanPriv', 'Scan Priv'))}${keyCell(bytesToHex(r.scanPub), 'raw-pub', c(idx, 'scanPub', 'Scan Pubkey (33B)'))}${keyCell(bytesToHex(r.kemSeed), 'raw-secret', c(idx, 'kemSeed', 'ML-KEM-768 Seed d‖z'))}${keyCell(bytesToHex(r.kemEk), 'raw-pub', c(idx, 'kemEk', 'ML-KEM-768 Ek'))}${keyCell(r.spendSecret.map(String).join(' '), 'raw-felts', c(idx, 'spendSecret', 'Spend Secret (KoalaBear)'))}${keyCell(r.bindKey.map(String).join(' '), 'raw-felts', c(idx, 'bindKey', 'Bind Key (KoalaBear)'))}${keyCell(bytesToHex(r.spendRand), 'raw-secret', c(idx, 'spendRand', 'Spend Rand'))}${keyCell(bytesToHex(r.boxRoot), 'raw-secret', c(idx, 'boxRoot', 'Box Root'))}${keyCell(bytesToHex(r.pqHash), 'raw-pub', c(idx, 'pqHash', 'EVM Pool PQ Hash (0x10)'))}${keyCell(r.box0Priv.toString(16).padStart(64, '0'), 'raw-evm', c(idx, 'box0Priv', 'Box[0] Owner Priv'))}${keyCell(bytesToHex(r.box0Pub), 'raw-pub', c(idx, 'box0Pub', 'Box[0] Owner Pubkey'))}${addrCell(r.box0Evm, c(idx, 'box0Evm', 'Box[0] EVM 0x…'))}</tr>`,
  ).join('')}</tbody></table>`
}
const DERIVED_VIEWS = {
  0: [['addresses', 'Addresses'], ['legacy', 'Legacy & chain'], ['keys', 'Keys & secrets'], ['alt', 'Alt encoding (CIDv1)']],
  1: [['addresses', 'Addresses'], ['pool', 'Pool v2 (tacitp2:)'], ['keys', 'Keys & secrets'], ['alt', 'Alt encoding (CIDv1)']],
}
function renderDerivedTabs() {
  const views = DERIVED_VIEWS[suiteOf()]
  if (!views.some(([id]) => id === derivedView)) derivedView = 'addresses'
  $('derivedTabs').innerHTML = views.map(([id, label]) =>
    `<button data-view="${id}" class="${id === derivedView ? 'active' : ''}">${esc(label)}</button>`,
  ).join('')
}
function renderDerived(): void {
  const wrap = $('derivedWrap')
  const v1Info = $('suiteInfoV1'), v2Info = $('suiteInfoV2')
  if (v1Info) v1Info.style.display = suiteOf() === 0 ? '' : 'none'
  if (v2Info) v2Info.style.display = suiteOf() === 1 ? '' : 'none'
  renderDerivedTabs()
  const rows = suiteOf() === 0 ? v1Rows : v2Rows
  const pagers = document.querySelectorAll('[data-pager]')
  if (!rows.length) {
    wrap.innerHTML = '<div class="info">Enter a valid mnemonic or load a test vector to derive keys.</div>'
    for (const p of pagers) p.hidden = true
    return
  }
  if (suiteOf() === 0) {
    wrap.innerHTML = derivedView === 'legacy' ? renderV1Legacy(rows as V1Suite[])
      : derivedView === 'keys' ? renderV1Keys(rows as V1Suite[])
      : derivedView === 'alt' ? renderAlt(rows as V1Suite[], 'v1') : renderV1Addresses(rows as V1Suite[])
  } else {
    wrap.innerHTML = derivedView === 'keys' ? renderV2Keys(rows as V2Row[])
      : derivedView === 'alt' ? renderAlt(rows as V2Row[], 'v2')
      : derivedView === 'pool' ? renderV2Pool(rows as V2Row[]) : renderV2Addresses(rows as V2Row[])
  }
  const size = pageSizeOf(), start = indexStartOf(), end = Math.min(INDEX_MAX, start + size - 1)
  const pages = Math.ceil((INDEX_MAX + 1) / size)
  const curPage = String(Math.floor(start / size) + 1)
  const pagesText = pages.toLocaleString('en-US')
  const totalText = `Index i = ${start}..${end} · deterministic range`
  const atStart = start <= 0, atEnd = end >= INDEX_MAX
  for (const p of pagers) {
    p.hidden = false
    const tot = p.querySelector('[data-pager-total]')
    if (tot) tot.textContent = totalText
    const inp = p.querySelector('[data-pager-input]') as HTMLInputElement | null
    if (inp) { inp.max = String(pages); inp.value = curPage }
    const pt = p.querySelector('[data-pager-pages]')
    if (pt) pt.textContent = pagesText
    const sz = p.querySelector('[data-pager-size]') as HTMLSelectElement | null
    if (sz) sz.value = String(size)
    for (const b of p.querySelectorAll('[data-pager-action]')) {
      const act = b.getAttribute('data-pager-action') || ''
      b.disabled = act.startsWith('prev') ? atStart : atEnd
    }
  }
}
$('derivedTabs').addEventListener('click', (e) => {
  const b = e.target.closest('button[data-view]')
  if (!b) return
  derivedView = b.dataset.view
  renderDerived()
})

function pathOorWarning() {
  const el = $('pathWarning')
  if (!el) return
  const messages = []
  const rawAccount = $('accountNum').value.trim()
  const rawIndex = $('indexStart').value.trim()
  const accountNum = Number(rawAccount), indexNum = Number(rawIndex)
  if (rawAccount !== '' && (!Number.isInteger(accountNum) || accountNum < 0 || accountNum > INDEX_MAX)) {
    messages.push(`Account OOR (0..${INDEX_MAX}); using ${accountOf()}.`)
  }
  if (rawIndex !== '' && (!Number.isInteger(indexNum) || indexNum < 0 || indexNum > INDEX_MAX)) {
    messages.push(`Index OOR (0..${INDEX_MAX}); using ${indexStartOf()}.`)
  }
  if (indexStartOf() + pageSizeOf() - 1 > INDEX_MAX) messages.push(`Index range ends at ${INDEX_MAX}; showing fewer rows.`)
  el.textContent = messages.join(' ')
  el.hidden = messages.length === 0
}
function clearDerived() {
  $('seed').value = ''; $('xprv').value = ''; $('acctXprv').value = ''; $('acctXpub').value = ''; $('pathPreview').value = ''
  v1Rows = []; v2Rows = []
  const pw = $('pathWarning'); if (pw) { pw.textContent = ''; pw.hidden = true }
  renderDerived()
}
function derive(): void {
  const mnemonic = $('mnemonic').value.trim().split(/\s+/).join(' ')
  const passphrase = $('passphrase').value
  const passphrase2 = $('passphrase2').value
  updatePassStrength(passphrase)
  const status = $('mnStatus')
  const pwarn = $('passphraseWarning')
  if (!mnemonic) { status.textContent = ''; if (pwarn) pwarn.hidden = true; clearDerived(); return }
  if (passphrase !== passphrase2) {
    status.textContent = ''
    if (pwarn) { pwarn.textContent = 'Passphrases do not match. No keys derived.'; pwarn.hidden = false }
    clearDerived()
    return
  }
  if (pwarn) { pwarn.textContent = ''; pwarn.hidden = true }
  pathOorWarning()

  const words = mnemonic.split(/\s+/).length
  const valid = validateMnemonic(mnemonic, wordlist)
  if (!valid) {
    status.innerHTML = `<span class="invalid">✗ invalid BIP-39 mnemonic (${words} words): checksum/wordlist failed. No keys derived.</span>`
    clearDerived()
    return
  }
  status.innerHTML = `<span class="valid">✓ valid BIP-39 mnemonic (${words} words)</span>`

  const seed = mnemonicToSeedSync(mnemonic, passphrase)
  $('seed').value = bytesToHex(seed)
  const master = HDKey.fromMasterSeed(seed)
  $('xprv').value = master.privateExtendedKey

  const account = accountOf()
  const acctNode = master.derive(`m/44'/${COIN_TYPE}'/${account}'`)
  $('acctXprv').value = acctNode.privateExtendedKey
  $('acctXpub').value = acctNode.publicExtendedKey

  const start = indexStartOf()
  const end = Math.min(INDEX_MAX, start + pageSizeOf() - 1)
  const n44 = end - start + 1
  $('pathPreview').value = `m/44'/${COIN_TYPE}'/${account}'/${suiteOf()}'/index' (i = ${start}${n44 > 1 ? `..${end}` : ''})`

  try {
    if (suiteOf() === 0) {
      v1Rows = Array.from({ length: n44 }, (_, j) => deriveV1(master, account, start + j))
      v2Rows = []
    } else {
      v2Rows = Array.from({ length: n44 }, (_, j) => {
        const row = deriveV2(master, account, start + j)
        const addr = starfishAddresses(row.v2Seed)
        const wholeBytes = addr.whole ? hexToBytes(addr.whole.slice(7)) : null
        return { ...row, ownerKey: addr.whole ? addr.whole.slice(9, 73) : null, tacit2Short: addr.short, tacit2Whole: addr.whole, wholeBytes, poolV2: poolV2Keys(row.v2Seed) }
      })
      v1Rows = []
    }
  } catch (e) {
    status.innerHTML += ` <span class="invalid">- derivation error: ${esc(e.message)}</span>`
    v1Rows = []; v2Rows = []
  }
  renderDerived()
}

// ── alt encoding selectors ───────────────────────────────────────
$('derivedWrap').addEventListener('change', (e) => {
  if (e.target.id === 'altHash') { altHash = e.target.value; renderDerived() }
  if (e.target.id === 'altBase') { altBase = e.target.value; renderDerived() }
})
$('derivedWrap').addEventListener('click', (e) => {
  if (e.target.closest('#altDefault')) { altHash = 'sha2-256'; altBase = 'b'; renderDerived(); return }
  const b = e.target.closest('.alt-kind-btn')
  if (!b) return
  e.preventDefault()
  if (b.dataset.altKind) altKind = b.dataset.altKind
  if (b.dataset.altV1) altV1Variant = b.dataset.altV1
  renderDerived()
})

// ── controls ─────────────────────────────────────────────────────
$('generate').onclick = () => {
  $('mnemonic').value = generateMnemonic(wordlist, Number($('genWords').value))
  derive()
}
$('testvec').onclick = () => {
  $('mnemonic').value = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'
  derive()
}
for (const id of ['mnemonic', 'passphrase', 'passphrase2', 'accountNum', 'indexStart']) {
  $(id).addEventListener('input', derive)
}
$('suiteSel').addEventListener('change', derive)
function jumpPages(delta: number) {
  const size = pageSizeOf(), pages = Math.ceil((INDEX_MAX + 1) / size)
  const current = Math.floor(indexStartOf() / size)
  const target = Math.max(0, Math.min(pages - 1, current + delta))
  $('indexStart').value = String(Math.min(INDEX_MAX, target * size))
  derive()
}
$('pagePrev').onclick = () => jumpPages(-1)
$('pageNext').onclick = () => jumpPages(1)
const PAGER_DELTAS: Record<string, number> = { prev100: -100, prev10: -10, prev: -1, next: 1, next10: 10, next100: 100 }
for (const btn of document.querySelectorAll('[data-pager-action]')) {
  const delta = PAGER_DELTAS[btn.getAttribute('data-pager-action') || '']
  if (delta) btn.onclick = () => jumpPages(delta)
}
for (const inp of document.querySelectorAll('[data-pager-input]')) {
  inp.addEventListener('change', () => {
    const size = pageSizeOf(), pages = Math.ceil((INDEX_MAX + 1) / size), p = Math.max(1, Math.min(pages, Math.floor(Number((inp as HTMLInputElement).value) || 1)))
    $('indexStart').value = String(Math.min(INDEX_MAX, (p - 1) * size))
    derive()
  })
}
for (const sel of document.querySelectorAll('[data-pager-size]')) {
  sel.addEventListener('change', () => {
    const next = (sel as HTMLSelectElement).value
    for (const other of document.querySelectorAll('[data-pager-size]')) (other as HTMLSelectElement).value = next
    derive()
  })
}

// ── modal address inspector ──────────────────────────────────────
const LANES = [
  [0x01, 'BTC: btcSpendPub ‖ btcScanPub', 66],
  [0x02, 'EVM: evmOwnerPub', 33],
  [0x04, 'Pool: viewKey ‖ A ‖ N', 97],
  [0x08, 'Chain: chainHash', 32],
  [0x10, 'PQ: pqHash', 32],
  [0x80, 'EVM-is-spend marker', 0],
]
const inspRow = (k: string, v: string, cls = ''): string => `<div class="insp-row"><div class="k">${esc(k)}</div><div class="v ${cls}">${v}</div></div>`
const inspLayers = (layers: [string, string, string?][]): string =>
  `<div class="insp-layers" role="list" aria-label="Format layers">${layers.map(([k, v, cls]) =>
    `<div class="insp-layer${cls ? ` ${cls}` : ''}" role="listitem"><span class="lk">${esc(k)}</span><span class="lv">${esc(v)}</span></div>`).join('')}</div>`
function setInspMeta(type: string, spec = '', mode = ''): void {
  const el = $('inspMeta')
  if (!el) return
  el.innerHTML = `<span class="type-badge">${esc(type)}</span>${mode ? `<span class="mode-badge">${esc(mode)}</span>` : ''}${spec ? `<span class="spec-ref">${esc(spec)}</span>` : ''}`
}
let qrVisible = false
let inspectHint = ''
let inspectCtx: RowCtx | null = null
type PastedBundle = { heading: string; items: FmtItem[]; wholeAddr?: string; wholeKind?: 'tacit2' | 'tacitp2' | 'tacit1' }
let pastedBundle: PastedBundle | null = null
const activeCtxRow = () => {
  if (!inspectCtx) return null
  if (inspectCtx.suite === 0) return v1Rows[inspectCtx.idx] || null
  if (inspectCtx.suite === 1) return v2Rows[inspectCtx.idx] || null
  return null
}
const activeCtxModeLabel = () => {
  const row = activeCtxRow()
  if (row) return `Derived · ${row.path}`
  return pastedBundle?.wholeAddr ? 'Pasted input · Full Address held' : 'Pasted input'
}
const sameFmtVal = (a: string, b: string): boolean => a === b || (/^(tacit2:|tacitp2:|0x)/i.test(b) && a.toLowerCase() === b.toLowerCase())
const bundleMatchesValue = (b: PastedBundle, raw: string): boolean => b.items.some((it) => sameFmtVal(it.value, raw))
type FmtItem = { label: string; value: string; field?: string; loadSuite?: number; loadIdx?: number }
function extractV1SiblingFormats(addr: string): FmtItem[] {
  const out: FmtItem[] = []
  try {
    const payload = tacit1PayloadFromAddress(addr)
    out.push({ label: 'tacit1…', value: addr })
    out.push({ label: 'Digest CID (b32)', value: tacit1Cid(payload, 'short', 'b', 'sha2-256') })
    out.push({ label: 'Inline CID (identity)', value: tacit1Cid(payload, 'long', 'b', 'sha2-256') })
    out.push({ label: 'CARv1', value: carTextEncode(carV1Encode(tacit1ShortPreimage(payload), 'sha2-256')) })
    if (payload.length >= 2) {
      const flags = payload[1]
      let off = 2
      let spendPub: Uint8Array | null = null, scanPub: Uint8Array | null = null, poolBytes: Uint8Array | null = null
      for (const [bit, , len] of LANES) {
        if (!(flags & bit)) continue
        const seg = payload.subarray(off, off + len)
        if (seg.length === len) {
          if (bit === 0x01) { spendPub = seg.subarray(0, 33); scanPub = seg.subarray(33, 66) }
          if (bit === 0x04) poolBytes = seg
        }
        off += len
      }
      if (poolBytes) out.push({ label: 'bp1… Pool', value: bp1(poolBytes) })
      if (scanPub && spendPub) {
        out.push({ label: 'sp1q… Silent', value: sp1q(scanPub, spendPub) })
        out.push({ label: 'bc1q… BTC', value: bc1q(spendPub) })
      }
    }
  } catch {}
  return out
}
function extractV2WholeFormats(wholeBytes: Uint8Array, isPool: boolean, prefixField = ''): FmtItem[] {
  const shortHex = (isPool ? 'tacitp2:' : 'tacit2:') + bytesToHex(isPool ? poolV2Fingerprint(wholeBytes) : tacit2Fingerprint(wholeBytes))
  const wholeHex = (isPool ? 'tacitp2:' : 'tacit2:') + bytesToHex(wholeBytes)
  const shortCid = isPool ? poolV2Cid(wholeBytes, 'short', 'b', 'sha2-256') : tacit2Cid(wholeBytes, 'short', 'b', 'sha2-256')
  const longCid = isPool ? poolV2Cid(wholeBytes, 'long', 'b', 'sha2-256') : tacit2Cid(wholeBytes, 'long', 'b', 'sha2-256')
  const car = carTextEncode(carV1Encode(isPool ? poolV2ShortPreimage(wholeBytes) : tacit2ShortPreimage(wholeBytes), 'sha2-256'))
  return [
    { label: 'Address ID (32B)', value: shortHex, field: prefixField ? `${prefixField}Short` : undefined },
    { label: 'Full Address (1,254B)', value: wholeHex, field: prefixField ? `${prefixField}Whole` : undefined },
    { label: 'Digest CID (b32)', value: shortCid, field: prefixField ? `${prefixField}:cidShort` : undefined },
    { label: 'Inline CID (identity)', value: longCid, field: prefixField ? `${prefixField}:cidLong` : undefined },
    { label: 'CARv1', value: car, field: prefixField ? `${prefixField}:car` : undefined },
  ]
}
function buildFormatsForCurrent(raw: string): { heading: string; items: FmtItem[] } {
  const row = activeCtxRow()
  if (inspectCtx && row) {
    if (inspectCtx.suite === 1) {
      const r = row as V2Row
      const isPoolView = inspectCtx.field.startsWith('pool') || /^tacitp2/i.test(raw)
      const items: FmtItem[] = []
      if (inspectCtx.field === 'box0Evm') {
        items.push({ label: 'Box[0] EVM 0x…', value: r.box0Evm, field: 'box0Evm' })
        if (r.tacit2Short) items.push({ label: 'Starfish V2 (tacit2:)', value: r.tacit2Short, field: 'tacit2Short' })
        if (r.poolV2) items.push({ label: 'Pool v2 (tacitp2:)', value: r.poolV2.short, field: 'poolShort' })
        return { heading: `Derived · ${r.path} · Suite 1'`, items }
      }
      if (isPoolView && r.poolV2) {
        items.push(...extractV2WholeFormats(r.poolV2.wholeBytes, true, 'pool'))
        if (r.tacit2Short) items.push({ label: 'Starfish V2 (tacit2:)', value: r.tacit2Short, field: 'tacit2Short' })
      } else if (r.wholeBytes) {
        items.push(...extractV2WholeFormats(r.wholeBytes, false, 'tacit2'))
        if (r.poolV2) items.push({ label: 'Pool v2 (tacitp2:)', value: r.poolV2.short, field: 'poolShort' })
      } else if (r.poolV2) {
        items.push(...extractV2WholeFormats(r.poolV2.wholeBytes, true, 'pool'))
      }
      return { heading: `Derived · ${r.path} · Suite 1'`, items }
    }
    const r = row as V1Suite
    const items: FmtItem[] = []
    const fieldKey = (inspectCtx.field || '').split(':')[0]
    const v1Map: [string, string, string | null][] = [
      ['addr85', '0x85 Unified', r.addr85],
      ['addr9d', '0x9d Full', r.addr9d],
      ['bp1', 'bp1… Pool', r.bp1],
      ['sp1q', 'sp1q… Silent', r.sp1q],
      ['bc1q', 'bc1q… BTC', r.bc1q],
      ['evmAccount', '0x… EVM', r.evmAccount.address],
      ['addr81', '0x81 Minimal BTC', r.addr81],
      ['addr03', '0x03 Legacy', r.addr03],
      ['addr07', '0x07 Explicit', r.addr07],
    ]
    for (const [f, label, val] of v1Map) {
      if (!val) continue
      if (['addr81', 'addr03', 'addr07'].includes(f) && fieldKey !== f && !['addr81', 'addr03', 'addr07'].includes(fieldKey)) continue
      items.push({ label, value: val, field: f })
    }
    const activeV1Addr = (['addr85', 'addr9d', 'addr81', 'addr03', 'addr07'].includes(fieldKey) ? r[fieldKey] : null) || r.addr85
    if (activeV1Addr) {
      try {
        const payload = tacit1PayloadFromAddress(activeV1Addr)
        const activeField = ['addr85', 'addr9d', 'addr81', 'addr03', 'addr07'].includes(fieldKey) ? fieldKey : 'addr85'
        items.push({ label: 'Digest CID (b32)', value: tacit1Cid(payload, 'short', 'b', 'sha2-256'), field: `${activeField}:cidShort` })
        items.push({ label: 'Inline CID (identity)', value: tacit1Cid(payload, 'long', 'b', 'sha2-256'), field: `${activeField}:cidLong` })
        items.push({ label: 'CARv1', value: carTextEncode(carV1Encode(tacit1ShortPreimage(payload), 'sha2-256')), field: `${activeField}:car` })
      } catch {}
    }
    return { heading: `Derived · ${r.path} · Suite 0'`, items }
  }
  // Pasted / Input Mode: compute related formats purely from the input value and hold Full Address in memory
  const extractPastedBundle = (val: string): PastedBundle | null => {
    if (/^tacit2:[0-9a-f]{2508}$/i.test(val)) {
      const wholeBytes = hexToBytes(val.slice(7).toLowerCase())
      return { heading: 'Pasted input · Full Address held in memory', items: extractV2WholeFormats(wholeBytes, false), wholeAddr: 'tacit2:' + bytesToHex(wholeBytes), wholeKind: 'tacit2' }
    }
    if (/^tacitp2:[0-9a-f]{2508}$/i.test(val)) {
      const wholeBytes = hexToBytes(val.slice(8).toLowerCase())
      return { heading: 'Pasted input · Full Address held in memory', items: extractV2WholeFormats(wholeBytes, true), wholeAddr: 'tacitp2:' + bytesToHex(wholeBytes), wholeKind: 'tacitp2' }
    }
    if (/^tacitp2/i.test(val) || /^tacit2/i.test(val)) {
      const isPool = /^tacitp2/i.test(val)
      try {
        const cid = cidv1Parse(mbDecode(val.slice(isPool ? 7 : 6)))
        if (cid.hashCode === MH_IDENTITY && cid.digest.length === 1254) {
          const pfx = isPool ? 'tacitp2:' : 'tacit2:'
          return { heading: 'Pasted input · Full Address held in memory', items: extractV2WholeFormats(cid.digest, isPool), wholeAddr: pfx + bytesToHex(cid.digest), wholeKind: isPool ? 'tacitp2' : 'tacit2' }
        }
      } catch {}
    }
    if (/^tacit1/i.test(val)) {
      if (val[6] && val[6] in MB_BASE_INFO) {
        try {
          const cid = cidv1Parse(mbDecode(val.slice(6)))
          if (cid.hashCode === MH_IDENTITY && cid.digest.length >= 2) {
            const items: FmtItem[] = [
              { label: 'Digest CID (b32)', value: tacit1Cid(cid.digest, 'short', 'b', 'sha2-256') },
              { label: 'Inline CID (identity)', value: tacit1Cid(cid.digest, 'long', 'b', 'sha2-256') },
              { label: 'CARv1', value: carTextEncode(carV1Encode(tacit1ShortPreimage(cid.digest), 'sha2-256')) },
            ]
            let wholeAddr: string | undefined
            try { wholeAddr = bech32m.encode('tacit', bech32m.toWords(cid.digest), LIMIT); items.unshift({ label: 'tacit1…', value: wholeAddr }) } catch {}
            return { heading: 'Pasted input · Full Address held in memory', items, wholeAddr, wholeKind: 'tacit1' }
          }
        } catch {}
      }
      const dm = bech32m.decodeUnsafe(val, LIMIT)
      if (dm && dm.prefix in TACIT_HRPS) {
        return { heading: 'Pasted input · Full Address held in memory', items: extractV1SiblingFormats(val), wholeAddr: val.toLowerCase(), wholeKind: 'tacit1' }
      }
    }
    if (/^car:/i.test(val)) {
      try {
        const parsed = carV1Parse(mbDecode('m' + val.slice(4)))
        for (const b of parsed.blocks) {
          if (b.parsed.codec !== CODEC_RAW) continue
          if (b.data.length === 1273 && bytesToHex(b.data.subarray(0, 19)) === bytesToHex(utf8ToBytes('tacit-v2-address-id'))) {
            const inner = b.data.subarray(19)
            return { heading: 'Pasted input · from CARv1 (held in memory)', items: extractV2WholeFormats(inner, false), wholeAddr: 'tacit2:' + bytesToHex(inner), wholeKind: 'tacit2' }
          }
          if (b.data.length === 1278 && bytesToHex(b.data.subarray(0, 24)) === bytesToHex(utf8ToBytes('tacit-pool-v2-address-id'))) {
            const inner = b.data.subarray(24)
            return { heading: 'Pasted input · from CARv1 (held in memory)', items: extractV2WholeFormats(inner, true), wholeAddr: 'tacitp2:' + bytesToHex(inner), wholeKind: 'tacitp2' }
          }
          if (b.data.length >= 19 && bytesToHex(b.data.subarray(0, 17)) === bytesToHex(utf8ToBytes('tacit1-address-id'))) {
            const inner = b.data.subarray(17)
            const items: FmtItem[] = [
              { label: 'Digest CID (b32)', value: tacit1Cid(inner, 'short', 'b', 'sha2-256') },
              { label: 'Inline CID (identity)', value: tacit1Cid(inner, 'long', 'b', 'sha2-256') },
              { label: 'CARv1', value: val },
            ]
            let wholeAddr: string | undefined
            try { wholeAddr = bech32m.encode('tacit', bech32m.toWords(inner), LIMIT); items.unshift({ label: 'tacit1…', value: wholeAddr }) } catch {}
            return { heading: 'Pasted input · from CARv1 (held in memory)', items, wholeAddr, wholeKind: 'tacit1' }
          }
        }
      } catch {}
    }
    return null
  }
  const fresh = extractPastedBundle(raw)
  if (fresh) {
    pastedBundle = fresh
    return { heading: fresh.heading, items: fresh.items }
  }
  if (pastedBundle && bundleMatchesValue(pastedBundle, raw)) {
    return { heading: pastedBundle.heading, items: pastedBundle.items }
  }
  pastedBundle = null
  if (/^tacit2:[0-9a-f]{64}$/i.test(raw)) {
    const idx = v2Rows.findIndex((r) => r.tacit2Short && r.tacit2Short.toLowerCase() === raw.toLowerCase())
    if (idx >= 0 && v2Rows[idx].tacit2Whole) {
      return { heading: 'Pasted input · matched derived row', items: [{ label: `Load Full Address (${v2Rows[idx].path})`, value: v2Rows[idx].tacit2Whole as string, loadSuite: 1, loadIdx: idx, field: 'tacit2Whole' }] }
    }
  }
  if (/^tacitp2:[0-9a-f]{64}$/i.test(raw)) {
    const idx = v2Rows.findIndex((r) => r.poolV2 && r.poolV2.short.toLowerCase() === raw.toLowerCase())
    if (idx >= 0) {
      return { heading: 'Pasted input · matched derived row', items: [{ label: `Load Full Address (${v2Rows[idx].path})`, value: v2Rows[idx].poolV2.address, loadSuite: 1, loadIdx: idx, field: 'poolWhole' }] }
    }
  }
  if (/^tacitp2/i.test(raw) || /^tacit2/i.test(raw)) {
    const isPool = /^tacitp2/i.test(raw)
    try {
      const cid = cidv1Parse(mbDecode(raw.slice(isPool ? 7 : 6)))
      const matchAlgo = Object.entries(HASH_ALGOS).find(([, a]) => a.code === cid.hashCode)
      if (matchAlgo) {
        const [hashName] = matchAlgo
        const digestHex = bytesToHex(cid.digest)
        const idx = v2Rows.findIndex((r) => {
          const wb = isPool ? r.poolV2?.wholeBytes : r.wholeBytes
          if (!wb) return false
          return bytesToHex(isPool ? poolV2Fingerprint(wb, hashName as 'sha2-256') : tacit2Fingerprint(wb, hashName as 'sha2-256')) === digestHex
        })
        if (idx >= 0) {
          const val = isPool ? v2Rows[idx].poolV2.address : (v2Rows[idx].tacit2Whole as string)
          return { heading: 'Pasted input · matched derived row', items: [{ label: `Load Full Address (${v2Rows[idx].path})`, value: val, loadSuite: 1, loadIdx: idx, field: isPool ? 'poolWhole' : 'tacit2Whole' }] }
        }
      }
    } catch {}
  }
  return { heading: 'Pasted input', items: [] }
}
function renderInspFormats(raw: string, rawKind: string): void {
  const el = $('inspFormats')
  if (!el) return
  if (rawKind || !raw) { el.hidden = true; el.innerHTML = ''; return }
  const { heading, items } = buildFormatsForCurrent(raw)
  if (!items.length) { el.hidden = true; el.innerHTML = ''; return }
  const isActive = (val: string) => sameFmtVal(val, raw)
  el.hidden = false
  el.innerHTML = `<div class="fmt-head">${esc(heading)}</div><div class="fmt-row">${items.map((it) => {
    const act = isActive(it.value)
    const attrs = [
      `data-fmt-val="${esc(it.value)}"`,
      it.field ? `data-fmt-field="${esc(it.field)}"` : '',
      it.loadSuite !== undefined ? `data-fmt-load-suite="${it.loadSuite}" data-fmt-load-idx="${it.loadIdx}"` : '',
    ].filter(Boolean).join(' ')
    return `<button type="button" class="fmt-btn${act ? ' active' : ''}" aria-pressed="${act}" ${attrs}>${esc(it.label)}</button>`
  }).join('')}</div>`
}
const RAW_KIND_META = {
  raw: ['Private Secret (raw)', true],
  'raw-pub': ['Public Key (raw)', false],
  'raw-secp': ['secp256k1 Private Key (raw)', true],
  'raw-evm': ['EVM Private Key (raw)', true],
  'raw-secret': ['Secret Key Material (raw)', true],
  'raw-scalar': ['Private Scalar (raw)', true],
  'raw-felts': ['KoalaBear Field Elements (raw)', true],
}
function inspectRaw(raw: string, kind = 'raw'): string {
  const [label, isPrivate] = RAW_KIND_META[kind] || RAW_KIND_META.raw
  const hex = raw.match(/^(0x)?([0-9a-fA-F]+)$/)
  const byteLen = hex && hex[2].length % 2 === 0 ? hex[2].length / 2 : null
  const layers: [string, string, string?][] = [
    ['Role', isPrivate ? 'Private Secret' : 'Public Key', isPrivate ? 'bad' : 'ok'],
    ['Type', kind.replace(/^raw-?/, '') || 'raw'],
  ]
  if (byteLen !== null) layers.push(['Size', `${byteLen}B`])
  layers.push(['QR / CID', 'Disabled', 'dim'])
  let html = inspLayers(layers)
  const row = activeCtxRow()
  if (row && inspectCtx) {
    html += '<div class="insp-sep">Derivation</div>'
    html += inspRow('path', esc(row.path))
    html += inspRow('suite', inspectCtx.suite === 0 ? "0' · Tacit v1 (classical)" : "1' · Starfish V2 + Pool v2 (PQ)")
    if (inspectCtx.label) html += inspRow('field', esc(inspectCtx.label))
  }
  html += '<div class="insp-sep">Value &amp; Encoding</div>'
  html += inspRow('value', esc(raw))
  if (hex && hex[2].length % 2 === 0) {
    const bytes = hexToBytes(hex[2].toLowerCase())
    html += inspRow('bytes', String(bytes.length))
    if (bytes.length === 32 && ['raw-secp', 'raw-evm', 'raw-scalar', 'raw-secret'].includes(kind)) {
      html += inspRow('decimal', bytesToBig(bytes).toString(10))
      if (kind === 'raw-secp') {
        html += inspRow('Bitcoin WIF (compressed, mainnet)', esc(wifEncode(bytes)))
        html += inspRow('note', 'WIF is a Bitcoin encoding of this secp256k1 scalar, not a Tacit format; never use it for seeds or non-secp keys.', 'dim')
      } else if (kind === 'raw-evm') {
        html += inspRow('note', 'EVM private keys use raw 0x + 32-byte hex; no WIF or CID form.', 'dim')
      }
    }
  }
  if (kind === 'raw-felts') html += inspRow('note', 'KoalaBear field elements are decimal; hex is only the raw byte view.', 'dim')
  html += inspRow('role', label, isPrivate ? 'bad' : 'dim')
  if (isPrivate) html += '<div class="insp-alert"><strong>Private material:</strong> never share. Not CID/QR encoded.</div>'
  return html
}
function renderQr() {
  const panel = $('qrPanel'), box = $('qrBox'), meta = $('qrMeta'), hero = panel?.closest('.insp-hero')
  if (!panel || !box || !meta) return
  const raw = $('addrIn').value.trim()
  const btn = $('inspectQrBtn')
  if (btn) btn.setAttribute('aria-pressed', String(qrVisible && Boolean(raw) && !btn.hidden))
  if (!qrVisible || !raw) {
    panel.hidden = true
    hero?.classList.add('no-qr')
    box.innerHTML = ''
    meta.innerHTML = ''
    return
  }
  panel.hidden = false
  hero?.classList.remove('no-qr')
  try {
    const qr = encodeQr(raw)
    box.innerHTML = qr.svg
    meta.innerHTML = `<div><strong>QR</strong> · v${qr.version} · ${qr.modules}×${qr.modules} · ECC ${qr.ecc.toUpperCase()}</div>
      <div class="dim">${qr.length} chars / ${qr.bytes}B · verify before scanning.</div>`
  } catch (e) {
    box.innerHTML = ''
    meta.innerHTML = `<div class="bad">QR error: ${esc(e.message)}</div>`
  }
}
function syncExamples() {
  const el = $('inspectExamples')
  if (!el) return
  const raw = $('addrIn').value.trim()
  const meta = $('inspMeta')?.textContent || ''
  const invalid = /Invalid|Inspection error|No input/.test(meta)
  el.hidden = Boolean(raw) && !invalid
}
function syncTopbarHeight() {
  const bar = document.querySelector('.topbar')
  if (!bar) return
  const h = Math.round(bar.getBoundingClientRect().height)
  if (h > 0) document.documentElement.style.setProperty('--topbar-h', `${h}px`)
}
function openInspector(value = '', showQr = true, kind = '') {
  syncTopbarHeight()
  const dlg = $('inspectModal'), backdrop = $('inspectBackdrop')
  const rawKind = kind.startsWith('raw')
  inspectHint = kind
  $('inspectQrBtn').hidden = rawKind
  qrVisible = showQr && !rawKind
  $('addrIn').value = value
  renderInspFormats(value.trim(), rawKind ? kind : '')
  inspect()
  syncExamples()
  renderQr()
  if (backdrop) backdrop.hidden = false
  if (dlg && !dlg.hasAttribute('open')) dlg.setAttribute('open', '')
  document.documentElement.classList.add('modal-open')
}
function closeInspector() {
  const dlg = $('inspectModal'), backdrop = $('inspectBackdrop')
  if (!dlg) return
  qrVisible = false
  inspectHint = ''
  inspectCtx = null
  pastedBundle = null
  renderQr()
  renderInspFormats('', '')
  if (backdrop) backdrop.hidden = true
  document.documentElement.classList.remove('modal-open')
  dlg.removeAttribute('open')
}
function derivedRoleLabel(field: string, raw: string): string {
  if (field.endsWith(':cidShort')) return 'Digest CID (unauthenticated lookup hash)'
  if (field.endsWith(':cidLong')) return 'Inline CID (identity-wrapped payload)'
  if (field.endsWith(':car')) return 'CARv1 Transport Block'
  if (/^tacit2:[0-9a-f]{64}$/i.test(raw) || /^tacitp2:[0-9a-f]{64}$/i.test(raw)) return 'Address ID (32B lookup hash)'
  if (/^tacit2:[0-9a-f]{2508}$/i.test(raw) || /^tacitp2:[0-9a-f]{2508}$/i.test(raw)) return 'Full Address (payable, 1,254B)'
  return 'Full Address (payable)'
}
function derivationHeader(raw: string): string {
  const row = activeCtxRow()
  if (!row || !inspectCtx) return ''
  return '<div class="insp-sep">Derivation</div>'
    + inspRow('path', esc(row.path))
    + inspRow('suite', inspectCtx.suite === 0 ? "0' · Tacit v1 (classical)" : "1' · Starfish V2 + Pool v2 (PQ)")
    + inspRow('role', derivedRoleLabel(inspectCtx.field || '', raw))
}
const insertAfterLayers = (html: string, drv: string): string => {
  if (!drv) return html
  if (!html.startsWith('<div class="insp-layers"')) return drv + html
  const idx = html.indexOf('</div></div>')
  return idx >= 0 ? html.slice(0, idx + 12) + drv + html.slice(idx + 12) : drv + html
}
function inspect(): void {
  const out = $('inspOut')
  const raw = $('addrIn').value.trim()
  const rawKind = raw && inspectHint.startsWith('raw') ? inspectHint : ''
  $('inspectQrBtn').hidden = Boolean(rawKind)
  const mode = activeCtxModeLabel()
  if (rawKind) {
    const [label] = RAW_KIND_META[rawKind] || RAW_KIND_META.raw
    setInspMeta(label, 'table cell', mode)
    out.innerHTML = inspectRaw(raw, rawKind)
    return
  }
  if (!raw) {
    setInspMeta('No input', 'specs/ADDR.md · specs/CID.md', mode)
    out.innerHTML = '<div class="dim">Paste an address, CID, CAR, or EVM 0x… account · or click any value in the derived table.</div>'
    return
  }
  const drv = derivationHeader(raw)
  try {
    if (/^tacit2:/i.test(raw)) {
      setInspMeta('Starfish V2 (tacit2: hex)', 'specs/ADDR.md §1.B', mode)
      out.innerHTML = insertAfterLayers(inspectStarfish(raw), drv)
      return
    }
    if (/^tacitp2:/i.test(raw)) {
      setInspMeta('Pool v2 (tacitp2: hex)', 'specs/ADDR.md §1.B · KEYS.md §7', mode)
      out.innerHTML = insertAfterLayers(inspectPoolV2(raw), drv)
      return
    }
    if (/^tacitp2/i.test(raw)) {
      setInspMeta('CIDv1 (tacitp2-prefixed, Pool v2)', 'specs/CID.md §2', mode)
      out.innerHTML = insertAfterLayers(inspectCid(raw), drv)
      return
    }
    if (/^tacit2/i.test(raw)) {
      setInspMeta('CIDv1 (tacit2-prefixed, Starfish V2)', 'specs/CID.md §2', mode)
      out.innerHTML = insertAfterLayers(inspectCid(raw), drv)
      return
    }
    if (/^tacit1/i.test(raw) && raw[6] && raw[6] in MB_BASE_INFO) {
      try {
        cidv1Parse(mbDecode(raw.slice(6)))
        setInspMeta('CIDv1 (tacit1-prefixed, Tacit v1)', 'specs/CID.md §2', mode)
        out.innerHTML = insertAfterLayers(inspectCid(raw), drv)
        return
      } catch {}
    }
    if (/^car:/i.test(raw)) {
      setInspMeta('CARv1 transport block', 'specs/CID.md §5', mode)
      out.innerHTML = insertAfterLayers(inspectCar(raw), drv)
      return
    }
    if (/^(st:eth:)?(0x)?[0-9a-fA-F]{132}$/i.test(raw)) {
      setInspMeta('ERC-5564 / ERC-6538 scheme-1 stealth meta-address', 'specs/ADDR.md §2 · ERC-5564', mode)
      out.innerHTML = insertAfterLayers(inspectStealth(raw), drv)
      return
    }
    if (/^(st:eth:)?(0x)?[0-9a-fA-F]{2500}$/i.test(raw)) {
      setInspMeta('ERC-8441 scheme-3 PQ stealth meta-address', 'specs/ADDR.md §2 · ERC-8441', mode)
      out.innerHTML = insertAfterLayers(inspLayers([['Standard', 'ERC-8441'], ['Scheme', '3 (PQ)', 'dim'], ['Size', '1,250B']]) + '<div class="insp-sep">Overview &amp; Integrity</div>' + inspRow('format', 'Scheme-3 post-quantum stealth meta-address (1,250 bytes)') + inspRow('note', 'Parsing/sending scheme-3 PQ one-time addresses is outside this demo; use upstream stealth-pq.js.', 'dim'), drv)
      return
    }
    if (raw[0] in MB_BASE_INFO) {
      try {
        cidv1Parse(mbDecode(raw))
        setInspMeta('CIDv1 (bare CID)', 'specs/CID.md §2-3', mode)
        out.innerHTML = insertAfterLayers(inspectCid(raw), drv)
        return
      } catch {}
    }
    if (/^0x[0-9a-fA-F]{40}$/.test(raw)) {
      setInspMeta('EVM Account (Full Address)', 'specs/ADDR.md §3 · EIP-55', mode)
      out.innerHTML = insertAfterLayers(inspectEvm(raw), drv)
      return
    }
    if (raw !== raw.toLowerCase() && raw !== raw.toUpperCase()) {
      setInspMeta('Invalid address', 'specs/ADDR.md §1.A', mode)
      out.innerHTML = inspRow('error', 'mixed-case string · Bech32/Bech32m requires all-lowercase or all-uppercase', 'bad')
      return
    }
    const sep = raw.lastIndexOf('1')
    const hrp = sep > 0 ? raw.slice(0, sep).toLowerCase() : ''
    const limit = hrp in SP_HRPS ? SP_LIMIT : LIMIT
    const dm = bech32m.decodeUnsafe(raw, limit)
    if (dm) {
      if (dm.prefix in POOL_HRPS) {
        setInspMeta('Shielded Pool Full Address (Bech32m)', 'specs/ADDR.md §2 · HD.md §4.2', mode)
        out.innerHTML = insertAfterLayers(inspectPool(dm), drv)
        return
      }
      if (dm.prefix in SP_HRPS) {
        setInspMeta('BIP-352 Silent Payment Full Address', 'specs/ADDR.md §3 · BIP-352', mode)
        out.innerHTML = insertAfterLayers(inspectSilent(dm), drv)
        return
      }
      setInspMeta('Tacit v1 Unified Full Address (Bech32m)', 'specs/ADDR.md §1.A · BIP-350', mode)
      out.innerHTML = insertAfterLayers(inspectV1(dm), drv)
      return
    }
    const d173 = bech32.decodeUnsafe(raw, limit)
    if (d173 && ['bc', 'tb', 'bcrt'].includes(d173.prefix)) {
      setInspMeta('Bitcoin SegWit v0 Full Address (Bech32)', 'specs/ADDR.md §3 · BIP-173', mode)
      out.innerHTML = insertAfterLayers(inspectBtcSegwit(d173), drv)
      return
    }
    setInspMeta('Invalid / undecodable address', 'specs/ADDR.md', mode)
    out.innerHTML = d173
      ? inspRow('checksum', 'INVALID for Bech32m · decodes as Bech32 (BIP-173); tacit1/bp1/sp1q require BIP-350', 'bad')
      : inspRow('checksum', 'INVALID · not decodable (bad characters, length, or checksum)', 'bad')
  } catch (e) {
    setInspMeta('Inspection error', '')
    out.innerHTML = inspRow('error', esc(e.message), 'bad')
  }
}
function inspectV1(d: DecodedBech32): string {
  const net = TACIT_HRPS[d.prefix]
  const bytes = net ? new Uint8Array(bech32m.fromWords(d.words)) : new Uint8Array()
  const layers: [string, string, string?][] = [
    ['HRP', `${d.prefix}1`, net ? 'ok' : 'bad'],
    ['Encoding', 'Bech32m ✓', 'ok'],
    ['Network', net || 'unknown', net ? undefined : 'bad'],
  ]
  if (bytes.length >= 2) {
    layers.push(['Version', `0x${bytes[0].toString(16).padStart(2, '0')}`, bytes[0] === 0 ? 'ok' : 'bad'])
    layers.push(['Flags', `0x${bytes[1].toString(16).padStart(2, '0')}`])
    layers.push(['Payload', `${bytes.length}B`])
  }
  let html = inspLayers(layers) + '<div class="insp-sep">Overview &amp; Integrity</div>'
  html += inspRow('format', `${esc(d.prefix)}1… · Bech32m (BIP-350) Unified Full Address`)
  html += inspRow('checksum', 'valid (Bech32m)', 'ok')
  html += inspRow('HRP', `${esc(d.prefix)}${net ? ` (${net})` : ''}`, net ? 'ok' : 'bad')
  if (!net) return html
  return html + inspectV1Body(bytes)
}
function inspectTacit1Payload(bytes: Uint8Array): string {
  let html = '<div class="insp-sep">Embedded Tacit v1 Payload</div>'
  html += inspRow('format', 'Tacit v1 raw payload (CID/CAR; no HRP/checksum)')
  if (!(bytes instanceof Uint8Array) || bytes.length < 2) return html + inspRow('error', 'payload < 2 bytes', 'bad')
  html += inspRow('integrity', 'identity payload has no digest; structure checks only', 'dim')
  return html + inspectV1Body(bytes)
}
function inspectV1Body(bytes: Uint8Array): string {
  let html = inspRow('payload length', `${bytes.length} bytes`)
  if (bytes.length < 2) return html + inspRow('error', 'payload < 2 bytes', 'bad')
  const [version, flags] = bytes
  html += inspRow('version', `0x${version.toString(16).padStart(2, '0')}`, version === 0 ? 'ok' : 'bad')
  html += inspRow('flags', `0x${flags.toString(16).padStart(2, '0')}`)
  if (version !== 0) html += inspRow('error', 'unsupported version (expected 0x00)', 'bad')
  if (!(flags & 0x01)) html += inspRow('required lane', 'missing BTC lane (0x01)', 'bad')
  if ((flags & 0x02) && (flags & 0x80)) html += inspRow('flag conflict', '0x02 and 0x80 both set', 'bad')
  if ((flags & 0x10) && !(flags & 0x04)) html += inspRow('flag conflict', 'PQ (0x10) set without Pool (0x04)', 'bad')
  const unknown = flags & ~0x9f
  if (unknown) html += inspRow('reserved flags', `0x${unknown.toString(16).padStart(2, '0')} set`, 'dim')
  const expected = 2 + LANES.reduce((n, [bit, , len]) => n + ((flags & bit) ? len : 0), 0)
  if (bytes.length !== expected && (!unknown || bytes.length < expected)) {
    html += inspRow('lane lengths', `expected ${expected} bytes for known flags, got ${bytes.length}`, 'bad')
  }
  let off = 2
  html += '<div class="insp-sep">Decoded Lanes &amp; Public Keys</div>'
  for (const [bit, name, len] of LANES) {
    if (!(flags & bit)) continue
    const seg = bytes.subarray(off, off + len)
    const notes = []
    const checkPoint = (label, pub) => { try { secp256k1.ProjectivePoint.fromHex(pub); return `<span class="ok">${label} valid</span>` } catch { return `<span class="bad">${label} invalid</span>` } }
    if (seg.length < len) notes.push('<span class="bad">TRUNCATED</span>')
    else if (bit === 0x01) notes.push(checkPoint('BTC spend', seg.subarray(0, 33)), checkPoint('BTC scan', seg.subarray(33, 66)))
    else if (bit === 0x02) notes.push(checkPoint('EVM point', seg))
    else if (bit === 0x04) {
      const V = seg.subarray(0, 33), A = seg.subarray(33, 65), N = seg.subarray(65, 97)
      notes.push(checkPoint('V', V), `<span class="${isValidBabyJubPacked(A) ? 'ok' : 'bad'}">A ${isValidBabyJubPacked(A) ? 'valid' : 'invalid'}</span>`, `<span class="${isValidBabyJubPacked(N) ? 'ok' : 'bad'}">N ${isValidBabyJubPacked(N) ? 'valid' : 'invalid'}</span>`)
    }
    html += inspRow(`lane 0x${bit.toString(16).padStart(2, '0')} (${len}B)`, `${esc(name)}<br>${seg.length ? bytesToHex(seg) : '(no bytes)'}${notes.length ? `<br>${notes.join(' · ')}` : ''}`)
    off += len
  }
  const rest = bytes.subarray(off)
  if (rest.length) html += inspRow('trailing bytes', `${bytesToHex(rest)} (${rest.length}B${unknown ? '' : ' · unexpected'})`, unknown ? 'dim' : 'bad')
  return html
}
function inspectPool(d: DecodedBech32): string {
  const bytes = new Uint8Array(bech32m.fromWords(d.words))
  const okLen = bytes.length === 97
  let html = inspLayers([
    ['HRP', `${d.prefix}1`, 'ok'],
    ['Encoding', 'Bech32m ✓', 'ok'],
    ['Network', POOL_HRPS[d.prefix]],
    ['Payload', `${bytes.length}B`, okLen ? 'ok' : 'bad'],
  ]) + '<div class="insp-sep">Overview &amp; Integrity</div>'
  html += inspRow('format', `${esc(d.prefix)}1… · Bech32m Shielded Pool Full Address (${POOL_HRPS[d.prefix]})`)
  html += inspRow('checksum', 'valid (Bech32m)', 'ok')
  html += inspRow('payload', `${bytes.length} bytes`, okLen ? 'ok' : 'bad')
  if (!okLen) return html + inspRow('error', 'pool address payload must be 97 bytes', 'bad')
  const V = bytes.subarray(0, 33), A = bytes.subarray(33, 65), N = bytes.subarray(65, 97)
  let vNote = bytesToHex(V)
  try { secp256k1.ProjectivePoint.fromHex(V); vNote += ' <span class="ok">(valid point)</span>' } catch { vNote += ' <span class="bad">(invalid point)</span>' }
  html += '<div class="insp-sep">Decoded Public Keys</div>'
  html += inspRow('V · viewKey', vNote)
  html += inspRow('A · spend key', `${bytesToHex(A)} <span class="${isValidBabyJubPacked(A) ? 'ok' : 'bad'}">(${isValidBabyJubPacked(A) ? 'valid point' : 'invalid point'})</span>`)
  html += inspRow('N · nullifier key', `${bytesToHex(N)} <span class="${isValidBabyJubPacked(N) ? 'ok' : 'bad'}">(${isValidBabyJubPacked(N) ? 'valid point' : 'invalid point'})</span>`)
  return html
}
function inspectSilent(d: DecodedBech32): string {
  const version = d.words[0]
  const bytes = new Uint8Array(bech32m.fromWords(d.words.slice(1)))
  let html = inspLayers([
    ['HRP', `${d.prefix}1`, 'ok'],
    ['Encoding', 'Bech32m ✓', 'ok'],
    ['Version', String(version), version === 0 ? 'ok' : 'bad'],
    ['Payload', `${bytes.length}B`, bytes.length === 66 ? 'ok' : 'bad'],
  ]) + '<div class="insp-sep">Overview &amp; Integrity</div>'
  html += inspRow('format', `${esc(d.prefix)}1q… · BIP-352 Silent Payment Full Address`)
  html += inspRow('checksum', 'valid (Bech32m)', 'ok')
  html += inspRow('network', SP_HRPS[d.prefix])
  html += inspRow('version', String(version), version === 0 ? 'ok' : 'bad')
  html += inspRow('payload length', `${bytes.length} bytes`, bytes.length === 66 ? 'ok' : 'bad')
  if (version !== 0 || bytes.length !== 66) return html
  html += '<div class="insp-sep">Decoded Public Keys</div>'
  for (const [name, seg] of [['scanPub', bytes.subarray(0, 33)], ['spendPub', bytes.subarray(33, 66)]]) {
    let note = bytesToHex(seg)
    try { secp256k1.ProjectivePoint.fromHex(seg); note += ' <span class="ok">(valid point)</span>' }
    catch { note += ' <span class="bad">(invalid point)</span>' }
    html += inspRow(`${name} (33B)`, note)
  }
  return html
}
function inspectEvm(raw: string): string {
  const input = raw.slice(2)
  const lower = input.toLowerCase()
  const hash = bytesToHex(keccak_256(utf8ToBytes(lower)))
  let checksum = ''
  for (let i = 0; i < 40; i++) checksum += parseInt(hash[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i]
  const allLower = input === lower
  const allUpper = input === lower.toUpperCase()
  const valid = input === checksum
  const status = valid ? 'valid (EIP-55)' : allLower || allUpper ? `not checksummed (all ${allLower ? 'lower' : 'upper'}case)` : 'INVALID EIP-55 checksum'
  let html = inspLayers([
    ['Prefix', '0x'],
    ['Size', '20B (40 hex)'],
    ['EIP-55', valid ? 'valid ✓' : allLower || allUpper ? 'none' : 'invalid ✗', valid ? 'ok' : allLower || allUpper ? 'dim' : 'bad'],
  ]) + '<div class="insp-sep">Overview &amp; Integrity</div>'
  html += inspRow('format', '0x… · EVM Account Full Address (20 bytes)')
  html += inspRow('checksum', status, valid ? 'ok' : allLower || allUpper ? 'dim' : 'bad')
  html += inspRow('normalized', `0x${checksum}`)
  return html
}
function inspectBtcSegwit(d: DecodedBech32): string {
  const version = d.words[0]
  const bytes = new Uint8Array(bech32.fromWords(d.words.slice(1)))
  let html = inspLayers([
    ['HRP', `${d.prefix}1`, 'ok'],
    ['Encoding', 'Bech32 ✓', 'ok'],
    ['Witness', `v${version}`, version === 0 ? 'ok' : 'bad'],
    ['Program', `${bytes.length}B`, bytes.length === 20 || bytes.length === 32 ? 'ok' : 'bad'],
  ]) + '<div class="insp-sep">Overview &amp; Integrity</div>'
  html += inspRow('format', `${esc(d.prefix)}1… · BIP-173 Bech32 SegWit v0 Full Address`)
  html += inspRow('checksum', 'valid (Bech32)', 'ok')
  html += inspRow('witness version', String(version), version === 0 ? 'ok' : 'bad')
  html += inspRow('program length', `${bytes.length} bytes`, bytes.length === 20 || bytes.length === 32 ? 'ok' : 'bad')
  if (bytes.length === 20) html += inspRow('type', 'P2WPKH (20-byte key hash)', 'ok')
  else if (bytes.length === 32) html += inspRow('type', 'P2WSH (32-byte script hash)', 'ok')
  if (bytes.length === 20 || bytes.length === 32) html += inspRow('program', bytesToHex(bytes))
  return html
}
function inspectCid(raw: string): string {
  const lower = raw.toLowerCase()
  const v1Prefixed = lower.startsWith('tacit1')
  const poolPrefixed = lower.startsWith('tacitp2')
  const prefixed = v1Prefixed || poolPrefixed || lower.startsWith('tacit2')
  const cidText = prefixed ? raw.slice(poolPrefixed ? 7 : 6) : raw
  const kind = v1Prefixed ? 'tacit1' : poolPrefixed ? 'tacitp2' : prefixed ? 'tacit2' : null
  const kindLabel = v1Prefixed ? 'Tacit v1' : poolPrefixed ? 'Pool v2' : 'Starfish V2'
  const domainLabel = v1Prefixed ? 'tacit1-address-id' : poolPrefixed ? 'tacit-pool-v2-address-id' : 'tacit-v2-address-id'
  const prefix = cidText[0]
  const baseLabel = MB_BASE_INFO[prefix]
  let bytes, cid
  try {
    bytes = mbDecode(cidText)
    cid = cidv1Parse(bytes)
  } catch (e) {
    return inspLayers([
      ['Prefix', kind || 'bare'],
      ['Multibase', prefix || '-', baseLabel ? undefined : 'bad'],
      ['Status', 'decode error', 'bad'],
    ]) + '<div class="insp-sep">Multiformats Layers</div>' + inspRow('format', `CIDv1${prefixed ? ` (${kind}-prefixed, ${kindLabel})` : ' (bare)'}`) + inspRow('error', esc(e.message), 'bad')
  }
  const codecOk = cid.codec === CODEC_RAW
  const isId = cid.hashCode === MH_IDENTITY
  const match = Object.entries(HASH_ALGOS).find(([, a]) => a.code === cid.hashCode)
  const mhChip = isId ? `identity (0x00) · ${cid.digest.length}B` : match ? `${match[0]} (0x${cid.hashCode.toString(16)}) · ${cid.digest.length}B` : `0x${cid.hashCode.toString(16)} (unsupported)`
  let html = inspLayers([
    ['Prefix', kind || 'bare'],
    ['Multibase', `${prefix} · ${baseLabel ? baseLabel.split(' ')[0] : '?'}`, baseLabel ? 'ok' : 'bad'],
    ['CID Version', 'v1 (0x01)', 'ok'],
    ['Multicodec', `0x${cid.codec.toString(16)}${codecOk ? ' raw' : ''}`, codecOk ? 'ok' : 'bad'],
    ['Multihash', mhChip, isId || match ? 'ok' : 'bad'],
  ])
  html += '<div class="insp-sep">Multiformats Layers</div>'
  html += inspRow('format', `CIDv1${prefixed ? ` (${kind}-prefixed, ${kindLabel})` : ' (bare)'}`)
  html += inspRow('multibase', `${esc(prefix || '-')}${baseLabel ? ` · ${esc(baseLabel)}` : ' · unsupported'}`, baseLabel ? 'ok' : 'bad')
  html += inspRow('cid version', '1 (0x01)', 'ok')
  html += inspRow('multicodec', `0x${cid.codec.toString(16)}${codecOk ? ' (raw)' : ''}`, codecOk ? 'ok' : 'bad')
  if (isId) {
    const whole = cid.digest
    html += inspRow('role', 'Inline CID (identity-wrapped payload; no digest)', 'ok')
    html += inspRow('multihash', `identity (0x00) · ${whole.length}B embedded`, 'ok')
    html += '<div class="insp-sep">Linked Encodings</div>'
    if (v1Prefixed) {
      if (whole.length < 2) return html + inspRow('error', 'expected v1 payload ≥2 bytes', 'bad')
      const carText = carTextEncode(carV1Encode(tacit1ShortPreimage(whole), 'sha2-256'))
      html += inspRow('CARv1', `<details class="longval"><summary>car:… (${carText.length} chars)</summary><span>${esc(carText)}</span></details>`, 'dim')
      return html + inspectTacit1Payload(whole)
    }
    if (whole.length !== 1254) return html + inspRow('error', 'expected 1,254-byte Full Address', 'bad')
    const carText = carTextEncode(carV1Encode(poolPrefixed ? poolV2ShortPreimage(whole) : tacit2ShortPreimage(whole), 'sha2-256'))
    html += inspRow('CARv1', `<details class="longval"><summary>car:… (${carText.length} chars)</summary><span>${esc(carText)}</span></details>`, 'dim')
    return html + (poolPrefixed ? inspectPoolV2(`tacitp2:${bytesToHex(whole)}`) : inspectStarfish(`tacit2:${bytesToHex(whole)}`))
  }
  if (!match) return html + inspRow('multihash', `0x${cid.hashCode.toString(16)} · unsupported`, 'bad')
  const [hashName, algo] = match
  const lenOk = cid.digest.length === algo.digest
  html += inspRow('role', 'Digest CID (unauthenticated lookup hash)', 'dim')
  html += inspRow('multihash', `${esc(hashName)} (0x${cid.hashCode.toString(16)}), ${cid.digest.length}B`, lenOk ? 'ok' : 'bad')
  html += inspRow('domain preimage', `"${esc(domainLabel)}" ‖ ${v1Prefixed ? 'payload' : 'fullAddress'}`)
  if (!lenOk) html += inspRow('error', `digest length must be ${algo.digest}B for ${hashName}`, 'bad')
  const digestHex = bytesToHex(cid.digest)
  html += inspRow('digest (hex)', digestHex)
  html += '<div class="insp-sep">Linked Encodings</div>'
  if (kind) html += inspRow('address ID (32B hash)', `${kind}:${digestHex}`, 'dim')
  if (cid.digest.length === 32) html += inspRow('keystore key (bytes32)', `0x${digestHex}`, 'ok')
  if (cid.hashCode === MH_SHA256 && codecOk) html += inspRow('IPFS raw-block CID', esc(mbEncode(bytes, 'b')), 'ok')
  if (lenOk && (poolPrefixed || kind === 'tacit2')) {
    const matchRow = v2Rows.find((r) => {
      const wb = poolPrefixed ? r.poolV2?.wholeBytes : r.wholeBytes
      if (!wb) return false
      return bytesToHex(poolPrefixed ? poolV2Fingerprint(wb, hashName as 'sha2-256') : tacit2Fingerprint(wb, hashName as 'sha2-256')) === digestHex
    })
    if (matchRow) {
      const longAddr = poolPrefixed ? matchRow.poolV2.address : matchRow.tacit2Whole
      if (longAddr) {
        html += inspRow('same-path match', `${esc(matchRow.path)} · validating Full Address`, 'ok')
        return html + '<div class="insp-sep">Full Address from same path</div>' + (poolPrefixed ? inspectPoolV2(longAddr) : inspectStarfish(longAddr))
      }
    }
    const wantKind = poolPrefixed ? 'tacitp2' : 'tacit2'
    if (pastedBundle && pastedBundle.wholeKind === wantKind && pastedBundle.wholeAddr) {
      const wb = hexToBytes(pastedBundle.wholeAddr.slice(poolPrefixed ? 8 : 7))
      if (bytesToHex(poolPrefixed ? poolV2Fingerprint(wb, hashName as 'sha2-256') : tacit2Fingerprint(wb, hashName as 'sha2-256')) === digestHex) {
        html += inspRow('in-memory match', 'Full Address held from pasted session · validating', 'ok')
        return html + '<div class="insp-sep">Full Address (held in memory)</div>' + (poolPrefixed ? inspectPoolV2(pastedBundle.wholeAddr) : inspectStarfish(pastedBundle.wholeAddr))
      }
    }
  }
  if (lenOk && v1Prefixed) {
    const matchRow = v1Rows.find((r) => [r.addr85, r.addr9d, r.addr03, r.addr07, r.addr81].some((a) => {
      if (!a) return false
      try { return bytesToHex(tacit1Fingerprint(tacit1PayloadFromAddress(a), hashName as 'sha2-256')) === digestHex } catch { return false }
    }))
    if (matchRow) {
      const matchedAddr = [matchRow.addr85, matchRow.addr9d, matchRow.addr03, matchRow.addr07, matchRow.addr81].find((a) => {
        if (!a) return false
        try { return bytesToHex(tacit1Fingerprint(tacit1PayloadFromAddress(a), hashName as 'sha2-256')) === digestHex } catch { return false }
      })
      const dm = matchedAddr ? bech32m.decodeUnsafe(matchedAddr, LIMIT) : null
      if (dm) {
        html += inspRow('same-path match', `${esc(matchRow.path)} · validating Bech32m Full Address`, 'ok')
        return html + '<div class="insp-sep">Matched Tacit v1 Full Address</div>' + inspectV1(dm)
      }
    }
    if (pastedBundle && pastedBundle.wholeKind === 'tacit1' && pastedBundle.wholeAddr) {
      try {
        const pl = tacit1PayloadFromAddress(pastedBundle.wholeAddr)
        if (bytesToHex(tacit1Fingerprint(pl, hashName as 'sha2-256')) === digestHex) {
          const dm = bech32m.decodeUnsafe(pastedBundle.wholeAddr, LIMIT)
          if (dm) {
            html += inspRow('in-memory match', 'Full Address held from pasted session · validating', 'ok')
            return html + '<div class="insp-sep">Full Address (held in memory)</div>' + inspectV1(dm)
          }
        }
      } catch {}
    }
  }
  html += inspRow('note', `Unauthenticated lookup digest; resolve the ${v1Prefixed ? 'payload' : '1,254B Full Address'} and validate it.`, 'dim')
  return html
}
function inspectCidTextFromCar(rootBytes: Uint8Array): string {
  return mbEncode(rootBytes, 'b')
}
function inspectCar(raw: string): string {
  let car, parsed
  try {
    car = mbDecode('m' + raw.trim().slice(4))
    parsed = carV1Parse(car)
  } catch (e) {
    return inspLayers([['Format', 'CARv1'], ['Status', 'decode error', 'bad']]) + '<div class="insp-sep">Overview &amp; Integrity</div>' + inspRow('error', esc(e.message), 'bad')
  }
  let html = inspLayers([
    ['Format', 'CARv1 (car:base64)'],
    ['Version', String(parsed.version), parsed.version === 1 ? 'ok' : 'bad'],
    ['Roots', String(parsed.roots.length)],
    ['Blocks', String(parsed.blocks.length), 'ok'],
  ]) + '<div class="insp-sep">Overview &amp; Integrity</div>'
  html += inspRow('format', 'CARv1 · single-block raw address transport (car:base64)')
  html += inspRow('version', String(parsed.version), parsed.version === 1 ? 'ok' : 'bad')
  html += inspRow('roots', parsed.roots.map((r) => inspectCidTextFromCar(r)).join('<br>'))
  html += inspRow('blocks', String(parsed.blocks.length))
  for (const [i, b] of parsed.blocks.entries()) {
    const codecOk = b.parsed.codec === CODEC_RAW
    html += `<div class="insp-sep">Block ${i}</div>`
    html += inspRow('CID', esc(mbEncode(b.cid, 'b')))
    html += inspRow('codec / length', `0x${b.parsed.codec.toString(16)}${codecOk ? ' (raw)' : ''} · ${b.data.length} bytes`, codecOk ? 'ok' : 'bad')
    const domain1 = utf8ToBytes('tacit1-address-id')
    const domain2 = utf8ToBytes('tacit-v2-address-id')
    const domainP2 = utf8ToBytes('tacit-pool-v2-address-id')
    if (codecOk && b.data.length >= 19 && bytesToHex(b.data.subarray(0, 17)) === bytesToHex(domain1)) {
      const inner = b.data.subarray(17)
      if (inner.length >= 2) {
        html += inspRow('preimage', '17-byte "tacit1-address-id" domain removed; embedded Tacit v1 payload follows', 'ok')
        html += inspectTacit1Payload(inner)
      }
    } else if (codecOk && b.data.length === 1273 && bytesToHex(b.data.subarray(0, 19)) === bytesToHex(domain2)) {
      const inner = b.data.subarray(19)
      if (inner.length === 1254 && (inner[0] === 1 || inner[0] === 2)) {
        html += inspRow('preimage', '19-byte "tacit-v2-address-id" domain removed; embedded Full Address follows', 'ok')
        html += inspectStarfish(`tacit2:${bytesToHex(inner)}`)
      }
    } else if (codecOk && b.data.length === 1278 && bytesToHex(b.data.subarray(0, 24)) === bytesToHex(domainP2)) {
      const inner = b.data.subarray(24)
      if (inner.length === 1254 && inner[0] === 1) {
        html += inspRow('preimage', '24-byte "tacit-pool-v2-address-id" domain removed; embedded Pool v2 Full Address follows', 'ok')
        html += inspectPoolV2(`tacitp2:${bytesToHex(inner)}`)
      }
    } else if (codecOk && b.data.length === 1254 && (b.data[0] === 1 || b.data[0] === 2)) {
      html += inspectStarfish(`tacit2:${bytesToHex(b.data)}`)
    }
  }
  return html
}
function inspectPoolV2(raw: string): string {
  const hex = raw.slice(8)
  if (!/^[0-9a-f]+$/i.test(hex)) return inspLayers([['Prefix', 'tacitp2:'], ['Status', 'non-hex', 'bad']]) + '<div class="insp-sep">Overview &amp; Integrity</div>' + inspRow('error', 'non-hex characters after tacitp2:', 'bad')
  if (hex.length === 64) {
    const short = `tacitp2:${hex.toLowerCase()}`
    let html = inspLayers([
      ['Prefix', 'tacitp2:'],
      ['Role', 'Address ID', 'dim'],
      ['Hash', 'SHA-256 · 32B'],
      ['Checksum', 'none (lookup)', 'dim'],
    ]) + '<div class="insp-sep">Overview &amp; Integrity</div>'
    html += inspRow('format', 'tacitp2: · Pool v2 hex')
    html += inspRow('role', 'Address ID (32B lookup hash; no checksum)')
    html += inspRow('address ID (32B hash)', esc(short), 'ok')
    const match = v2Rows.find((r) => r.poolV2 && r.poolV2.short.toLowerCase() === short)
    if (match) {
      html += inspRow('same-path match', `${esc(match.path)} · validating Full Address`, 'ok')
      return html + '<div class="insp-sep">Full Address from same path</div>' + inspectPoolV2(match.poolV2.address)
    }
    if (pastedBundle && pastedBundle.wholeKind === 'tacitp2' && pastedBundle.wholeAddr) {
      const wb = hexToBytes(pastedBundle.wholeAddr.slice(8))
      if (bytesToHex(poolV2Fingerprint(wb)) === hex.toLowerCase()) {
        html += inspRow('in-memory match', 'Full Address held from pasted session · validating', 'ok')
        return html + '<div class="insp-sep">Full Address (held in memory)</div>' + inspectPoolV2(pastedBundle.wholeAddr)
      }
    }
    return html + inspRow('note', 'No matching derived row in the current page; resolve it and compare SHA-256("tacit-pool-v2-address-id" ‖ fullAddress).', 'dim')
  }
  if (hex.length !== 2508) return inspLayers([['Prefix', 'tacitp2:'], ['Length', `${hex.length} hex`, 'bad']]) + '<div class="insp-sep">Overview &amp; Integrity</div>' + inspRow('error', `length ${hex.length} hex chars · expected 64 or 2508`, 'bad')
  const b = hexToBytes(hex.toLowerCase())
  const version = b[0], npk = bytesToBig(b.subarray(1, 33))
  const want = b.subarray(1250, 1254), sum = sha256(concatBytes(utf8ToBytes('tacit-pool-v2-address'), b.subarray(0, 1250))).subarray(0, 4)
  const ok = sum.every((x, j) => x === want[j])
  let html = inspLayers([
    ['Prefix', 'tacitp2:'],
    ['Version', `0x${version.toString(16).padStart(2, '0')}`, version === 1 ? 'ok' : 'bad'],
    ['npk', '32B', npk > 0n && npk < POOL_V2_R ? 'ok' : 'bad'],
    ['scanKey', '33B'],
    ['ML-KEM-768 ek', '1,184B'],
    ['Checksum', ok ? '4B valid ✓' : '4B invalid ✗', ok ? 'ok' : 'bad'],
  ]) + '<div class="insp-sep">Overview &amp; Integrity</div>'
  html += inspRow('format', 'tacitp2: · Pool v2 hex')
  html += inspRow('role', 'Full Address (payable, 1,254B)', 'ok')
  html += inspRow('version', `0x${version.toString(16).padStart(2, '0')}${version === 1 ? ' (pool v2)' : ' (unsupported)'}`, version === 1 ? 'ok' : 'bad')
  html += inspRow('checksum', `${bytesToHex(want)} · ${ok ? 'valid' : `INVALID (expected ${bytesToHex(sum)})`}`, ok ? 'ok' : 'bad')
  html += '<div class="insp-sep">Decoded Public Keys</div>'
  html += inspRow('npk (32B)', `${bytesToHex(b.subarray(1, 33))} <span class="${npk > 0n && npk < POOL_V2_R ? 'ok' : 'bad'}">(${npk > 0n && npk < POOL_V2_R ? 'field element' : 'out of field'})</span>`)
  const scan = b.subarray(33, 66)
  let scanNote = bytesToHex(scan)
  try { secp256k1.ProjectivePoint.fromHex(scan); scanNote += ' <span class="ok">(valid point)</span>' } catch { scanNote += ' <span class="bad">(invalid point)</span>' }
  html += inspRow('scanKey (33B)', scanNote)
  const ek = b.subarray(66, 1250)
  let ekNote = `${bytesToHex(ek.subarray(0, 16))}… (1,184B)`
  try { ml_kem768.encapsulate(ek, new Uint8Array(32)); ekNote += ' <span class="ok">(modulus ok)</span>' } catch { ekNote += ' <span class="bad">(modulus check failed)</span>' }
  html += inspRow('ML-KEM-768 ek', ekNote)
  html += '<div class="insp-sep">Linked Encodings</div>'
  html += inspRow('address ID (32B hash)', 'tacitp2:' + bytesToHex(sha256(concatBytes(utf8ToBytes('tacit-pool-v2-address-id'), b))), 'ok')
  return html
}
function inspectStarfish(raw: string): string {
  const hex = raw.slice(7)
  if (!/^[0-9a-f]+$/i.test(hex)) return inspLayers([['Prefix', 'tacit2:'], ['Status', 'non-hex', 'bad']]) + '<div class="insp-sep">Overview &amp; Integrity</div>' + inspRow('error', 'non-hex characters after tacit2:', 'bad')
  if (hex.length === 64) {
    const short = `tacit2:${hex.toLowerCase()}`
    let html = inspLayers([
      ['Prefix', 'tacit2:'],
      ['Role', 'Address ID', 'dim'],
      ['Hash', 'SHA-256 · 32B'],
      ['Checksum', 'none (lookup)', 'dim'],
    ]) + '<div class="insp-sep">Overview &amp; Integrity</div>'
    html += inspRow('format', 'tacit2: · Starfish V2 hex')
    html += inspRow('role', 'Address ID (32B lookup hash; no checksum)')
    html += inspRow('address ID (32B hash)', esc(short), 'ok')
    const match = v2Rows.find((r) => r.tacit2Short && r.tacit2Short.toLowerCase() === short)
    if (match && match.tacit2Whole) {
      html += inspRow('same-path match', `${esc(match.path)} · validating Full Address`, 'ok')
      return html + '<div class="insp-sep">Full Address from same path</div>' + inspectStarfish(match.tacit2Whole)
    }
    if (pastedBundle && pastedBundle.wholeKind === 'tacit2' && pastedBundle.wholeAddr) {
      const wb = hexToBytes(pastedBundle.wholeAddr.slice(7))
      if (bytesToHex(tacit2Fingerprint(wb)) === hex.toLowerCase()) {
        html += inspRow('in-memory match', 'Full Address held from pasted session · validating', 'ok')
        return html + '<div class="insp-sep">Full Address (held in memory)</div>' + inspectStarfish(pastedBundle.wholeAddr)
      }
    }
    return html + inspRow('note', 'No matching derived row in the current page; resolve it and compare SHA-256("tacit-v2-address-id" ‖ fullAddress).', 'dim')
  }
  if (hex.length !== 2508) return inspLayers([['Prefix', 'tacit2:'], ['Length', `${hex.length} hex`, 'bad']]) + '<div class="insp-sep">Overview &amp; Integrity</div>' + inspRow('error', `length ${hex.length} hex chars · expected 64 or 2508`, 'bad')
  const b = hexToBytes(hex.toLowerCase())
  const version = b[0]
  const want = b.subarray(1250, 1254)
  let csumChip = '4B dep-bound', csumCls: string | undefined = 'dim', csumRow = `${bytesToHex(want)} · deployment-bound; needs chain_binding`, csumRowCls = 'dim'
  if (version === 1) {
    const sum = sha256(concatBytes(utf8ToBytes('tacit-v2-address'), b.subarray(0, 1250))).subarray(0, 4)
    const ok = sum.every((x, j) => x === want[j])
    csumChip = ok ? '4B valid ✓' : '4B invalid ✗'
    csumCls = ok ? 'ok' : 'bad'
    csumRow = `${bytesToHex(want)} · ${ok ? 'valid' : `INVALID (expected ${bytesToHex(sum)})`}`
    csumRowCls = ok ? 'ok' : 'bad'
  }
  let html = inspLayers([
    ['Prefix', 'tacit2:'],
    ['Version', `0x${version.toString(16).padStart(2, '0')}`, version === 1 || version === 2 ? 'ok' : 'bad'],
    ['ownerKey', '32B'],
    ['scanKey', '33B'],
    ['ML-KEM-768 ek', '1,184B'],
    ['Checksum', csumChip, csumCls],
  ]) + '<div class="insp-sep">Overview &amp; Integrity</div>'
  html += inspRow('format', 'tacit2: · Starfish V2 hex')
  html += inspRow('role', 'Full Address (payable, 1,254B)', 'ok')
  html += inspRow('version', `0x${version.toString(16).padStart(2, '0')}${version === 1 ? ' (alpha)' : version === 2 ? ' (deployment-bound)' : ' (unsupported)'}`, version === 1 || version === 2 ? 'ok' : 'bad')
  if (version === 1 || version === 2) html += inspRow('checksum', csumRow, csumRowCls)
  html += '<div class="insp-sep">Decoded Public Keys</div>'
  html += inspRow('ownerKey (32B)', bytesToHex(b.subarray(1, 33)))
  const scan = b.subarray(33, 66)
  let scanNote = bytesToHex(scan)
  try { secp256k1.ProjectivePoint.fromHex(scan); scanNote += ' <span class="ok">(valid point)</span>' } catch { scanNote += ' <span class="bad">(invalid point)</span>' }
  html += inspRow('scanKey (33B)', scanNote)
  const ek = b.subarray(66, 1250)
  let ekNote = `${bytesToHex(ek.subarray(0, 16))}… (1,184B)`
  try { ml_kem768.encapsulate(ek, new Uint8Array(32)); ekNote += ' <span class="ok">(modulus ok)</span>' } catch { ekNote += ' <span class="bad">(modulus check failed)</span>' }
  html += inspRow('ML-KEM-768 ek', ekNote)
  html += '<div class="insp-sep">Linked Encodings</div>'
  html += inspRow('address ID (32B hash)', 'tacit2:' + bytesToHex(sha256(concatBytes(utf8ToBytes('tacit-v2-address-id'), b))), 'ok')
  return html
}
function inspectStealth(raw: string): string {
  let html = inspLayers([
    ['Standard', 'ERC-5564'],
    ['Scheme', '1 (secp256k1)', 'ok'],
    ['Payload', '66B (2 keys)'],
  ]) + '<div class="insp-sep">Overview &amp; Integrity</div>'
  html += inspRow('format', 'st:eth: scheme-1 stealth meta-address')
  try {
    const m = parseStealthMeta(raw)
    html += inspRow('scheme', '1 (secp256k1)', 'ok')
    html += '<div class="insp-sep">Decoded Public Keys</div>'
    html += inspRow('spend pub', m.PSpend, 'ok')
    html += inspRow('view pub', m.PView, 'ok')
    html += inspRow('note', 'Classical scheme-1; scheme-3 PQ is ERC-8441.', 'dim')
  } catch (e) {
    html += inspRow('error', esc(e.message), 'bad')
  }
  return html
}
$('addrIn').addEventListener('input', () => {
  inspectHint = ''
  inspectCtx = null
  const raw = $('addrIn').value.trim()
  if (pastedBundle && !bundleMatchesValue(pastedBundle, raw)) pastedBundle = null
  renderInspFormats(raw, '')
  inspect()
  syncExamples()
  renderQr()
})
$('inspectBtn').onclick = () => {
  const dlg = $('inspectModal')
  if (dlg && dlg.hasAttribute('open')) { closeInspector(); return }
  inspectCtx = null
  openInspector($('addrIn').value.trim())
}
$('inspectQrBtn').onclick = () => { qrVisible = !qrVisible; renderQr() }
window.addEventListener('resize', syncTopbarHeight)
document.querySelector('.brand a')?.addEventListener('click', () => {
  if ($('inspectModal')?.hasAttribute('open')) closeInspector()
})
syncTopbarHeight()
$('inspectClose').onclick = closeInspector
$('inspectBackdrop')?.addEventListener('click', closeInspector)
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && $('inspectModal')?.hasAttribute('open')) closeInspector()
})
$('inspectModal').addEventListener('click', (e) => {
  const fmtBtn = e.target.closest('button[data-fmt-val]')
  if (!fmtBtn) return
  e.preventDefault()
  const val = fmtBtn.dataset.fmtVal || ''
  if (fmtBtn.dataset.fmtLoadSuite !== undefined) {
    inspectCtx = {
      suite: Number(fmtBtn.dataset.fmtLoadSuite),
      idx: Number(fmtBtn.dataset.fmtLoadIdx),
      field: fmtBtn.dataset.fmtField || '',
    }
    pastedBundle = null
  } else if (inspectCtx && fmtBtn.dataset.fmtField) {
    inspectCtx = { ...inspectCtx, field: fmtBtn.dataset.fmtField }
  }
  inspectHint = ''
  $('addrIn').value = val
  renderInspFormats(val.trim(), '')
  inspect()
  syncExamples()
  renderQr()
})
$('inspectModal').addEventListener('close', () => { qrVisible = false; inspectHint = ''; inspectCtx = null; pastedBundle = null; renderQr(); renderInspFormats('', ''); document.documentElement.classList.remove('modal-open') })
document.addEventListener('click', (e) => {
  const b = e.target.closest('.inspect-btn, .shortval')
  if (!b) return
  e.preventDefault()
  pastedBundle = null
  if (b.dataset.rowSuite !== undefined && b.dataset.rowIdx !== undefined) {
    inspectCtx = {
      suite: Number(b.dataset.rowSuite),
      idx: Number(b.dataset.rowIdx),
      field: b.dataset.rowField || '',
      label: b.dataset.rowLabel || '',
    }
  } else {
    inspectCtx = null
  }
  openInspector(b.dataset.inspect || '', true, b.dataset.inspectKind || '')
})
const setExample = (id: string, value: string): void => {
  const el = $(id)
  if (el) el.onclick = () => {
    inspectHint = ''
    inspectCtx = null
    pastedBundle = null
    $('addrIn').value = value
    renderInspFormats(value.trim(), '')
    inspect()
    syncExamples()
    renderQr()
  }
}
setExample('exTacit1', 'tacit1qqpsxr8grjvk4asyvlk4aguyd0suvtmg3cevxxcznec82u70rrxps7hjqgedd68hq0su4dzzvcsl482xhz8put8p5fv7qctmg7k9twznf6lngqcvaqwfj6hkq3n76h4rs347r330dz8r9scmq208qatneuvvcxr67gpe2s29')
setExample('exUnified', 'tacit1qzzs9xyupdmvk43ew87un0hnrmqxcdtq7vjf6mhfuhvrc4mz2ktwqhm0qdk5lnmv6yyy73yd0mccau2em5n66y5a0pyh3xfuhzwmf8g39kctxqngxmx5kxhvt2xqfmf4rufjqgcrgplldjykhww6nnq83gv2kcplcplm0hgggeadk2kqtqtqrk6qpedvat59c6sdeam6ankwjfjgldpjp05v82lv45dajuwype9n88tfdv4d0ta6qyvd9zzzwq58ed9pq75emyyf75')
setExample('exBp1', 'bp1qf5rdn2trtk94rqya5637yeqyvp5qllkeztth8dfesrc5x9tvqluqlahm5yyv7km9tq9s9spmdqqukkw46zudgxu7aawem8fyey0kseqh6xr40k26x7ew8zqujenn45kk2kh47aqzxxj3pp8q2rukjss02vszf7eaa')
setExample('exTacit2', 'tacit2:603e6363623c602a9e82c9890ce4b162799a873fab2269c97caae4195971ad31')
setExample('exCid', 'tacit2bafkreiffsgtnic7uebaeuaixgph3pmmq2ywglpylzwrswv5so7m23hyuny')
setExample('exStealth', '0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817980279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798')

for (const el of document.querySelectorAll('[data-global-lock]')) {
  el.onclick = () => { locked = !locked; applySecretState() }
}
applySecretState()
derive()
loadStarfish()


// ── Tacit palette theme toggle (system default + persisted choice) ──
function isDarkNow() {
  const t = document.documentElement.dataset.theme
  if (t === 'dark') return true
  if (t === 'light') return false
  return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches
}
const SUN_ICON = '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.9 4.9l1.4 1.4m11.4 11.4l1.4 1.4M2 12h2m16 0h2M4.9 19.1l1.4-1.4m11.4-11.4l1.4-1.4"/></svg>'
const MOON_ICON = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20 14.5A8 8 0 019.5 4 8.5 8.5 0 1020 14.5z"/></svg>'
function syncThemeBtn() {
  const dark = isDarkNow()
  $('themeBtn').innerHTML = dark ? SUN_ICON : MOON_ICON
  const label = dark ? 'Switch to light mode' : 'Switch to dark mode'
  $('themeBtn').setAttribute('aria-label', label)
  $('themeBtn').setAttribute('aria-pressed', String(dark))
  $('themeBtn').title = label
  for (const meta of document.querySelectorAll('meta[name="theme-color"]')) meta.setAttribute('content', dark ? '#15130E' : '#E8E0CC')
}
syncThemeBtn()
$('themeBtn').onclick = () => {
  const next = isDarkNow() ? 'light' : 'dark'
  document.documentElement.dataset.theme = next
  try { localStorage.setItem('tacit-bip39-theme', next) } catch {}
  syncThemeBtn()
}
if (window.matchMedia) window.matchMedia('(prefers-color-scheme: dark)').addEventListener?.('change', syncThemeBtn)

// ── minimal PWA: offline cache + user-approved update / install ───
let installPrompt = null
const isStandalone = () => (window.matchMedia && window.matchMedia('(display-mode: standalone)').matches) || window.navigator.standalone === true
if (isStandalone()) $('installBtn').hidden = true
window.addEventListener('beforeinstallprompt', (e) => {
  e.preventDefault()
  installPrompt = e
  $('installBtn').hidden = isStandalone()
})
if (window.matchMedia) window.matchMedia('(display-mode: standalone)').addEventListener?.('change', () => {
  if (isStandalone()) $('installBtn').hidden = true
})
$('installBtn').onclick = async () => {
  if (!installPrompt) return
  installPrompt.prompt()
  try { await installPrompt.userChoice } catch {}
  installPrompt = null
  $('installBtn').hidden = true
}
window.addEventListener('appinstalled', () => {
  installPrompt = null
  $('installBtn').hidden = true
})
function showUpdate(worker: ServiceWorker): void {
  $('updateBar').hidden = false
  $('applyUpdate').onclick = () => worker.postMessage({ type: 'SKIP_WAITING' })
}
async function initPWA() {
  if (!('serviceWorker' in navigator) || !location.protocol.startsWith('http')) return
  try {
    const reg = await navigator.serviceWorker.register('./sw.js', { scope: './' })
    if (reg.waiting) showUpdate(reg.waiting)
    reg.addEventListener('updatefound', () => {
      const nw = reg.installing
      if (!nw) return
      nw.addEventListener('statechange', () => {
        if (nw.state === 'installed' && navigator.serviceWorker.controller) showUpdate(nw)
      })
    })
    let reloading = false
    let hadController = Boolean(navigator.serviceWorker.controller)
    navigator.serviceWorker.addEventListener('controllerchange', () => {
      // First install: clients.claim() presents the first controller. Do not reload;
      // reload only when a waiting update replaces an existing controller.
      if (!hadController) { hadController = true; return }
      if (reloading) return
      reloading = true
      location.reload()
    })
  } catch {}
}
initPWA()
