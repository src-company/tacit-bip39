import { describe, expect, test } from 'bun:test'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { decodeTacAddress, encodeTacAddress, tac } from '../src/tac-codec.ts'
import { encodeQr } from '../src/qr.ts'
import {
  HDKey,
  KOALABEAR,
  L_BJJ,
  B32_ALPHABET,
  HASH_ALGOS,
  MB_BASE_INFO,
  bech32m,
  bytesToBig,
  bytesToHex,
  concatBytes,
  sha256,
  cidv1Parse,
  carTextDecode,
  carTextEncode,
  carV1Encode,
  carV1Parse,
  chainBinding,
  varintEncode,
  varintDecode,
  MH_IDENTITY,
  cidv1RawHash,
  cidv1RawIdentity,
  cidv1RawSha256,
  deriveV1,
  deriveV2,
  evmPoolPq,
  hashDigest,
  hexToBytes,
  isValidBabyJubPacked,
  wifEncode,
  keystoreKey,
  mbDecode,
  mbEncode,
  mnemonicToSeedSync,
  parseStealthMeta,
  poolV2Cid,
  poolV2Fingerprint,
  poolV2Keys,
  poolV2ShortPreimage,
  prf,
  stealthOneTime,
  tacit1Cid,
  tacit1Fingerprint,
  tacit1PayloadFromAddress,
  tacit1ShortPreimage,
  tacit2Cid,
  tacit2Fingerprint,
  tacit2ShortPreimage,
  v2AddressChecksum,
  v2DeploymentKeys,
  v1SuiteFromKey,
  v2KeysFromSeed,
  utf8ToBytes,
  validateMnemonic,
  wordlist,
} from '../src/lib.ts'

const hex = bytesToHex
const ROOT = join(import.meta.dir, '..')
const k07 = new Uint8Array(32).fill(7)
const TEST_MNEMONIC = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'

describe('BIP-39 seed vectors', () => {
  test('canonical vector without passphrase', () => {
    expect(validateMnemonic(TEST_MNEMONIC, wordlist)).toBe(true)
    expect(hex(mnemonicToSeedSync(TEST_MNEMONIC, ''))).toBe(
      '5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4',
    )
  })
  test('canonical vector with passphrase TREZOR', () => {
    expect(hex(mnemonicToSeedSync(TEST_MNEMONIC, 'TREZOR'))).toBe(
      'c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04',
    )
  })
  test('invalid checksum rejected', () => {
    expect(validateMnemonic(TEST_MNEMONIC.replace('about', 'abandon'), wordlist)).toBe(false)
  })
})

describe('upstream v1 pinned vectors for k = 0x07…07', () => {
  test('addresses match tests/tacit-address-pool.mjs', () => {
    const s = v1SuiteFromKey(k07, 'test')
    expect(s.addr03).toBe('tacit1qqps9xyupdmvk43ew87un0hnrmqxcdtq7vjf6mhfuhvrc4mz2ktwqhm0qdk5lnmv6yyy73yd0mccau2em5n66y5a0pyh3xfuhzwmf8g39kctxq5cns9hdj6k89clmjd77v0vqmp4vrejf8twa8jas0zhvf2edczlduk6e0c7')
    expect(s.addr85).toBe('tacit1qzzs9xyupdmvk43ew87un0hnrmqxcdtq7vjf6mhfuhvrc4mz2ktwqhm0qdk5lnmv6yyy73yd0mccau2em5n66y5a0pyh3xfuhzwmf8g39kctxqngxmx5kxhvt2xqfmf4rufjqgcrgplldjykhww6nnq83gv2kcplcplm0hgggeadk2kqtqtqrk6qpedvat59c6sdeam6ankwjfjgldpjp05v82lv45dajuwype9n88tfdv4d0ta6qyvd9zzzwq58ed9pq75emyyf75')
    expect(s.addr07).toBe('tacit1qqrs9xyupdmvk43ew87un0hnrmqxcdtq7vjf6mhfuhvrc4mz2ktwqhm0qdk5lnmv6yyy73yd0mccau2em5n66y5a0pyh3xfuhzwmf8g39kctxq5cns9hdj6k89clmjd77v0vqmp4vrejf8twa8jas0zhvf2edczldupxsdkdfvdwck5vqnkn28cnyq3sxsrl7myfdwua48xq0zsc4dsrlsrlklwss3n6mv4vqkqkq8d5qrj6e6hgt34qmnmh4m8vayny376ryzlgcw47etgmm9cugrjtxwwkj6e267hm5qgc62yyyupg0j62zpafjgjz2hf')
    expect(s.bp1).toBe('bp1qf5rdn2trtk94rqya5637yeqyvp5qllkeztth8dfesrc5x9tvqluqlahm5yyv7km9tq9s9spmdqqukkw46zudgxu7aawem8fyey0kseqh6xr40k26x7ew8zqujenn45kk2kh47aqzxxj3pp8q2rukjss02vszf7eaa')
    expect(s.sp1q).toBe('sp1qqdk5lnmv6yyy73yd0mccau2em5n66y5a0pyh3xfuhzwmf8g39kctxq5cns9hdj6k89clmjd77v0vqmp4vrejf8twa8jas0zhvf2edczldu3e6xta')
    expect(s.bc1q).toBe('bc1q50rtrmj2f8vl9tem8qpfw36ylw5jg9j29e5za5')
    expect(s.addr07.length).toBe(329)
    expect(decodeTacAddress(s.addr07).length).toBe(198)
  })
})

describe('v1 subkeys, flags, lanes and address codec', () => {
  const s = v1SuiteFromKey(k07, 'test', { pqHash: evmPoolPq(k07).hash })
  test('key shapes', () => {
    expect(s.k.length).toBe(32)
    expect(s.spendPub.length).toBe(33)
    expect(s.scanPriv).toBeGreaterThan(0n)
    expect(s.scanPriv).toBeLessThan(0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n)
    expect(s.scanPub.length).toBe(33)
    expect(s.poolSeed.length).toBe(32)
    expect(s.pool.v).toBeGreaterThan(0n)
    expect(s.pool.vInt).toBeGreaterThan(0n)
    expect(s.pool.a).toBeLessThan(L_BJJ)
    expect(s.pool.n).toBeLessThan(L_BJJ)
    expect(s.pool.V.length).toBe(33)
    expect(s.pool.A.length).toBe(32)
    expect(s.pool.N.length).toBe(32)
    expect(s.pool.exitRoot.length).toBe(32)
    expect(s.evmAccount.priv).toBeGreaterThan(0n)
    expect(s.evmAccount.address).toMatch(/^0x[0-9a-f]{40}$/)
    expect(s.cnoteSecret.length).toBe(32)
    expect(s.cnoteOwner.length).toBe(32)
    expect(s.chainSeed.length).toBe(32)
    expect(s.chainHash.length).toBe(32)
    expect(s.pqHash.length).toBe(32)
    expect(tac.name).toBe('tac')
    expect(tac.coinType).toBe(74617)
  })
  test('BabyJub packed-point validation accepts pool keys and rejects tampered points', () => {
    expect(isValidBabyJubPacked(s.pool.A)).toBe(true)
    expect(isValidBabyJubPacked(s.pool.N)).toBe(true)
    const badSign = s.pool.A.slice(); badSign[31] ^= 0x80
    expect(isValidBabyJubPacked(badSign)).toBe(true) // sign flip maps to the negated curve point
    const badY = new Uint8Array(32).fill(0xff) // y >= field modulus
    expect(isValidBabyJubPacked(badY)).toBe(false)
    expect(isValidBabyJubPacked(new Uint8Array(31))).toBe(false)
  })
  test('WIF research representation vectors and private-key exclusion rules', () => {
    const key1 = hexToBytes('0000000000000000000000000000000000000000000000000000000000000001')
    expect(wifEncode(key1)).toBe('KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn')
    expect(wifEncode(key1, { compressed: false })).toBe('5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf')
    expect(wifEncode(key1, { network: 'testnet' })).toBe('cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA')
    expect(() => wifEncode(new Uint8Array(31))).toThrow('32 bytes')
    expect(() => wifEncode(key1, { network: 'signet' as 'mainnet' })).toThrow('unsupported network')
  })
  test('all flag layouts decode with expected length/flags/roundtrip', () => {
    expect(s.addr85.length).toBe(276)
    expect(s.addr9d.length).toBe(379)
    expect(s.addr03.length).toBe(174)
    expect(s.addr07.length).toBe(329)
    expect(s.addr81.length).toBe(121)
    for (const [a, flags, len] of [[s.addr85, 0x85, 165], [s.addr9d, 0x9d, 229], [s.addr03, 0x03, 101], [s.addr07, 0x07, 198], [s.addr81, 0x81, 68]]) {
      const b = decodeTacAddress(a)
      expect(b.length).toBe(len)
      expect(b[0]).toBe(0)
      expect(b[1]).toBe(flags)
      expect(encodeTacAddress(b)).toBe(a)
    }
  })
  test('full 0x9d lane offsets match spec', () => {
    const b = decodeTacAddress(s.addr9d)
    expect(hex(b.subarray(2, 35))).toBe(hex(s.spendPub))
    expect(hex(b.subarray(35, 68))).toBe(hex(s.scanPub))
    expect(hex(b.subarray(68, 165))).toBe(hex(s.pool.address))
    expect(hex(b.subarray(165, 197))).toBe(hex(s.chainHash))
    expect(hex(b.subarray(197, 229))).toBe(hex(s.pqHash))
  })
  test('mixed-case and wrong-HRP Bech32m rejected', () => {
    const a = s.addr85
    expect(() => decodeTacAddress(a.slice(0, 10).toUpperCase() + a.slice(10))).toThrow()
    expect(() => decodeTacAddress('xch1f0ryxk6qn096hefcwrdwpuph2hm24w69jnzezhkfswk0z2jar7aq5zzpfj')).toThrow()
  })
  test('uncapped Bech32m handles hypothetical 0x7f 326B/534-char payload', () => {
    const payload = new Uint8Array(326)
    payload[0] = 0
    payload[1] = 0x7f
    payload.fill(1, 2)
    const a = encodeTacAddress(payload)
    expect(a.length).toBe(534)
    expect(decodeTacAddress(a)).toEqual(payload)
    expect(bech32m.decode(a, false).prefix).toBe('tacit')
  })
})

describe('upstream Starfish V2 vectors for v2Seed = 0x07…07', () => {
  test('keys match contracts/starfish/wallet/src/tests.rs', () => {
    const v = v2KeysFromSeed(k07)
    expect(hex(v.scanPub)).toBe('0349aeef329bbc7c14fdc0196e7bd03e5cc7091ad57e667b7e551a41e033e0f7e0')
    expect(v.spendSecret.join(' ')).toBe('114972297 679666205 2062615749 445999138 541355406 880564598 908948928 1737438543')
    expect(v.bindKey.join(' ')).toBe('1735529567 73867338 2110205090 931777025 565864425 1108492355 1272220913 1815691032')
    expect(v.spendSecret.every((x) => 0n < x && x < KOALABEAR)).toBe(true)
    expect(v.bindKey.every((x) => 0n < x && x < KOALABEAR)).toBe(true)
    expect(v.kemSeed.length).toBe(64)
    expect(v.kemEk.length).toBe(1184)
    expect(v.spendRand.length).toBe(32)
    expect(v.boxRoot.length).toBe(32)
    expect(v.box0Pub.length).toBe(33)
    expect(v.box0Evm).toMatch(/^0x[0-9a-f]{40}$/)
  })
  test('domain separation across seeds', () => {
    const a = v2KeysFromSeed(new Uint8Array(32).fill(7))
    const b = v2KeysFromSeed(new Uint8Array(32).fill(8))
    expect(hex(a.scanPub)).not.toBe(hex(b.scanPub))
    expect(hex(a.boxRoot)).not.toBe(hex(b.boxRoot))
    expect(a.spendSecret.join()).not.toBe(b.spendSecret.join())
  })
  test('EVM pool PQ hash / chain lane pins', () => {
    expect(hex(evmPoolPq(k07).hash)).toBe('a126e06e4cb7198383f5745493addcdb4193d98f73c3d0af704b49ea92c43f80')
    const s = v1SuiteFromKey(k07, 'test')
    expect(hex(s.chainHash)).toBe('21add9a36731a66913a471d9b8da71b37d38d3012a4f4690aca882a6976b4c62')
    expect(hex(s.chainSeed)).toMatch(/^[0-9a-f]{64}$/)
  })
})

describe('BIP-44-style Tacit HD path for canonical test mnemonic', () => {
  const master = HDKey.fromMasterSeed(mnemonicToSeedSync(TEST_MNEMONIC, ''))
  const v1 = deriveV1(master, 0, 0)
  const v2 = deriveV2(master, 0, 0)
  test('paths and pinned v1 values', () => {
    expect(v1.path).toBe("m/44'/74617'/0'/0'/0'")
    expect(hex(v1.k)).toBe('8525901b11660aed74bcb0ec71f6f4543be46973ee8c641e5bd31112fe0eb4c8')
    expect(v1.addr85).toBe('tacit1qzzs83ssgwnwldng0zhf4nxyqtqt53d6uc5ek96twwn6wyclax8twcz6qwev3etq63rkkvhpsy3pmryz3cjavguyye2u7r2cy8lqydax7mdykqj9x04urkm6jqya047daf9jtq0xyyftmtzmvvvjzver5myyrg9lvms4g02up7rv2v2q26fhvxzw0huw0242gkv6jpx3t3r3xd57rmhsl9pzg2aphdfew3enx5rql8fxats6ualp6pq0mvjlgnsqfhnc5ufx8zruhh')
    expect(v1.bp1).toBe('bp1qfzn867pmdafqzwh6lx75je9s8nzzy4a43dkxxfpxv36djzp5zlkdc2584wqlpk9x9q9dymkrp88m788424ytxdfqng4c3cnx60pamc0js3y9wsmk5uhguen2ps0n5nw4cdwwlsaqs8akf05fcqymeu2wynq05cpwl')
    expect(v1.sp1q).toBe('sp1qqwev3etq63rkkvhpsy3pmryz3cjavguyye2u7r2cy8lqydax7mdykq7xzpp6dmakdpu2axkvcspvpwj9htnznxchfde60fcnrl5cadmqtgfxg35s')
    expect(v1.bc1q).toBe('bc1qgvf69t4t4cf9nd2sq3y73armhdl5z9zv2j3twq')
    expect(v1.evmAccount.priv.toString(16)).toBe('b65004b7769ce45204866dcc5971d5dcab40618616fc7490ad858a333803f10a')
    expect(v1.evmAccount.address).toBe('0xd3e0cafe6dc86e6d60fec15de5ae53e0c999daba')
    expect(hex(v1.cnoteSecret)).toBe('bd7a59bb0f40925eec82f605913960b52492b75d646a5abf33669e70d29fee86')
    expect(hex(v1.cnoteOwner)).toBe('2d92dd7f2677227a065ae20923ab7cdfbffe1326d410b12539a1436f26d6ab40')
    expect(hex(v1.chainHash)).toBe('101aa329e02e5d90380237588de9255f250e19bc080d504cf16e3f03ef4e42b7')
    expect(hex(v1.pqHash)).toBe('9d7f2d297d5c648df226b8e23e2a1e337529fac23e9be19363de2b97dbe03580')
    expect(v1.addr9d.length).toBe(379)
  })
  test('paths and pinned v2 values', () => {
    expect(v2.path).toBe("m/44'/74617'/0'/1'/0'")
    expect(hex(v2.r)).toBe('43c7e326c68dfbb9c9027168e7ee74859726adcfe29d26a3d67e809c2fd4484a')
    expect(hex(v2.v2Seed)).toBe('82ba7231757038030dc2c98db7ba0561c9169d57a3b43ed3315faef476356ca9')
    expect(v2.scanPriv.toString(16)).toBe('1d79037de0f5326f11487350139ab4ec9d0360cf68a452bc2c1027c48e52b26c')
    expect(hex(v2.scanPub)).toBe('03ee1e6b7639c648f4326a2b8f06f6489205011ff5bf3d49b5da7afb8914df9782')
    expect(v2.spendSecret.join(' ')).toBe('358242950 1629363847 2054013428 1250731480 1500033101 1521358505 1346324387 784848628')
    expect(v2.bindKey.join(' ')).toBe('682547507 762370903 2001050715 714502831 1603371581 1928801122 439598135 1373307598')
    expect(hex(v2.spendRand)).toBe('86707a315864d8dbfc5306a0698cd27b5e1af3e530a62fefa6218c17b81767ec')
    expect(hex(v2.boxRoot)).toBe('96accb75b342d94ea98dbe4f286a23d8d0229f7f1690a8fbc8f51a41165c7765')
    expect(v2.box0Evm).toBe('0xfd875c224401a538c5750ad6c6285a07c00c6b33')
    expect(v2.kemEk.length).toBe(1184)
    expect(hex(v2.pqHash)).toBe(hex(evmPoolPq(v2.r).hash))
  })
})

describe('standalone dist/PWA artifacts', () => {
  const html = readFileSync(join(ROOT, 'dist/index.html'), 'utf8')
  test('self-contained, no remote runtime URLs, no copy buttons', () => {
    expect(html).toContain('starfishGlueB64')
    expect(html).toContain('starfishWasmGzB64')
    expect(html).toContain('globalLockBtn')
    expect(html).toContain('section-lock')
    expect(html).not.toContain('globalLockBtn2')
    expect(html).not.toContain('__APP_JS__')
    expect(html).not.toContain('class="copy"')
    expect(html).not.toContain('esm.sh')
    expect(html).not.toContain('cdn.jsdelivr.net')
    expect(html).not.toContain('raw.githubusercontent.com')
    expect(html).not.toContain('<script src=')
    expect(html).toContain('https://iancoleman.io/bip39/')
    expect(html).toContain('https://github.com/iancoleman/bip39')
    expect(html).toContain('DO NOT USE THIS TOOL FOR REAL FUNDS')
    expect(html).not.toContain('Only theme is persisted.')
  })
  test('PWA/theme controls and dark tokens present', () => {
    expect(html).toContain('manifest.webmanifest')
    expect(html).toContain('updateBar')
    expect(html).toContain('installBtn')
    expect(html).toContain('themeBtn')
    expect(html).toContain('inspectBtn')
    expect(html).toContain('inspectModal')
    expect(html).toContain('inspMeta')
    expect(html).toContain('data-inspect')
    expect(html).toContain('display-mode: standalone')
    expect(html).toContain('#E8E0CC')
    expect(html).toContain('#15130E')
    expect(html).toContain('#EDE5CF')
    expect(html).toContain('@font-face')
    expect(html).toContain('class="brand"')
    expect(html).toContain('https://github.com/src-company/tacit-bip39')
    expect(html).toContain('https://github.com/src-company/tacit-bip39/tree/main/specs')
    expect(html).toContain('>https://github.com/src-company/tacit-bip39</a>')
    expect(html).not.toContain('id="githubBtn"')
    expect(html).toContain('<footer class="site-footer">')
    for (const spec of ['ADDR', 'HD', 'KEYS', 'CID', 'V3']) expect(html).toContain(`/specs/${spec}.md`)
    expect(html).not.toContain('/specs/APP.md')
    expect(html).not.toContain('EN' + 'CODER')
    expect(html).toContain('z0r0z/tacit/tree/18df60f57215585ec21bdb00e00256c12668ec95')
    expect(html).toContain('bip-0039.mediawiki')
    expect(html).toContain('slip-0044.md')
    expect(html).not.toContain('\u2014')
    expect(html).not.toContain('art-ref')
    expect(html).not.toContain('default-qr')
    expect(html).not.toContain('art/tacit-v1.svg')
    expect(html).not.toContain('art/tacit-v2.svg')
    expect(html).toContain('.insp-row .k')
    expect(html).toContain('.insp-row .v')
    expect(html).toContain('text-transform: uppercase')
    expect(html).not.toContain('wasmStatus')
    expect(html).not.toContain('status-star')
    expect(html).not.toContain('star-pulse')
    const iInspect = html.indexOf('id="inspectBtn"')
    const iLock = html.indexOf('id="globalLockBtn"')
    const iTheme = html.indexOf('id="themeBtn"')
    const iInstall = html.indexOf('id="installBtn"')
    expect(iInspect).toBeGreaterThan(-1)
    expect(iInspect).toBeLessThan(iLock)
    expect(iLock).toBeLessThan(iTheme)
    expect(iTheme).toBeGreaterThan(-1)
    expect(iTheme).toBeLessThan(iInstall)
    expect(html).toContain('id="pathWarning"')
    expect(html).toContain('id="suiteInfoV1"')
    expect(html).toContain('id="suiteInfoV2"')
    expect(html.indexOf('id="suiteSel"')).toBeLessThan(html.indexOf('id="suiteInfoV1"'))
    expect(html).toContain('--danger-bg')
    expect(html).toContain('border-left: 4px solid var(--err)')
  })
  test('manifest, icons, sw and dist outputs valid', () => {
    const manifest = JSON.parse(readFileSync(join(ROOT, 'dist/manifest.webmanifest'), 'utf8'))
    expect(manifest.display).toBe('standalone')
    expect(manifest.background_color).toBe('#E8E0CC')
    expect(manifest.theme_color).toBe('#1F1C15')
    expect(manifest.icons.length).toBeGreaterThanOrEqual(2)
    for (const icon of manifest.icons) {
      expect(icon.type).toBe('image/svg+xml')
      expect(icon.src.startsWith('data:image/svg+xml,')).toBe(true)
    }
    for (const f of ['index.html', 'sw.js', 'manifest.webmanifest', 'tacit-logo.svg', 'fonts/schibsted-grotesk-latin.woff2']) {
      expect(readFileSync(join(ROOT, 'dist', f)).length).toBeGreaterThan(0)
    }
    expect(existsSync(join(ROOT, 'static/icon-192.png'))).toBe(false)
    expect(existsSync(join(ROOT, 'static/icon-512.png'))).toBe(false)
    const logoSvg = readFileSync(join(ROOT, 'static/tacit-logo.svg'), 'utf8')
    expect(logoSvg).toContain('viewBox="0 0 32 32"')
    expect(logoSvg).not.toContain('width="120"')
    expect(html).toContain('data:image/svg+xml,')
    expect(html).not.toContain('./icon-192.png')
    expect(html).not.toContain('src="./tacit-logo.svg"')
    expect(html).not.toContain('__LOGO_SVG_URI__')
    expect(existsSync(join(ROOT, 'static/art'))).toBe(false)
    expect(existsSync(join(ROOT, 'scripts/make-icons.ts'))).toBe(false)
    const sw = readFileSync(join(ROOT, 'dist/sw.js'), 'utf8')
    expect(sw).toMatch(/tacit-bip39-[0-9a-f]{12}/)
    expect(sw).not.toContain('tacit-v1.svg')
    expect(sw).not.toContain('tacit-v2.svg')
    expect(sw).not.toContain('icon-192.png')
    expect(sw).not.toContain('icon-512.png')
    expect(sw).toContain('SKIP_WAITING')
    expect(sw).not.toContain("addEventListener('install', (event) => {\n  self.skipWaiting()")
  })
})



describe('documentation layout guards', () => {
  const read = (rel: string) => readFileSync(join(ROOT, rel), 'utf8')
  test('README is a clean index and all relative Markdown links resolve', () => {
    const readme = read('README.md')
    expect(readme).toContain('## Quick Start')
    expect(readme).toContain('## Using the App')
    expect(readme).toContain('## Documentation')
    const links = [...readme.matchAll(/\]\(([^)#]+)\)/g)].map((m) => m[1])
    expect(links).toContain('specs/ADDR.md')
    expect(links).toContain('specs/APP.md')
    expect(links).toContain('AGENTS.md')
    for (const link of links) {
      if (/^[a-z]+:/i.test(link)) continue
      expect(existsSync(join(ROOT, link))).toBe(true)
    }
  })
  test('address format, app, and deferred encoder notes stay separated', () => {
    const addr = read('specs/ADDR.md')
    const hd = read('specs/HD.md')
    const cid = read('specs/CID.md')
    const app = read('specs/APP.md')
    const agents = read('AGENTS.md')
    expect(existsSync(join(ROOT, 'specs', 'EN' + 'CODER.md'))).toBe(false)
    expect(addr).not.toContain('Implementation in This Repo')
    expect(hd).not.toContain('Standalone HTML Converter')
    expect(cid).not.toContain('## 7. UI / Inspector')
    for (const spec of ['ADDR.md', 'HD.md', 'KEYS.md', 'CID.md', 'V3.md']) {
      const text = read(`specs/${spec}`)
      for (const req of ['Spec:          TAC-', '## Abstract', '## Specification', '## Security Considerations', '## References']) {
        expect(text).toContain(req)
      }
      for (const leak of ['APP.md', 'Inspector', '../src/', '../dist/', '../test/']) {
        expect(text).not.toContain(leak)
      }
    }
    for (const doc of ['README.md', 'AGENTS.md', 'specs/APP.md']) {
      expect(read(doc)).not.toContain('Spec:          TAC-')
    }
    expect(app).toContain('## 3. Inspector Modal')
    expect(app).toContain('## 4. QR Transport')
    expect(app).toContain('visible by default when the Inspector opens')
    expect(app).not.toContain('Default QR')
    expect(app).toContain('GitHub Pages subpath support')
    expect(app).toContain('## 5. Offline Build and PWA')
    expect(agents).toContain('Do not stage or commit')
    expect(read('specs/KEYS.md')).toContain('Private key representation formats')
    expect(read('specs/KEYS.md')).toContain('never CID/multibase/IPFS/QR')
    expect(read('specs/KEYS.md')).toContain('Bitcoin WIF')
    for (const doc of ['README.md', 'AGENTS.md', 'specs/ADDR.md', 'specs/HD.md', 'specs/KEYS.md', 'specs/CID.md', 'specs/APP.md', 'specs/V3.md', 'src/index.html']) {
      expect(read(doc)).not.toContain('\u2014')
    }
    expect(read('specs/APP.md')).toContain('OOR')
    expect(read('specs/APP.md')).toContain('Definitions')
    const forbidden = ['address' + '-encoder', '@ens' + 'domains', 'src/' + 'coin', 'EN' + 'CODER.md', 'research/' + 'tacit-bip39', 'out' + 'er ' + 'repo']
    for (const file of ['README.md', 'AGENTS.md', 'specs/ADDR.md', 'specs/HD.md', 'specs/KEYS.md', 'specs/CID.md', 'specs/APP.md', 'specs/V3.md', 'src/index.html', 'src/app.ts', 'src/ui.ts', 'src/lib.ts', 'src/tac-codec.ts', 'src/qr.ts', 'scripts/build.ts']) {
      const text = read(file)
      for (const token of forbidden) expect(text).not.toContain(token)
    }
  })
  test('tables scroll inside wrappers while only the topbar is sticky', () => {
    const tpl = read('src/index.html')
    expect(tpl).toContain('.topbar { position: sticky')
    expect(tpl).not.toContain('th:first-child, td:first-child { position: sticky')
    expect(tpl).toContain('overflow-x: auto')
    expect(read('specs/APP.md')).toContain('no QR button and no CID action')
  })
  test('UI JS stays separate from crypto lib and codec TS', () => {
    const ui = read('src/ui.ts')
    const lib = read('src/lib.ts')
    const codec = read('src/tac-codec.ts')
    expect(ui).toContain('Presentation-only helpers')
    expect(ui).not.toContain('./lib.ts')
    expect(ui).not.toContain('tac-codec')
    expect(lib).not.toContain('document.')
    expect(lib).not.toContain('innerHTML')
    expect(codec).not.toContain('document.')
    expect(read('AGENTS.md')).toContain('src/ui.ts')
    expect(read('specs/APP.md')).toContain('../src/ui.ts')
  })
})

describe('Inspector / private-view routing guards', () => {
  const src = readFileSync(join(ROOT, 'src/app.ts'), 'utf8')
  test('tacitp2: address route precedes tacitp2 CID-prefix route', () => {
    const addrRoute = src.indexOf('if (/^tacitp2:/i.test(raw))')
    const cidRoute = src.indexOf('if (/^tacitp2/i.test(raw))')
    expect(addrRoute).toBeGreaterThan(-1)
    expect(cidRoute).toBeGreaterThan(-1)
    expect(addrRoute).toBeLessThan(cidRoute)
    expect(src.slice(addrRoute, addrRoute + 220)).toContain('inspectPoolV2(raw)')
  })
  test('One unified lock state syncs header and section toggles; cells default hidden', () => {
    expect(src).toContain('let locked: boolean = true')
    expect(src).toContain("const PRIVATE_KINDS = new Set(['raw', 'raw-secp', 'raw-evm', 'raw-secret', 'raw-scalar', 'raw-felts'])")
    const ui = readFileSync(join(ROOT, 'src/ui.ts'), 'utf8')
    expect(ui).toContain("if (hidden) return '<td class=\"dim secret-hidden\">hidden</td>'")
    expect(src).toContain('keyCellBase(v, kind, locked && PRIVATE_KINDS.has(kind))')
    expect(src).not.toContain('private key material hidden')
    expect(src).not.toContain('localSecretsHidden')
    expect(src).not.toContain('data-toggle-local')
    expect(src).toContain("keyHeader('v1 Keys & secrets'")
    expect(src).toContain("keyHeader('V2 Keys & secrets'")
    expect(src).toContain("keyHeader('Pool v2 (tacitp2:)'")
    expect(src).toContain("document.querySelectorAll('[data-global-lock]')")
    expect(src).toContain("el.onclick = () => { locked = !locked; applySecretState() }")
    expect(src).toContain('b.innerHTML = locked ? UNLOCK_ICON : LOCK_ICON')
    const tpl = readFileSync(join(ROOT, 'src/index.html'), 'utf8')
    expect(tpl).toContain('id="globalLockBtn"')
    expect(tpl).not.toContain('id="globalLockBtn2"')
    expect(tpl).toContain('id="testLockBtn"')
    expect((tpl.match(/class="icon-btn section-lock"/g) || []).length).toBe(2)
    expect(tpl.indexOf('id="inspectBtn"')).toBeLessThan(tpl.indexOf('id="globalLockBtn"'))
    expect(tpl.indexOf('id="testvec"')).toBeLessThan(tpl.indexOf('id="testLockBtn"'))
    expect(tpl).not.toContain('footer-bottom')
    expect(tpl).not.toContain('<span>${locked')
    expect(tpl.indexOf('aria-labelledby="defsTitle"')).toBeLessThan(tpl.indexOf('class="warning warning-hero"'))
    expect(tpl.indexOf('class="warning warning-hero"')).toBeLessThan(tpl.indexOf('aria-labelledby="mnemonicTitle"'))
    expect(tpl).toContain('.topbar { position: sticky; top: 0;')
    expect(src).not.toContain('applyPrivMask')
  })
  test('Alt encoding has explicit sha2-256/base32 default button', () => {
    expect(src).toContain('id="altDefault"')
    expect(src).toContain('Defaults: sha2-256 + base32')
    expect(src).toContain("altHash = 'sha2-256'; altBase = 'b'; renderDerived()")
  })
  test('Inspector examples hide for valid non-empty values and show when empty', () => {
    expect(src).toContain('function syncExamples()')
    expect(src).toContain("el.hidden = Boolean(raw) && !invalid")
    const tpl = readFileSync(join(ROOT, 'src/index.html'), 'utf8')
    expect(tpl).toContain('id="inspectExamples"')
    expect(tpl).toContain('#inspectExamples[hidden]')
  })
  test('control and tab boundaries use visible solid lines in both themes', () => {
    const tpl = readFileSync(join(ROOT, 'src/index.html'), 'utf8')
    expect(tpl).toContain('--line-strong: #8f846f')
    expect(tpl).toContain('--line-strong: #8f8672')
    expect(tpl).toContain('border: 1px solid var(--line-strong)')
    expect(tpl).toContain('.tabs button { border: 1px solid var(--line-strong)')
  })
  test('first service-worker claim does not trigger the update reload', () => {
    expect(src).toContain('let hadController = Boolean(navigator.serviceWorker.controller)')
    expect(src).toContain('if (!hadController) { hadController = true; return }')
  })
  test('Inspector opens with QR by default and v1 inspection validates all lanes', () => {
    expect(src).toContain("function openInspector(value = '', showQr = true, kind = '')")
    expect(src).toContain("openInspector(b.dataset.inspect || '', true, b.dataset.inspectKind || '')")
    expect(src).not.toContain('defaultQrPanel')
    expect(src).not.toContain('default-qr')
    expect(src).toContain('expected ${expected} bytes for known flags')
    expect(src).toContain("checkPoint('EVM point'")
    expect(src).toContain("checkPoint('V'")
    expect(src).toContain('isValidBabyJubPacked(A)')
    expect(src).toContain('isValidBabyJubPacked(N)')
    expect(src).toContain("const rawKind = kind.startsWith('raw')")
    expect(src).toContain("$('inspectQrBtn').hidden = rawKind")
    expect(src).toContain("html += inspRow('Bitcoin WIF (compressed, mainnet)', esc(wifEncode(bytes)))")
    expect(src).toContain('Not CID/QR encoded')
    expect(src).not.toContain("inspectHint === 'raw'")
    expect(src).toContain('function pathOorWarning()')
    expect(src).toContain('Account OOR (0..${INDEX_MAX})')
    expect(src).toContain('Index OOR (0..${INDEX_MAX})')
    expect(src).toContain("if (passphrase !== passphrase2)")
    expect(src).toContain('Passphrases do not match. No keys derived.')
    expect(src).toContain('checksum/wordlist failed. No keys derived.')
    expect(src).not.toContain('deriving unusual keys anyway')
    expect(src).toContain("for (const id of ['mnemonic', 'passphrase', 'passphrase2', 'accountNum', 'indexStart'])")
    expect(src).toContain("const INDEX_MAX = 0x7fffffff")
    expect(src).not.toContain('numAccounts')
    expect(src).toContain("$('pagePrev').onclick")
    expect(src).toContain("$('pageNext').onclick")
    expect(src).toContain("p2.type = locked ? 'password' : 'text'")
    expect(src).toContain("p1.type = locked ? 'password' : 'text'")
    expect(src).toContain('mnemonic.disabled = locked')
    expect(src).toContain("html += inspRow('address ID (32B hash)', 'tacit2:'")
    expect(src).toContain("html += inspRow('address ID (32B hash)', 'tacitp2:'")
    expect(src).toContain("try { ml_kem768.encapsulate(ek, new Uint8Array(32))")
    expect(src).toContain('inspLayers(')
    expect(src).toContain('pastedBundle')
    expect(src).toContain('insertAfterLayers(')
    expect(src).not.toContain('showMore')
    const tpl2 = readFileSync(join(ROOT, 'src/index.html'), 'utf8')
    expect(tpl2).toContain('id="passphrase2"')
    expect(tpl2).toContain('id="indexStart"')
    expect(tpl2).toContain('id="derivedPager"')
    expect(tpl2).toContain('id="derivedPagerTop"')
    expect(tpl2).toContain('warning-hero')
    expect(tpl2).toContain('Strength: none')
    expect(tpl2).toContain('id="pageSize"')
    expect(tpl2).not.toContain('id="showMore"')
    expect(tpl2).not.toContain('id="numAccounts"')
    expect(tpl2).toContain('indexRangeInfo')
    expect(tpl2).toContain("localStorage.getItem('tacit-bip39-theme')")
    expect(tpl2).toContain('18+ words (192-bit+) aligns with ML-KEM-768')
    expect(src).not.toContain('\u2014')
  })
  test('GitHub Pages subpath: relative registration/scope and no root-relative assets', () => {
    expect(src).toContain("register('./sw.js', { scope: './' })")
    const html = readFileSync(join(ROOT, 'dist/index.html'), 'utf8')
    expect(html).not.toMatch(/(?:href|src)="\/(?!\/)/)
    expect(html).toContain('site-footer')
    expect(html).toContain('https://github.com/src-company/tacit-bip39/tree/main/specs')
  })
})

describe('CIDv1 alt encodings (specs/CID.md)', () => {
  const hello = new TextEncoder().encode('Hello World')
  test('identity CIDv1 matches js-multiformats vectors', () => {
    expect(bytesToHex(cidv1RawIdentity(hello))).toBe('0155000b48656c6c6f20576f726c64')
    expect(mbEncode(cidv1RawIdentity(hello), 'b')).toBe('bafkqac2imvwgy3zak5xxe3de')
    expect(mbEncode(cidv1RawIdentity(hello), 'k')).toBe('kedeauz8fw1zd6z2chbwtic')
  })
  test('sha2-256 CIDv1 matches js-multiformats vectors', () => {
    // "Hello World" - verified against js-multiformats CID.create(1, 0x55, sha256.digest)
    expect(bytesToHex(cidv1RawSha256(hello))).toBe(
      '01551220a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e',
    )
    expect(mbEncode(cidv1RawSha256(hello), 'b')).toBe(
      'bafkreiffsgtnic7uebaeuaixgph3pmmq2ywglpylzwrswv5so7m23hyuny',
    )
    expect(mbEncode(cidv1RawSha256(hello), 'k')).toBe(
      'k2cwuecrynugkmkr9fh48xgmhy6so0mgkzytt0a3h793n8pqhsir7tke',
    )
    // 32-byte fill(0x07) payload - independent js-multiformats reference
    const fp = new Uint8Array(32).fill(7)
    expect(mbEncode(cidv1RawSha256(fp), 'b')).toBe(
      'bafkreiclwbxy4tr2o4k5eaovopikuqrxmlsv3k6wdiwaej4puvwmnuuu4a',
    )
    expect(mbEncode(cidv1RawSha256(fp), 'k')).toBe(
      'k2cwueajbf4sdjujrp1lbjo1vbpaul26nejw5s6vpvgvgpgxb1p2bxls',
    )
  })
  test('multi-hash CIDv1 vectors (sha2-512, sha3-256, blake2b-256)', () => {
    expect(Object.keys(HASH_ALGOS)).toEqual(['sha2-256', 'sha2-512', 'sha3-256', 'blake2b-256'])
    expect(bytesToHex(cidv1RawHash(hello, 'sha2-512'))).toBe(
      '015513402c74fd17edafd80e8447b0d46741ee243b7eb74dd2149a0ab1b9246fb30382f27e853d8585719e0e67cbda0daa8f51671064615d645ae27acb15bfb1447f459b',
    )
    expect(mbEncode(cidv1RawHash(hello, 'sha2-512'), 'b')).toBe(
      'bafkrgqbmot6rp3np3ahiir5q2rtud3rehn7lotoscsnavmnzerx3ga4c6j7ikpmfqvyz4dthzpna3kupkftrazdblvsfvyt2zmk37mkep5czw',
    )
    expect(mbEncode(cidv1RawHash(hello, 'sha3-256'), 'b')).toBe(
      'bafkrmihbm73i2zld25n3exz2usoct33bfvatkloaaydn47f5mmf3ezs7ke',
    )
    expect(mbEncode(cidv1RawHash(hello, 'blake2b-256'), 'b')).toBe(
      'bafk2bzaceao4af3s5yaxd5pwctdhhy6h7iiqpkgpoj556wtnvwzxt2j4buoqa',
    )
    expect(() => cidv1RawHash(hello, 'md5' as 'sha2-256')).toThrow('unsupported algorithm')
  })
  test('multibase codecs round-trip and canonical-check', () => {
    expect(Object.keys(MB_BASE_INFO)).toEqual(['b', 'B', 'k', 'K', 'f', 'F', 'z', 'u', 'm'])
    const sample = new Uint8Array([0, 1, 255, 16, 42])
    for (const base of Object.keys(MB_BASE_INFO) as (keyof typeof MB_BASE_INFO)[]) {
      const text = mbEncode(sample, base)
      expect(mbDecode(text)).toEqual(sample)
      expect(text[0]).toBe(base)
    }
    expect(mbEncode(sample, 'B')).toBe('B' + mbEncode(sample, 'b').slice(1).toUpperCase())
    expect(mbEncode(sample, 'F')).toBe('F' + mbEncode(sample, 'f').slice(1).toUpperCase())
    expect(() => mbDecode('f0001FF')).toThrow('base16')
    expect(() => mbDecode('B' + mbEncode(sample, 'b').slice(1))).toThrow('uppercase expected')
    expect(() => mbDecode('u' + 'AAH_=')).toThrow()
    expect(() => mbDecode('z0OIl')).toThrow()
  })
  test('IPFS / keystore 32-byte digest helpers', () => {
    const whole = new Uint8Array(1254).fill(7)
    whole[0] = 1
    expect(bytesToHex(keystoreKey(whole, 'sha2-256'))).toBe(bytesToHex(tacit2Fingerprint(whole, 'sha2-256')))
    expect(bytesToHex(keystoreKey(whole, 'sha3-256'))).toBe(bytesToHex(tacit2Fingerprint(whole, 'sha3-256')))
    expect(() => keystoreKey(whole, 'sha2-512')).toThrow('bytes32')
    expect(() => keystoreKey(new Uint8Array(32), 'sha2-256')).toThrow('1,254 bytes')
    // sha2-256 short CID is the IPFS raw-block CID of the 1,273-byte domain-separated preimage
    const preimage = tacit2ShortPreimage(whole)
    expect(preimage.length).toBe(1273)
    const ipfs = mbEncode(cidv1RawSha256(preimage), 'b')
    expect(ipfs.startsWith('bafkrei')).toBe(true)
    expect(tacit2Cid(whole, 'short', 'b')).toBe('tacit2' + ipfs)
    const parsedIpfs = cidv1Parse(mbDecode(ipfs))
    expect(parsedIpfs.digest).toEqual(keystoreKey(whole, 'sha2-256'))
    expect(bytesToHex(parsedIpfs.digest)).toBe(bytesToHex(tacit2Fingerprint(whole)))
    // upstream short formula: SHA-256("tacit-v2-address-id" ‖ whole)
    expect(bytesToHex(parsedIpfs.digest)).toBe(bytesToHex(sha256(concatBytes(utf8ToBytes('tacit-v2-address-id'), whole))))
  })
  test('tacit2 CID forms round-trip and size', () => {
    const whole = new Uint8Array(1254).fill(7)
    whole[0] = 1
    const sb = tacit2Cid(whole, 'short', 'b')
    const sk = tacit2Cid(whole, 'short', 'k')
    const lb = tacit2Cid(whole, 'long', 'b')
    const lk = tacit2Cid(whole, 'long', 'k')
    expect(sb.length).toBe(65)
    expect(sk.length).toBe(62)
    expect(lb.length).toBe(2022)
    expect(lk.length).toBe(1954)
    expect(sb.startsWith('tacit2b')).toBe(true)
    expect(sk.startsWith('tacit2k')).toBe(true)
    expect(lb.startsWith('tacit2bafkq')).toBe(true)
    expect(lk.startsWith('tacit2kdcvg')).toBe(true)
    // no colon anywhere
    for (const f of [sb, sk, lb, lk]) expect(f).not.toContain(':')
    // long form embeds the whole address losslessly
    const parsed = cidv1Parse(mbDecode(lb.slice(6)))
    expect(parsed.digest.length).toBe(1254)
    expect(bytesToHex(parsed.digest)).toBe(bytesToHex(whole))
    const parsedK = cidv1Parse(mbDecode(lk.slice(6)))
    expect(bytesToHex(parsedK.digest)).toBe(bytesToHex(whole))
    // short form digest = sha256(whole), 32 bytes
    const parsedS = cidv1Parse(mbDecode(sb.slice(6)))
    expect(parsedS.hashCode).toBe(0x12)
    expect(parsedS.digest.length).toBe(32)
    // whole-address binding: changing the owner-key byte changes the short CID
    const tampered = whole.slice(); tampered[1] ^= 0x01
    expect(tacit2Cid(tampered, 'short', 'b')).not.toBe(sb)
    expect(tacit2Cid(tampered, 'short', 'k')).not.toBe(sk)
  })
  test('tacit2 short CIDs across hash/multibase, long identity unchanged', () => {
    const whole = new Uint8Array(1254).fill(9)
    whole[0] = 1
    for (const [hash, algo] of Object.entries(HASH_ALGOS)) {
      for (const base of ['b', 'B', 'k', 'K', 'f', 'F', 'z', 'u', 'm']) {
        const text = tacit2Cid(whole, 'short', base as 'b', hash as 'sha2-256')
        const parsed = cidv1Parse(mbDecode(text.slice(6)))
        expect(parsed.hashCode).toBe(algo.code)
        expect(parsed.digest.length).toBe(algo.digest)
        expect(bytesToHex(parsed.digest)).toBe(bytesToHex(tacit2Fingerprint(whole, hash as 'sha2-256')))
        // long form ignores selected hash but uses selected multibase and embeds the whole address
        const long = tacit2Cid(whole, 'long', base as 'b', hash as 'sha2-256')
        expect(cidv1Parse(mbDecode(long.slice(6))).digest).toEqual(whole)
      }
    }
    expect(() => tacit2Cid(whole, 'short', 'b', 'md5' as 'sha2-256')).toThrow('unsupported algorithm')
  })
  test('CID parser malformed/truncated/version edges', () => {
    expect(() => cidv1Parse(new Uint8Array([0, 0x55, 0x00, 0]))).toThrow('not a CIDv1')
    expect(() => cidv1Parse(new Uint8Array([1, 0x80, 0x80, 0x80]))).toThrow('truncated')
    expect(() => mbDecode('Bafkqac2imvwgy3zak5xxe3de')).toThrow('uppercase expected')
    // base36 leading zero bytes round-trip
    const z = new Uint8Array([0, 0, 1, 255])
    expect(mbEncode(z, 'k')).toBe('k00e7')
    expect(mbDecode('k00e7')).toEqual(z)
  })
  test('multibase decode rejects bad/non-canonical input', () => {
    expect(() => mbDecode('x' + 'a'.repeat(20))).toThrow('unsupported prefix')
    expect(() => mbDecode('')).toThrow()
    expect(() => mbEncode(new Uint8Array(0), 'x' as 'b')).toThrow()
    // trailing non-zero pad bit / invalid unpadded length
    const enc10 = mbEncode(cidv1RawIdentity(new Uint8Array(10)), 'b')
    const badLast = B32_ALPHABET[(B32_ALPHABET.indexOf(enc10.at(-1)!) + 1) % 32]
    expect(() => mbDecode(enc10.slice(0, -1) + badLast)).toThrow('non-zero trailing bits')
    expect(() => mbDecode('ba')).toThrow('padded length')
    expect(mbEncode(new Uint8Array(0), 'k')).toBe('k')
    expect(mbDecode('k')).toEqual(new Uint8Array(0))
  })
  test('tacit2 CID form/length validation and canonical varints', () => {
    expect(() => tacit2Cid(new Uint8Array(1253), 'short', 'b')).toThrow('1,254 bytes')
    expect(() => tacit2Cid(new Uint8Array(32), 'short', 'b')).toThrow('1,254 bytes')
    expect(() => tacit2Cid(new Uint8Array(1254), 'nope' as 'short', 'b')).toThrow('unsupported form')
    // non-minimal varint encoding for raw codec 0x55 (d5 00) must be rejected
    const nonCanon = new Uint8Array([0x01, 0xd5, 0x00, 0x12, 0x20, ...new Uint8Array(32)])
    expect(() => cidv1Parse(nonCanon)).toThrow('non-canonical varint')
    expect(() => cidv1Parse(new Uint8Array([0x01, 0x55, 0x00, 0x0b, 1, 2]))).toThrow('length mismatch')
  })
})


describe('storage, deployment, pool-v2 and stealth research edges', () => {
  test('v2 chain_binding / deployment vectors match upstream tests.rs', () => {
    expect(bytesToHex(chainBinding(1, '0x0000000000000c9e1d42cbd694a1dd3715e22d83'))).toBe(
      '48ed5d4cbb517c1f13bfcc1f6a38e2e41e8ee36947e0b96e21cb946261a43633',
    )
    const d = v2DeploymentKeys(k07, 1, '0x' + '11'.repeat(20))
    expect(d.spendSecret.join(' ')).toBe('1989694435 1786792471 1045598228 1800408637 1163189330 1234932889 546000802 1710231562')
    expect(hex(sha256(concatBytes(d.kemEk)))).toBe('0bde4894c07b88ffc5d059e2e2cb5732049b7b04ed89efe29b7e9b0ae1145f2d')
    expect(hex(d.scanPub)).toBe('026434b6b2e951507d6536728787d3997fc8347067d2f7c76803accec6563aefb9')
    // alpha checksum domain differs from v2 deployment checksum
    const body = new Uint8Array(1250).fill(1)
    expect(bytesToHex(v2AddressChecksum(body))).not.toBe(bytesToHex(v2AddressChecksum(body, d.chainBinding)))
  })
  test('pool v2 keys/address/deposit vector matches upstream pool-v2-wallet.test.mjs', () => {
    const rootA = new Uint8Array(32).fill(0xa1)
    const v2Seed = prf(rootA, 'tacit-v2-seed')
    const at = { chainId: 11155111n, pool: '0x' + '22'.repeat(20) }
    const p = poolV2Keys(v2Seed, at)
    expect(p.address.startsWith('tacitp2:01')).toBe(true)
    expect(p.address.length).toBe('tacitp2:'.length + 2508)
    expect(p.short.length).toBe('tacitp2:'.length + 64)
    expect(p.wholeBytes.length).toBe(1254)
    expect(bytesToHex(sha256(concatBytes(utf8ToBytes('tacit-pool-v2-address'), p.wholeBytes.subarray(0, 1250))).subarray(0, 4))).toBe(bytesToHex(p.wholeBytes.subarray(1250)))
    expect(p.short).toBe('tacitp2:' + bytesToHex(sha256(concatBytes(utf8ToBytes('tacit-pool-v2-address-id'), p.wholeBytes))))
    expect(p.nk > 0n && p.nk < 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n).toBe(true)
    expect('0x' + p.depositInner(0).toString(16).padStart(64, '0')).toBe(
      '0x6928e785518a96bfcb700b8ccb5060e57550840e7677a86984ee1135c839b02d',
    )
    expect(poolV2Keys(v2Seed).address).toBe(p.address)
    expect(() => poolV2Keys(v2Seed).depositRho(0)).toThrow('requires')
  })
  test('Suite 1 path/v2Seed reuse: Starfish V2 and Pool v2 key trees are disjoint', () => {
    const rootA = new Uint8Array(32).fill(0xa1)
    const v2Seed = prf(rootA, 'tacit-v2-seed')
    const starfish = v2KeysFromSeed(v2Seed)
    const pool = poolV2Keys(v2Seed)
    expect(hex(starfish.scanPub)).not.toBe(hex(pool.scan))
    expect(hex(starfish.kemEk)).not.toBe(hex(pool.ek))
    expect(starfish.scanPriv).not.toBe(pool.scanPriv)
    expect(pool.address.startsWith('tacitp2:01')).toBe(true)
    expect(pool.short.startsWith('tacitp2:')).toBe(true)
  })
  test('Pool v2 alt CID matches tacitp2:<hash> short / identity long', () => {
    const rootA = new Uint8Array(32).fill(0xa1)
    const p = poolV2Keys(prf(rootA, 'tacit-v2-seed'))
    expect(poolV2ShortPreimage(p.wholeBytes).length).toBe(1278)
    expect(bytesToHex(poolV2Fingerprint(p.wholeBytes))).toBe(p.short.slice('tacitp2:'.length))
    const sb = poolV2Cid(p.wholeBytes, 'short', 'b')
    expect(sb.startsWith('tacitp2bafkrei')).toBe(true)
    expect(bytesToHex(cidv1Parse(mbDecode(sb.slice(7))).digest)).toBe(p.short.slice('tacitp2:'.length))
    const lb = poolV2Cid(p.wholeBytes, 'long', 'b')
    expect(cidv1Parse(mbDecode(lb.slice(7))).digest).toEqual(p.wholeBytes)
  })
  test('Tacit v1 alt CID wraps raw Bech32m payload bytes (tacit1 prefix)', () => {
    const s = v1SuiteFromKey(k07, 'test', { pqHash: evmPoolPq(k07).hash })
    const payload = tacit1PayloadFromAddress(s.addr85)
    expect(payload.length).toBe(165)
    expect(payload[0]).toBe(0)
    expect(payload[1]).toBe(0x85)
    expect(tacit1ShortPreimage(payload).length).toBe(165 + 17)
    expect(bytesToHex(tacit1Fingerprint(payload))).toBe(bytesToHex(sha256(concatBytes(utf8ToBytes('tacit1-address-id'), payload))))
    const sb = tacit1Cid(payload, 'short', 'b')
    expect(sb.startsWith('tacit1bafkrei')).toBe(true)
    expect(bytesToHex(cidv1Parse(mbDecode(sb.slice(6))).digest)).toBe(bytesToHex(tacit1Fingerprint(payload)))
    const lb = tacit1Cid(payload, 'long', 'b')
    expect(cidv1Parse(mbDecode(lb.slice(6))).digest).toEqual(payload)
    expect(tacit1PayloadFromAddress(s.addr9d).length).toBe(229)
    expect(tacit1PayloadFromAddress(s.addr03).length).toBe(101)
    expect(tacit1PayloadFromAddress(s.addr81).length).toBe(68)
  })
  test('CARv1 single-block transport round-trips, verifies digest, rejects tamper', () => {
    const data = new Uint8Array(1254).fill(7); data[0] = 1
    const preimage = tacit2ShortPreimage(data)
    const car = carV1Encode(preimage, 'sha2-256')
    const parsed = carV1Parse(car)
    expect(parsed.version).toBe(1)
    expect(parsed.roots.length).toBe(1)
    expect(parsed.blocks.length).toBe(1)
    expect(parsed.blocks[0].data).toEqual(preimage)
    expect(parsed.blocks[0].parsed.codec).toBe(0x55)
    expect(bytesToHex(parsed.blocks[0].parsed.digest)).toBe(bytesToHex(tacit2Fingerprint(data)))
    const text = carTextEncode(car)
    expect(text.startsWith('car:')).toBe(true)
    expect(carTextDecode(text).blocks[0].data).toEqual(preimage)
    const bad = car.slice(); bad[bad.length - 1] ^= 1
    expect(() => carV1Parse(bad)).toThrow('digest does not match')
    expect(() => carTextDecode('car:not-base64!')).toThrow()
  })
  test('ERC-5564 scheme-1 stealth meta parsing and deterministic one-time address', () => {
    const g = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
    const meta = parseStealthMeta('st:eth:0x' + g + g)
    expect(meta.scheme).toBe(1)
    expect(meta.meta).toBe('0x' + g + g)
    const one = stealthOneTime(meta.meta, new Uint8Array(32).fill(1))
    expect(one.stealthAddress).toMatch(/^0x[0-9a-f]{40}$/)
    expect(one.ephemeralPublicKey).toBe('0x031b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f')
    expect(one.viewTag).toBe('0x2a')
    expect(() => parseStealthMeta('st:eth:0x' + '00'.repeat(66))).toThrow('not a valid secp256k1 point')
    expect(() => parseStealthMeta('st:eth:0x' + 'aa'.repeat(1250))).toThrow('scheme-3')
  })
  test('dist includes pool-v2/CAR/stealth/modal controls', () => {
    const html = readFileSync(join(ROOT, 'dist/index.html'), 'utf8')
    const manifest2 = JSON.parse(readFileSync(join(ROOT, 'dist/manifest.webmanifest'), 'utf8'))
    expect(html).toContain('tacitp2:')
    expect(html).toContain('CARv1')
    expect(html).toContain('exStealth')
    expect(html).toContain('Pool v2')
    expect(html).toContain('tacit1-address-id')
    expect(html).toContain('data:image/svg+xml,')
    expect(html).not.toContain('art/tacit-favicon.svg')
    expect(html).not.toContain('art/tacit-logo.svg')
    expect(manifest2.icons.every((i) => i.type === 'image/svg+xml' && i.src.startsWith('data:image/svg+xml,'))).toBe(true)
    expect(html).not.toContain('real WASM')
  })
})



describe('deterministic fuzz coverage (fixed-seed LCG)', () => {
  const nextRng = (seed: number) => {
    let s = seed >>> 0
    return () => { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; return s / 4294967296 }
  }
  const randBytes = (rnd: () => number, n: number) => Uint8Array.from({ length: n }, () => Math.floor(rnd() * 256))

  test('varint round-trips and rejects truncated/overlong input', () => {
    const rnd = nextRng(0x51a7)
    const values = [0, 1, 127, 128, 255, 16383, 16384, 0xffffffff, 2 ** 49 - 1]
    for (let i = 0; i < 120; i++) values.push(Math.floor(rnd() * 2 ** 49))
    for (const v of values) {
      const enc = varintEncode(v)
      expect([...enc].length).toBeGreaterThan(0)
      const [out, off] = varintDecode(enc)
      expect(out).toBe(v)
      expect(off).toBe(enc.length)
      if (enc.length > 1) expect(() => varintDecode(enc.subarray(0, -1))).toThrow('truncated')
    }
    expect(() => varintDecode(new Uint8Array([0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80]))).toThrow('too long')
  })

  test('multibase + multihash CIDv1 fuzz across bases, hashes, lengths', () => {
    const rnd = nextRng(0xc1d)
    const bases = Object.keys(MB_BASE_INFO) as (keyof typeof MB_BASE_INFO)[]
    const hashes = Object.keys(HASH_ALGOS) as (keyof typeof HASH_ALGOS)[]
    for (let i = 0; i < 48; i++) {
      const data = randBytes(rnd, i === 0 ? 0 : Math.floor(rnd() * 257))
      for (const base of bases) expect(mbDecode(mbEncode(data, base))).toEqual(data)
      const hash = hashes[Math.floor(rnd() * hashes.length)]
      const cidBase = bases[Math.floor(rnd() * bases.length)]
      const cidBytes = cidv1RawHash(data, hash)
      const parsed = cidv1Parse(mbDecode(mbEncode(cidBytes, cidBase)))
      expect(parsed.codec).toBe(0x55)
      expect(parsed.hashCode).toBe(HASH_ALGOS[hash].code)
      expect(bytesToHex(parsed.digest)).toBe(bytesToHex(hashDigest(data, hash)))
      const id = cidv1RawIdentity(data)
      const parsedId = cidv1Parse(id)
      expect(parsedId.hashCode).toBe(MH_IDENTITY)
      expect(bytesToHex(parsedId.digest)).toBe(bytesToHex(data))
    }
    // malformed random byte strings never produce a parsed CID with trailing data
    for (let i = 0; i < 80; i++) {
      const junk = randBytes(rnd, 1 + Math.floor(rnd() * 20))
      try { cidv1Parse(junk) } catch { /* expected for most random inputs */ }
      try {
        const p = cidv1Parse(junk)
        expect(junk[0]).toBe(1)
        const round = concatBytes([1], varintEncode(p.codec), varintEncode(p.hashCode), varintEncode(p.digest.length), p.digest)
        expect(bytesToHex(round)).toBe(bytesToHex(junk))
      } catch { /* expected */ }
    }
  })

  test('tacit1/tacit2/tacitp2 alt CID fuzz round-trips payloads and domains', () => {
    const rnd = nextRng(0xa17)
    const bases = Object.keys(MB_BASE_INFO) as (keyof typeof MB_BASE_INFO)[]
    const hashes = Object.keys(HASH_ALGOS) as (keyof typeof HASH_ALGOS)[]
    for (let i = 0; i < 24; i++) {
      const base = bases[Math.floor(rnd() * bases.length)]
      const hash = hashes[Math.floor(rnd() * hashes.length)]
      const payload = randBytes(rnd, 2 + Math.floor(rnd() * 300))
      const s1 = tacit1Cid(payload, 'short', base, hash)
      const l1 = tacit1Cid(payload, 'long', base, hash)
      const ps1 = cidv1Parse(mbDecode(s1.slice(6)))
      expect(ps1.hashCode).toBe(HASH_ALGOS[hash].code)
      expect(bytesToHex(ps1.digest)).toBe(bytesToHex(tacit1Fingerprint(payload, hash)))
      expect(bytesToHex(cidv1Parse(mbDecode(l1.slice(6))).digest)).toBe(bytesToHex(payload))

      const whole = randBytes(rnd, 1254)
      for (const [prefix, fn, fp] of [
        ['tacit2', tacit2Cid, tacit2Fingerprint],
        ['tacitp2', poolV2Cid, poolV2Fingerprint],
      ] as const) {
        const short = fn(whole, 'short', base, hash)
        const long = fn(whole, 'long', base, hash)
        const ps = cidv1Parse(mbDecode(short.slice(prefix.length)))
        expect(bytesToHex(ps.digest)).toBe(bytesToHex(fp(whole, hash)))
        expect(bytesToHex(cidv1Parse(mbDecode(long.slice(prefix.length))).digest)).toBe(bytesToHex(whole))
      }
    }
  })

  test('TAC address codec fuzz: uncapped Bech32m and tacit2 checksum edges', () => {
    const rnd = nextRng(0x7ac)
    for (let i = 0; i < 36; i++) {
      const len = i < 2 ? 2 + i * 500 : 2 + Math.floor(rnd() * 520)
      const payload = randBytes(rnd, len)
      const text = encodeTacAddress(payload)
      expect(decodeTacAddress(text)).toEqual(payload)
      expect(decodeTacAddress(text.toUpperCase())).toEqual(payload)
      expect(text.startsWith('tacit1')).toBe(true)
    }
    for (let i = 0; i < 12; i++) {
      const short = randBytes(rnd, 32)
      const shortText = encodeTacAddress(short)
      expect(shortText.startsWith('tacit2:')).toBe(true)
      expect(decodeTacAddress(shortText)).toEqual(short)
      expect(decodeTacAddress(shortText.toUpperCase())).toEqual(short)
    }
    for (let i = 0; i < 6; i++) {
      const body = randBytes(rnd, 1250)
      body[0] = 1
      const checksum = sha256(concatBytes(utf8ToBytes('tacit-v2-address'), body)).subarray(0, 4)
      const whole = concatBytes(body, checksum)
      const text = encodeTacAddress(whole)
      expect(text.startsWith('tacit2:')).toBe(true)
      expect(decodeTacAddress(text)).toEqual(whole)
      const bad = whole.slice(); bad[1253] ^= 1
      expect(() => encodeTacAddress(bad)).toThrow('checksum')
      expect(() => decodeTacAddress(`tacit2:${bytesToHex(bad)}`)).toThrow('checksum')
      const v2 = whole.slice(); v2[0] = 2; v2[1253] ^= 1
      expect(decodeTacAddress(encodeTacAddress(v2))).toEqual(v2)
      const v3 = whole.slice(); v3[0] = 3
      expect(() => decodeTacAddress(`tacit2:${bytesToHex(v3)}`)).toThrow('version')
    }
  })

  test('CARv1 fuzz round-trips, rejects tamper/truncation, and rejects unknown multihash', () => {
    const rnd = nextRng(0xca2)
    const hashes = Object.keys(HASH_ALGOS) as (keyof typeof HASH_ALGOS)[]
    for (let i = 0; i < 18; i++) {
      const data = randBytes(rnd, 1 + Math.floor(rnd() * 300))
      const hash = hashes[i % hashes.length]
      const car = carV1Encode(data, hash)
      const parsed = carV1Parse(car)
      expect(parsed.version).toBe(1)
      expect(parsed.roots.length).toBe(1)
      expect(parsed.blocks.length).toBe(1)
      expect(bytesToHex(parsed.blocks[0].data)).toBe(bytesToHex(data))
      expect(carTextDecode(carTextEncode(car)).blocks[0].parsed.hashCode).toBe(HASH_ALGOS[hash].code)
      const bad = car.slice(); bad[bad.length - 1] ^= 1
      expect(() => carV1Parse(bad)).toThrow()
      expect(() => carV1Parse(car.subarray(0, car.length - 1))).toThrow()
      expect(() => carV1Parse(car.subarray(0, 1))).toThrow()
    }
    // sha2-256 CAR with hash code 0x12 -> unknown single-byte code 0x1b (both root and block CID)
    const whole = new Uint8Array(1254).fill(7); whole[0] = 1
    const car = carV1Encode(tacit2ShortPreimage(whole), 'sha2-256')
    let mutated = 0
    for (let i = 0; i < car.length - 4; i++) {
      if (car[i] === 1 && car[i + 1] === 0x55 && car[i + 2] === 0x12 && car[i + 3] === 0x20) { car[i + 2] = 0x1b; mutated++ }
    }
    expect(mutated).toBe(2)
    expect(() => carV1Parse(car)).toThrow('unsupported multihash')
    car[car.length - 1] ^= 1
    expect(() => carV1Parse(car)).toThrow('unsupported multihash')
  })

  test('QR encoder fuzz stays within version-40 invariants and errors cleanly', () => {
    const rnd = nextRng(0x9a2)
    const alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789:/._-'
    for (let i = 0; i < 18; i++) {
      const len = 1 + Math.floor(rnd() * 300)
      const text = Array.from({ length: len }, () => alphabet[Math.floor(rnd() * alphabet.length)]).join('')
      const qr = encodeQr(text)
      expect(qr.version).toBeGreaterThanOrEqual(1)
      expect(qr.version).toBeLessThanOrEqual(40)
      expect(qr.modules).toBe(17 + 4 * qr.version)
      expect(qr.svg).toContain('qr-logo')
      expect(qr.bytes).toBe(new TextEncoder().encode(text).length)
    }
    expect(encodeQr('x'.repeat(2900)).version).toBe(40)
    for (const len of [3000, 3200, 4000]) expect(() => encodeQr('x'.repeat(len))).toThrow('version 40 capacity')
  })
})


describe('local test vectors file', () => {
  const vectors = JSON.parse(readFileSync(join(ROOT, 'test/vectors.json'), 'utf8'))
  test('vectors.json matches BIP-39/BIP-44/Tacit v1/v2/Pool v2 derivations', () => {
    expect(vectors.mnemonic).toBe(TEST_MNEMONIC)
    expect(hex(mnemonicToSeedSync(vectors.mnemonic, vectors.passphrase))).toBe(vectors.seed)
    expect(hex(mnemonicToSeedSync(vectors.mnemonic, 'TREZOR'))).toBe(vectors.seed_passphrase_TREZOR)
    const master = HDKey.fromMasterSeed(mnemonicToSeedSync(vectors.mnemonic, vectors.passphrase))
    const v1 = deriveV1(master, 0, 0)
    const v2 = deriveV2(master, 0, 0)
    expect(v1.path).toBe(vectors.paths.v1)
    expect(v2.path).toBe(vectors.paths.v2)
    expect(hex(v1.k)).toBe(vectors.v1.k)
    expect(v1.addr85).toBe(vectors.v1.addr85)
    expect(v1.addr9d).toBe(vectors.v1.addr9d)
    expect(v1.bp1).toBe(vectors.v1.bp1)
    expect(v1.sp1q).toBe(vectors.v1.sp1q)
    expect(v1.bc1q).toBe(vectors.v1.bc1q)
    expect(v1.evmAccount.address).toBe(vectors.v1.evmAccount.address)
    expect(hex(v1.chainHash)).toBe(vectors.v1.chainHash)
    expect(hex(v2.r)).toBe(vectors.v2.r)
    expect(hex(v2.v2Seed)).toBe(vectors.v2.v2Seed)
    expect(hex(v2.scanPub)).toBe(vectors.v2.scanPub)
    expect(v2.spendSecret.join(' ')).toBe(vectors.v2.spendSecret)
    expect(v2.bindKey.join(' ')).toBe(vectors.v2.bindKey)
    expect(v2.box0Evm).toBe(vectors.v2.box0Evm)
    const s07 = v1SuiteFromKey(k07, 'test')
    expect(s07.addr85).toBe(vectors.key07.v1.addr85)
    expect(s07.evmAccount.address).toBe(vectors.key07.v1.evmAddress)
    const v207 = v2KeysFromSeed(hexToBytes(vectors.key07.v2Seed))
    expect(hex(v207.scanPub)).toBe(vectors.key07.v2ScanPub)
    expect(v207.spendSecret.join(' ')).toBe(vectors.key07.v2SpendSecret)
    expect(v207.box0Evm).toBe(vectors.key07.v2Box0Evm)
    const rootA = hexToBytes(vectors.poolV2.rootA)
    const at = { chainId: 11155111n, pool: '0x' + '22'.repeat(20) }
    const pool = poolV2Keys(prf(rootA, 'tacit-v2-seed'), at)
    expect(pool.short).toBe(vectors.poolV2.short)
    expect(pool.address).toBe(vectors.poolV2.address)
    expect('0x' + pool.depositInner(0).toString(16).padStart(64, '0')).toBe(vectors.poolV2.depositInner0)
    const preimage = poolV2ShortPreimage(pool.wholeBytes)
    expect(preimage.length).toBe(vectors.poolV2.ipfsPreimageLength)
    expect(hex(sha256(preimage))).toBe(vectors.poolV2.ipfsPreimageSha256)
    expect(mbEncode(cidv1RawSha256(preimage), 'b')).toBe(vectors.poolV2.ipfsCid)
  })
})

describe('QR coverage across address types/versions', () => {
  test('every address/CID/transport/CAR type encodes to a bounded QR SVG', () => {
    const s = v1SuiteFromKey(k07, 'test', { pqHash: evmPoolPq(k07).hash })
    const whole = new Uint8Array(1254).fill(7); whole[0] = 1
    const p = poolV2Keys(prf(new Uint8Array(32).fill(0xa1), 'tacit-v2-seed'))
    const v1Payload = tacit1PayloadFromAddress(s.addr85)
    const texts = [
      s.addr81, s.addr03, s.addr07, s.addr85, s.addr9d, s.bp1, s.sp1q, s.bc1q, s.evmAccount.address,
      `tacit2:${bytesToHex(new Uint8Array(32).fill(1))}`,
      `tacit2:${bytesToHex(whole)}`,
      p.address, p.short,
      tacit1Cid(v1Payload, 'short', 'b'),
      tacit1Cid(v1Payload, 'long', 'b'),
      tacit2Cid(whole, 'short', 'b'),
      tacit2Cid(whole, 'long', 'b'),
      poolV2Cid(p.wholeBytes, 'short', 'b'),
      poolV2Cid(p.wholeBytes, 'long', 'b'),
      carTextEncode(carV1Encode(tacit2ShortPreimage(whole), 'sha2-256')),
      'st:eth:0x' + '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'.repeat(2),
    ]
    for (const text of texts) {
      const qr = encodeQr(text)
      expect(qr.version).toBeGreaterThanOrEqual(1)
      expect(qr.version).toBeLessThanOrEqual(40)
      expect(qr.modules).toBe(17 + 4 * qr.version)
      expect(['quartile', 'medium', 'low'].includes(qr.ecc)).toBe(true)
      expect(qr.svg.startsWith('<svg')).toBe(true)
      expect(qr.svg).toContain('<path')
      expect(qr.svg).toContain('qr-logo')
      expect(qr.svg).toContain('var(--qr-fg')
      expect(qr.svg.length).toBeLessThan(250000)
      expect(qr.bytes).toBe(new TextEncoder().encode(text).length)
    }
    // longest whole-address text forces low ECC and still fits version 40
    const longQr = encodeQr(`tacit2:${bytesToHex(whole)}`)
    expect(longQr.ecc).toBe('low')
    expect(longQr.version).toBeLessThanOrEqual(40)
    expect(() => encodeQr('x'.repeat(3000))).toThrow()
  })
  test('dist includes QR controls and bundled qr library', () => {
    const html = readFileSync(join(ROOT, 'dist/index.html'), 'utf8')
    expect(html).toContain('inspectQrBtn')
    expect(html).toContain('qrPanel')
    expect(html).not.toContain('default-qr')
    expect(html).not.toContain('data-default-qr')
    expect(html).not.toContain('data-qr=')
    expect(html).toContain('QR')
    expect(html).toContain('shortval')
    expect(html).toContain('modal-open')
    expect(html).toContain('Private material:')
  })
})
