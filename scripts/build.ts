import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { gzipSync } from 'node:zlib'
import { join } from 'node:path'

const ROOT = join(import.meta.dir, '..')
const DIST = join(ROOT, 'dist')
const STATIC = join(ROOT, 'static')
const UPSTREAM_COMMIT = '18df60f57215585ec21bdb00e00256c12668ec95'
const VENDOR = join(ROOT, 'vendor')
const FILES = {
  glue: { name: 'tacit_wallet_v2.js', url: `https://raw.githubusercontent.com/z0r0z/tacit/${UPSTREAM_COMMIT}/dapp/starfish/wallet/tacit_wallet_v2.js` },
  wasm: { name: 'tacit_wallet_v2_bg.wasm', url: `https://raw.githubusercontent.com/z0r0z/tacit/${UPSTREAM_COMMIT}/dapp/starfish/wallet/tacit_wallet_v2_bg.wasm` },
}

async function ensureVendor() {
  mkdirSync(VENDOR, { recursive: true })
  for (const f of Object.values(FILES)) {
    const p = join(VENDOR, f.name)
    if (existsSync(p)) continue
    const r = await fetch(f.url)
    if (!r.ok) throw new Error(`fetch ${f.url}: HTTP ${r.status}`)
    writeFileSync(p, new Uint8Array(await r.arrayBuffer()))
  }
}

await ensureVendor()
const glue = readFileSync(join(VENDOR, FILES.glue.name))
const wasm = readFileSync(join(VENDOR, FILES.wasm.name))
const wasmGz = gzipSync(wasm, { level: 9 })

const result = await Bun.build({
  entrypoints: [join(ROOT, 'src/app.ts')],
  bundle: true,
  format: 'esm',
  target: 'browser',
  minify: true,
  write: false,
})
if (!result.success || !result.outputs[0]) {
  console.error(result.logs)
  throw new Error('Bun.build failed')
}
const appJs = await result.outputs[0].text()
if (/https:\/\/(?:esm\.sh|cdn\.jsdelivr\.net|raw\.githubusercontent\.com)/.test(appJs)) {
  throw new Error('bundle still contains remote runtime URLs')
}

const fontFile = (name: string) => {
  const p = join(STATIC, 'fonts', name)
  if (!existsSync(p)) throw new Error(`missing static/fonts/${name}`)
  return readFileSync(p).toString('base64')
}
const fonts: Record<string, string> = {
  '__FONT_IBM_MONO_400__': fontFile('ibm-plex-mono-400-latin.woff2'),
  '__FONT_IBM_MONO_500__': fontFile('ibm-plex-mono-500-latin.woff2'),
  '__FONT_INSTRUMENT_SERIF_400__': fontFile('instrument-serif-400-latin.woff2'),
  '__FONT_INSTRUMENT_SERIF_400I__': fontFile('instrument-serif-400i-latin.woff2'),
  '__FONT_SCHIBSTED_GROTESK__': fontFile('schibsted-grotesk-latin.woff2'),
}
for (const f of ['manifest.webmanifest', 'tacit-logo.svg']) {
  const src = join(STATIC, f)
  if (!existsSync(src)) throw new Error(`missing static/${f}`)
}
const logoSvgUri = 'data:image/svg+xml,' + encodeURIComponent(readFileSync(join(STATIC, 'tacit-logo.svg'), 'utf8').trim())
let template = readFileSync(join(ROOT, 'src/index.html'), 'utf8')
for (const [k, v] of Object.entries(fonts)) template = template.replace(k, () => v)
const html = template
  .replaceAll('__LOGO_SVG_URI__', () => logoSvgUri)
  .replace('__STARFISH_GLUE_B64__', () => glue.toString('base64'))
  .replace('__STARFISH_WASM_GZ_B64__', () => wasmGz.toString('base64'))
  .replace('__APP_JS__', () => appJs.replaceAll('</script', '<\\/script'))
const manifestOut = readFileSync(join(STATIC, 'manifest.webmanifest'), 'utf8')
  .replaceAll('__LOGO_SVG_URI__', () => logoSvgUri)
rmSync(DIST, { recursive: true, force: true })
mkdirSync(DIST, { recursive: true })
cpSync(STATIC, DIST, { recursive: true })
writeFileSync(join(DIST, 'index.html'), html)
writeFileSync(join(DIST, 'manifest.webmanifest'), manifestOut)

const distFiles: string[] = []
const walk = (dir: string) => {
  for (const name of readdirSync(dir).sort()) {
    const p = join(dir, name)
    if (statSync(p).isDirectory()) walk(p)
    else distFiles.push(p)
  }
}
walk(DIST)
const swHash = createHash('sha256')
for (const f of distFiles) swHash.update(readFileSync(f))
const swHashOut = swHash.digest('hex').slice(0, 12)
const sw = readFileSync(join(ROOT, 'scripts/sw.template.js'), 'utf8')
  .replace('__CACHE_VERSION__', `tacit-bip39-${swHashOut}`)
writeFileSync(join(DIST, 'sw.js'), sw)

const kb = (n: number) => `${(n / 1024).toFixed(1)} KiB`
console.log(`dist/index.html: ${kb(Buffer.byteLength(html))} raw, ${kb(gzipSync(Buffer.from(html), { level: 9 }).length)} gzip`)
console.log(`  app JS ${kb(Buffer.byteLength(appJs))}, wasm ${kb(wasm.length)} -> gz ${kb(wasmGz.length)} (embedded base64)`)
console.log(`  service worker cache: tacit-bip39-${swHashOut}`)
