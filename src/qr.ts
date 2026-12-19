// Compact themed QR helper over the `qr` package (https://www.npmjs.com/package/qr).
// Tries quartile ECC first (extra recovery for the center Tacit logo), then medium, then low
// for the ~2.5KB whole addresses that only fit version-40 low ECC.
import encodeQR from 'qr'

export type QrEcc = 'quartile' | 'medium' | 'low'
export interface EncodedQr {
  svg: string
  version: number
  modules: number
  ecc: QrEcc
  length: number
  bytes: number
  logo: true
}

function matrixToSvg(matrix: boolean[][]): string {
  const n = matrix.length
  let d = ''
  for (let y = 0; y < n; y++) {
    let x = 0
    while (x < n) {
      if (!matrix[y][x]) { x++; continue }
      const start = x
      while (x < n && matrix[y][x]) x++
      d += `M${start} ${y}h${x - start}v1H${start}z`
    }
  }
  const lg = Math.max(5, Math.round(n * 0.14))
  const lx = (n - lg) / 2
  const logo = `<g class="qr-logo" transform="translate(${lx} ${lx}) scale(${lg / 32})"><rect x="-2" y="-2" width="36" height="36" rx="7" fill="var(--qr-bg, #FAF6EA)"/><circle cx="16" cy="16" r="13" fill="#0a0a0a"/><circle cx="16" cy="16" r="10.5" fill="none" stroke="#f4efe6" stroke-width="2"/><path d="M17.5 7L13 22.5Q13 25 18 24" fill="none" stroke="#f7931a" stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"/><path d="M10 11L21 11" stroke="#f7931a" stroke-width="2.4" stroke-linecap="round"/></g>`
  return `<svg xmlns="http://www.w3.org/2000/svg" class="qr-svg" viewBox="0 0 ${n} ${n}" shape-rendering="crispEdges" role="img" aria-label="QR code"><rect class="qr-bg" width="${n}" height="${n}" fill="var(--qr-bg, #FAF6EA)"/><path class="qr-modules" d="${d}" fill="var(--qr-fg, #1A1A1A)"/>${logo}</svg>`
}

/** Encode text to a compact themed QR SVG + version/ECC metadata; throws if it cannot fit version 40. */
export function encodeQr(text: string): EncodedQr {
  const bytes = new TextEncoder().encode(text).length
  let ecc: QrEcc = 'quartile'
  let raw: boolean[][] | undefined
  for (const candidate of ['quartile', 'medium', 'low'] as const) {
    try {
      raw = encodeQR(text, 'raw', { ecc: candidate, border: 2 }) as boolean[][]
      ecc = candidate
      break
    } catch {}
  }
  if (!raw) throw new Error('qr: value does not fit a QR code (version 40 capacity)')
  const n = raw.length
  const modules = n - 4 // border 2 modules each side
  const version = (modules - 17) / 4
  if (!Number.isInteger(version) || version < 1 || version > 40) throw new Error(`qr: unexpected matrix size ${n}`)
  return { svg: matrixToSvg(raw), version, modules, ecc, length: text.length, bytes, logo: true }
}
