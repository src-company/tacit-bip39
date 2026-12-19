// Presentation-only helpers. No key derivation, codec, or storage logic lives here.

export interface RowCtx {
  suite: number
  idx: number
  field: string
  label?: string
}

export const esc = (s: unknown): string => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c] as string))

const ctxAttrs = (ctx?: RowCtx): string => {
  if (!ctx) return ''
  const parts = [
    `data-row-suite="${ctx.suite}"`,
    `data-row-idx="${ctx.idx}"`,
    `data-row-field="${esc(ctx.field)}"`,
  ]
  if (ctx.label) parts.push(`data-row-label="${esc(ctx.label)}"`)
  return ' ' + parts.join(' ')
}

const LOOK_ICON = '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="10.5" cy="10.5" r="6.5"/><path d="M15.5 15.5L21 21"/></svg>'

export const inspectBtn = (v: string, label = 'Inspect in modal', ctx?: RowCtx): string =>
  `<button type="button" class="inspect-btn" data-inspect="${esc(v)}"${ctxAttrs(ctx)} aria-label="${esc(label)}" title="Inspect">${LOOK_ICON}</button>`

export const shortText = (v: string): string => (v.length <= 24 ? v : `${v.slice(0, 10)}…(${v.length})…${v.slice(-5)}`)

export const shortLink = (v: string, kind = '', ctx?: RowCtx): string =>
  `<button type="button" class="shortval" data-inspect="${esc(v)}"${kind ? ` data-inspect-kind="${kind}"` : ''}${ctxAttrs(ctx)} title="${esc(v.length > 24 ? 'Click to inspect full value' : 'Inspect')}">${esc(shortText(v))}</button>`

export const cell = (v: unknown, display?: string): string => `<td>${display ?? esc(v)}</td>`

export const addrCell = (v: string | null | undefined, ctx?: RowCtx): string => (v == null
  ? '<td class="dim">unavailable</td>'
  : `<td><div class="addr-cell">${inspectBtn(v, 'Inspect in modal', ctx)}${shortLink(v, '', ctx)}</div></td>`)

export const keyCell = (v: unknown, kind = 'raw', hidden = false, ctx?: RowCtx): string => {
  if (v == null) return '<td class="bad">-</td>'
  if (hidden) return '<td class="dim secret-hidden">hidden</td>'
  return `<td>${shortLink(String(v), kind, ctx)}</td>`
}
