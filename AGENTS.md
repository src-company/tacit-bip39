# Agent Notes - `tacit-bip39`

## Scope

- Work only inside this repository unless explicitly asked.
- Keep this repository self-contained: no references to parent repositories, package integrations, or external codec work in docs, source, tests, or links.
- This directory is its own standalone Bun project and its own git repository. Do not stage or commit unless the user explicitly asks.
- This is an unaudited research tool. Keep the research-only / not-for-real-funds warnings and sensitive-material warnings.

## Commands

Run from this directory:

```sh
bun install
bun run build          # regenerate dist/index.html, dist/sw.js, static assets
bun run test           # tests read dist/; build first
bun run ipfs:smoke     # optional; local Kubo API :5001 / gateway :8080
```

After source/template changes:

1. `bun run build`
2. `bun run test`
3. Verify no runtime remote URLs and no console errors in a browser check.
4. Update docs when behavior, files, or UI text changes.

## Files and Responsibilities

| Path | Role |
|---|---|
| `src/lib.ts` | Pure primitives: HD derivation, v1/v2/Pool v2 keys and addresses, CIDv1/multibase/CARv1, stealth helpers |
| `src/app.ts` | UI state, compact tables, Inspector routing, QR/theme/PWA wiring |
| `src/ui.ts` | Presentation-only helpers (escaping, short values, cells, inspect buttons); no crypto/lib imports |
| `src/qr.ts` | Themed QR SVG over `qr`; quartile → medium → low ECC; center logo |
| `src/tac-codec.ts` | Standalone mirror of the future encoder codec for tests |
| `src/index.html` | HTML/CSS shell; inlined fonts/JS/WASM placeholders |
| `scripts/build.ts` | Single-file build; embeds WASM/glue/fonts; writes hash-versioned SW |
| `scripts/sw.template.js` | Offline service worker; waits for `SKIP_WAITING` |
| `vendor/` | Pinned upstream Starfish WASM/glue + Poseidon2 BLS12-381 helpers |
| `test/tacit-bip39.test.ts` | Vectors, edges, artifact checks, fixed-seed fuzz, routing guards |
| `test/vectors.json` | Local verification vectors (BIP-39 seed, v1/v2 keys and addresses, Pool v2/IPFS) |
| `specs/` | Research specifications; see docs map below |

## Documentation Map

Keep protocol specs (BIP/ERC format: preamble, `Abstract`, `Motivation`, `Specification`, `Rationale`, `Test Vectors`, `Security Considerations`, `References`) strictly separate from app and contributor docs (standard guide format):

- **Docs (guide format):**
  - `README.md` - getting started, usage, layout, security, project status.
  - `specs/APP.md` - standalone app behavior: tabs, warnings, Inspector, QR, PWA, responsive rules.
  - `AGENTS.md` - working rules, invariants, and verification checklist for agents.
- **Protocol specs (BIP/ERC format, no app/UI/repo-file references):**
  - `specs/ADDR.md` (`TAC-ADDR`) - canonical Tacit address formats, ENSIP-9, primitive audit, and canonical citations.
  - `specs/HD.md` (`TAC-HD`) - BIP-39/BIP-32 all-hardened derivation profile and key-suite registry.
  - `specs/KEYS.md` (`TAC-KEYS`) - upstream key map, reuse/signing edges, and pinned vectors.
  - `specs/CID.md` (`TAC-CID`) - CIDv1/multibase/CARv1/IPFS/keystore profile and interop.
  - `specs/V3.md` (`TAC-V3`) - exploratory outlook: `tacit3` CIDv1 / 5+ GB prover DAG vs native multicodec.

Do not move app/UI content back into `ADDR.md`, `HD.md`, `KEYS.md`, `CID.md`, or `V3.md`.

## Invariants to Preserve

- Upstream canonical text/wire forms remain `tacit1…` (uncapped Bech32m), `tacit2:` hex, `tacitp2:` hex.
- Starfish V2 and Pool v2 share Suite `1'` path and `v2Seed`; isolate them only by `tacit-v2-*` vs `tacit-pool-v2-*` labels.
- CID short digests use the domain preimages (`"tacit-v2-address-id" ‖ whole`, `"tacit-pool-v2-address-id" ‖ whole`, research `"tacit1-address-id" ‖ payload`); CAR/IPFS transport embeds the preimage block.
- Private material is never CID-encoded, content-addressed, or QR-encoded. Raw private-key Inspector has no QR/CID; secp256k1 keys may show a research-only Bitcoin WIF with caveat.
- Table cells use compact `first10…(len)…last5` values; addresses/CIDs open the Inspector; raw key cells open key-specific inspection. Do not use sticky first-column/header cells that detach while horizontally scrolling tables. Derived tabs are connected with no gaps and a seamless table attachment.
- Keep presentation helpers in `src/ui.ts`, UI wiring in `src/app.ts`, crypto primitives in `src/lib.ts`, and codec TS in `src/tac-codec.ts`; do not import UI/DOM code into `lib.ts` or `tac-codec.ts`.
- Alt encoding has a default reset button (`sha2-256` + base32). Inspector example buttons hide for valid non-empty values and return when input is empty or invalid.
- QR lives in the Inspector modal and is visible by default when the Inspector opens (toggle hides/shows); never put QR in the derived list, Addresses view, or table cells.
- One unified icon-only lock state is shared by the header lock toggle, the lock icon next to Test vector, and the icon toggles on Derivation Path and Derived Keys panel headings (not Definitions/Mnemonic). Icons show locked/unlocked state without text. Locked disables/masks mnemonic (non-selectable), keeps both passphrase inputs editable and masked as password, masks seed/xprv, and hides secret cells; unlock reveals all. Passphrase + confirm share one row with a live strength meter (`Strength: none..max`). No per-tab lock state.
- Invalid mnemonics and mismatched confirm-passphrase inputs must clear derived output and never derive keys.
- Derived rows are generated deterministically for the current page: `indexStart` (0..2147483647) plus page size 10/25/50/100; synchronized top and bottom pagers (`#derivedPagerTop`, `#derivedPager`) share prev/next icons, ±10/±100-page jumps, and page input across the full `i` range. `#indexRangeInfo` lives in `#derivedPanel`. Defaults: Suite 1' v2, 24-word generator, prefilled test vector, 10 rows.
- Theme preference is applied synchronously in `<head>` before paint (persisted or system); manual toggle updates theme-color meta.
- Inspector uses Derived-row context mode vs Pasted/input mode (holding pasted Full Address in `pastedBundle` so switching to Address ID/Digest CID never loses it), with `.insp-layers` anatomy chips at top and persistent `#inspFormats` switcher beside QR (stays visible when QR closes). Routing checks `tacitp2:` hex before `tacitp2` CID-prefix. Full Address `tacit2:`/`tacitp2:` validates checksum/modulus and shows its 32B Address ID; Address ID matches current-page derived rows or `pastedBundle` and validates the Full Address.
- CAR parsing must reject unsupported/unverifiable multihash codes.
- Service worker updates require user approval via a top-positioned theme-aware banner; first install must not auto-reload the page. Keep all page/PWA URLs relative for GitHub Pages project-site subpaths (`/repo/`); service worker uses `./sw.js` with `{ scope: './' }`.
- Full-bleed sticky translucent header (`position: fixed` during `html.modal-open`) with no top gap, `Tacit BIP-39` title + pill and icon controls. Official upstream `static/tacit-logo.svg` only, inlined as a `data:image/svg+xml` URI in `dist/index.html` and `dist/manifest.webmanifest` (no PNG icons, `static/art/`, or icon script). Clean footer links `specs/ADDR..V3` (no `APP.md`), README/AGENTS/upstream, and standards. Centered `.warning-hero` banner sits below Definitions. All warnings use red error styling; keep path OOR and hardened/entropy/4-layer definitions visible.
- Only the theme preference is persisted in `localStorage`; seed/key material is not persisted.
- Remaining research items are tracked in `specs/CID.md` (`Rationale` / Open Research Items).
