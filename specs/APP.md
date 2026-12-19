# Standalone Converter App Guide

Describes the offline-first standalone research app built into `../dist/index.html`. Protocol specifications follow BIP/ERC format: `ADDR.md` (`TAC-ADDR`), `HD.md` (`TAC-HD`), `KEYS.md` (`TAC-KEYS`), `CID.md` (`TAC-CID`), and `V3.md` (`TAC-V3`). Repository: `https://github.com/src-company/tacit-bip39`.

## 1. Overview and Layout

- **Offline single-file app:** All JavaScript, ML-KEM-768, Starfish V2 WASM/glue, fonts, and the SVG logo are inlined into `dist/index.html` with zero runtime network requests.
- **Main flow:** Definitions (BIP-39, hardened BIP-32, path levels, Address vs ID vs Key, `OOR`, and 12- vs 24-word PQ entropy) -> hero unaudited warning -> Mnemonic & passphrase -> Derivation Path -> Derived Keys.
- **Defaults:** Suite `1'` (Starfish V2 / Pool v2), 24-word generator, prefilled public BIP-39 test vector, 10 rows, locked secrets.
- **Unified lock state:** One icon-only global toggle masks/disables the mnemonic, keeps both passphrase fields editable as password inputs with a live strength meter, masks seed/xprv, and hides secret table cells.
- **Validation & warnings:** Red inline warnings sit beside relevant fields; invalid mnemonics, mismatched passphrases, and out-of-range (`OOR`) account/index inputs (`0..2147483647`) are flagged explicitly. Invalid mnemonics or mismatched passphrases derive nothing.
- **Privacy:** Only the light/dark theme preference is persisted in `localStorage`; seed and key material stay in memory only. No copy buttons.

## 2. Derived Tabs

| Suite | Tabs |
|---|---|
| `0'` (v1) | `Addresses`, `Legacy & chain`, `Keys & secrets`, `Alt encoding (CIDv1)` |
| `1'` (Starfish V2) | `Addresses`, `Pool v2 (tacitp2:)`, `Keys & secrets`, `Alt encoding (CIDv1)` |

- **Compact cells:** Values longer than 24 characters display as `first10…(len)…last5` and open the Inspector on click.
- **Deterministic paging:** Only the current page (`10/25/50/100`) is derived at a time, with synchronized top and bottom pagers covering `0..2147483647`.
- **Alt encoding (CIDv1):** Defaults to `sha2-256` + `base32` (with a reset button) and shows both Digest CID and Inline CID across v1 variants, Starfish V2 (`tacit2`), and Pool v2 (`tacitp2`).

## 3. Inspector Modal

- **Two modes:**
  - **Derived-row context mode:** Opened from any derived cell; shows derivation path/role and switches across exact sibling formats (Address ID, Full Address, Digest CID, Inline CID, CARv1, and sibling v2 families).
  - **Pasted/input mode:** Opened from the header icon or typing/pasting; stores pasted Full Addresses in memory so switching to Address ID or Digest CID never loses the Full Address.
- **Anatomy & switching:** Format layer chips sit above structured key:value sections; the format switcher stays visible beside the QR panel even when QR is closed.
- **Routing:** Checks `tacit2:` and `tacitp2:` hex before CID prefixes (`tacitp2`, `tacit2`, `tacit1`), then `car:`, ERC-5564/8441 stealth meta, bare CIDv1, EVM `0x…` (EIP-55), Bech32m (`tacit1…`, `bp1…`, `sp1q…`), and Bech32 SegWit v0 (`bc1q…`).
- **Honest validation:** Separates checksum, HRP/network, version, flags, curve points, and ML-KEM modulus checks. Labels 32B Address IDs and Digest CIDs as unauthenticated lookup hashes; rejects unverifiable CAR multihash codes.
- **Raw keys:** Private keys open a key-specific view (hex, bytes, decimal, and research-only Bitcoin WIF for secp256k1 scalars) with **no QR button and no CID action**.
- **Examples:** Quick example buttons appear only when the input is empty or invalid.

## 4. QR Transport

- QR is **visible by default when the Inspector opens** for public addresses, CIDs, CARv1, and stealth meta-addresses (never in derived tables or raw private keys), and toggles off/on with the QR button.
- Generated offline as a themed SVG with a center Tacit logo, version/modules/ECC/byte metadata, and `quartile -> medium -> low` ECC fallback (version 40 limit).

## 5. Offline Build and PWA

- **`../scripts/build.ts`** bundles `../src/app.ts` (keeping presentation in `../src/ui.ts`, crypto in `../src/lib.ts`, and codec mirror in `../src/tac-codec.ts`) and embeds gzip+base64 WASM, glue, fonts, and the `static/tacit-logo.svg` data URI into `dist/index.html` and `dist/manifest.webmanifest` (no PNG icons).
- **GitHub Pages subpath support:** Asset URLs, manifest paths, service worker registration (`./sw.js`, scope `./`), and offline fallback are all relative (`./…`).
- **Service worker:** Hash-versioned cache of `./`, `./index.html`, and `./manifest.webmanifest`. First install does not auto-reload; updates surface a top theme-aware banner requiring user approval (`SKIP_WAITING`).
- **Install:** Shown only when `beforeinstallprompt` fires and hidden in standalone display mode.

## 6. Local IPFS Smoke and Verification

- `../scripts/ipfs-smoke.ts` verifies add/pin/retrieve of the 1,278B Pool v2 preimage (`bafkreicd3m7266l4722vg45uznwovorhctgolfc7dyqhcj5ey7j3xncgfe`) against a local Kubo API (`127.0.0.1:5001`) and gateway (`127.0.0.1:8080`).
- Build before running tests (`bun test ./test/tacit-bip39.test.ts`), which verify vectors, `vectors.json`, CID/CAR/QR edges, fixed-seed fuzz, artifact invariants, and routing/layout guards.
