# Standalone Converter App Specification (Research)

Describes the offline research app in `../dist/index.html` and its UI/Inspector/QR/PWA behavior. Address formats are in `ADDR.md`; derivation is in `HD.md`; CID/storage is in `CID.md`. Repository: `https://github.com/src-company/tacit-bip39`; specs: `https://github.com/src-company/tacit-bip39/tree/main/specs`.

## 1. Layout and Controls

- Single-page mnemonic -> path -> derived-table UI in the Tacit dapp palette (light and dark tokens; see `../src/index.html`). Presentation helpers live in `../src/ui.ts`; UI wiring in `../src/app.ts`; crypto in `../src/lib.ts`; codec TS in `../src/tac-codec.ts`.
- Full-bleed sticky header at top `0` with a translucent blurred background and bottom hairline. Inside: `Tacit BIP-39` title with a `v1 / v2` pill + icon-only **Inspector**, **lock toggle**, **theme toggle**, and **install** controls. Subtitle and Definitions panel form the top block below the header, followed by the centered hero red warning. Install is hidden unless the browser emits `beforeinstallprompt` and is hidden in standalone display mode. Theme preference is applied synchronously in `<head>` before paint (persisted or system), avoiding a theme flash.
- Visible **Definitions** panel: BIP-39, BIP-32 hardened (`'` adds `2^31`; account xpub cannot derive hardened children), path levels, **Address vs ID vs Key** (payable Full Address vs 32B Address ID lookup hash vs Raw Key vs Digest/Inline CID), OOR (account/index `0..2^31-1`), and **Entropy (12 vs 24 words)** (`HD.md`).
- Defaults on load: Suite `1'` (Starfish V2 / Pool v2), 24-word generator (recommended for PQ), prefilled canonical test-vector mnemonic, page size 10, locked inputs. Inputs: 12-24 word generation selector, mnemonic, same-row passphrase (recommended) + confirm passphrase with live strength meter (`Strength: none..max`), seed, root xprv, account (`0..2147483647`), account xprv/xpub, path preview, start index `i` (`0..2147483647`). Page size sets rows (`10/25/50/100`). Invalid mnemonic or mismatched passphrase clears output with a red error and derives nothing.
- Suite v1/v2 short definitions appear directly below the suite selector and switch with it.
- Out-of-range account or start-index inputs show a red `pathWarning` message and use the clamped value; they are not silently accepted.
- Clean top-bordered footer: full repository URL, not-for-real-funds note, and grouped Specs / Repository / Standards link columns. No footer slogan and no brand-art footer.
- Warnings all use red error styling, are short and role-specific, and sit under their input/display area: top alert; per-field warnings under seed, root xprv, account xprv, account xpub, and path inputs; path OOR; key/Pool tab header; raw private-key Inspector alert block. No warning text is duplicated across sections.
- **Lock / Unlock secrets** is one global icon-only state, exposed by the header lock icon, the lock icon next to Test vector, and matching icon toggles on Derivation Path and Derived Keys panel headings (Definitions and Mnemonic have no toggles). Icons indicate current state without text. Locked (default) disables/masks mnemonic text (not selectable), keeps both passphrase inputs editable and masked as password fields, masks seed/xprv, and renders secret cells as `hidden`; tables and public values remain visible. Unlock reveals all secret cells and inputs. No per-tab lock state.
- No copy buttons. Only theme preference is persisted.

## 2. Derived Tabs

| Suite | Tab order |
|---|---|
| `0'` (v1) | `Addresses`, `Legacy & chain`, `Keys & secrets`, `Alt encoding (CIDv1)` |
| `1'` (Starfish V2) | `Addresses`, `Pool v2 (tacitp2:)`, `Keys & secrets`, `Alt encoding (CIDv1)` |

- **Addresses:** v1 shows `0x85`, `0x9d`, `bp1…`, `sp1q…`; v2 shows `tacit2:` Address ID (32B hash) and Full Address (1,254B) from the embedded upstream WASM.
- **Legacy & chain (v1):** `0x81` Minimal BTC, `0x03` Legacy V0, `0x07` Explicit EVM, `bc1q…`, derived EVM account `0x…`.
- **Pool v2 (tacitp2:):** `tacitp2:` Address ID / Full Address, `nk`, `npk`, scan pubkey, ML-KEM-768 `ek`, spend randomness, deposit root. Secret cells follow the unified lock state.
- **Keys & secrets:** v1 and v2 raw key tables, including ML-KEM-768 seeds/`ek`, pool keys, chain/PQ lanes, and box owner keys. Secret cells follow the unified lock state.
- **Alt encoding (CIDv1):** last tab; hash/multibase controls include a **Defaults: sha2-256 + base32** reset button; nested sub-tabs:
  - v1 variants `0x85`, `0x9d`, `0x03`, `0x07`, `0x81`;
  - v2 families `Starfish V2 (tacit2)` and `Pool v2 (tacitp2)`.
  - Shared hash/multibase selectors; Digest CID (lookup hash) and Inline CID (identity payload) columns.

### Compact table behavior

- Values longer than 24 characters render as `first10…(len)…last5`.
- Address/CID values open the rich Inspector; raw key cells open the generic raw-value Inspector.
- Derived tabs are connected, with `13px` desktop labels, no gaps between tab buttons, and a seamless attachment to the table wrapper. Tables scroll horizontally inside a focusable `.table-wrap`; headers and first column are not sticky. No document-level horizontal overflow at 320-1440px.
- Derived panel displays `#indexRangeInfo` plus synchronized **top and bottom pagers** generating only the current deterministic index page: `indexStart` plus page size `10/25/50/100`; prev/next icon buttons, ±10/±100-page jump buttons, and page-number input cover the full `i` range (`0..2147483647`). Previous jump buttons disable at `i = 0` and next jump buttons disable at `2147483647`. No fixed key-count input and no Show-5-more button.
- QR icons are not placed in table cells; per-value QR is shown in the Inspector modal.

## 3. Inspector Modal

- Opens from the header looking-glass, the looking-glass beside a derived address/CID, or by clicking a compact address/CID value. Renders as a larger overlay positioned below the persistent sticky topbar (`z-index: 40`), keeping top navigation and controls accessible while inspecting. Opening the modal and clicking example buttons do not auto-focus the input field.
- **Two modes:**
  - **Derived-row context mode** (opened from a derived table cell): displays the derived path badge (`Derived · <path>`), a `Derivation` section (`path`, `suite`, `role`), and all exact sibling/CID/CAR formats for that row (`Address ID (32B)`, `Full Address (1,254B)`, `Digest CID (b32)`, `Inline CID (identity)`, `CARv1`, and sibling `Pool v2 (tacitp2:)` / `Starfish V2 (tacit2:)` on Suite `1'`; all v1 lanes + CID/CAR on Suite `0'`). For raw key cells, adds derivation path and field metadata while keeping QR and format buttons hidden.
  - **Pasted/input mode** (opened via header looking-glass, typing/pasting, or example buttons): parses the raw string directly, computes related formats from the input alone where possible, and holds a pasted Full Address (`tacit2:`, `tacitp2:`, `tacit1…`, Inline CID, or `car:`) in memory (`pastedBundle`) so switching to Address ID or Digest CID never loses the Full Address. When a bare Address ID or Digest CID matches the current derived page, offers a one-click load of that row's Full Address.
- **Persistent format/type switcher (`#inspFormats`):** sits next to the QR panel and stays visible even when QR is closed (hidden only for raw keys or inputs with no related formats).
- **Layer anatomy strip (`.insp-layers`):** `cid.ipfs.tech`-inspired header chip row above structured key:value sections (`Derivation`, `Multiformats Layers` / `Overview & Integrity`, `Decoded Public Keys` / `Decoded Lanes & Public Keys`, `Linked Encodings`).
- Locks background scrolling via `html.modal-open` (keeping `.topbar` pinned via `position: fixed`); closes on Close button, header looking-glass toggle, brand link, Escape, or backdrop click and unlocks scroll.
- Shows type badge + mode badge + spec reference and structured decode rows.
- Routing order matters:
  1. `tacit2:` hex (Address ID / Full Address Starfish V2)
  2. `tacitp2:` hex (Address ID / Full Address Pool v2)
  3. `tacitp2` + multibase CID
  4. `tacit2` + multibase CID
  5. `tacit1` + multibase CID (when the character after prefix is a supported multibase marker)
  6. `car:…` CARv1
  7. ERC-5564/6538 scheme-1 stealth meta and ERC-8441 scheme-3 recognition
  8. bare CIDv1
  9. EVM `0x…` (EIP-55)
  10. Bech32m (`tacit1…`, `bp1…`, `sp1q…`)
  11. Bech32 SegWit v0 (`bc1q…`)
- **Inspector examples:** example buttons are hidden while a valid non-empty address/CID is displayed; they are shown when the input is empty or invalid.
- **Raw key cells:** open a key-specific Inspector instead of the address decoder. Private keys show hex/value, bytes, decimal where meaningful, and for secp256k1 keys a research Bitcoin WIF (compressed, mainnet) with the caveat that WIF is Bitcoin-specific. Private raw keys have **no QR button and no CID action**; CID is for public network addresses/preimages only. The short WIF/decimal/QR rules are unchanged.
- **Honest checksum semantics:**
  - Bech32m/Bech32 checksum, HRP/network, version, flags, point checks, and lane lengths are reported separately.
  - `tacit2:` v1 alpha checksum is locally verified; v2 deployment checksums are labeled as requiring `chain_binding`.
  - `tacitp2:` Full Address checksum, `npk` field range, scan-key point, and ML-KEM modulus are checked when available.
  - Address IDs (`32B` hashes) and Digest CIDs are labeled as unauthenticated lookup hashes, not address checksums.
  - Inline CIDs (identity) explicitly carry no digest; embedded payload structure is inspected instead.
  - CAR blocks with unsupported multihash codes are rejected as unverifiable.
- CID Inspector shows multibase, CIDv1 version, multicodec, multihash algorithm, domain preimage, digest, `bytes32` keystore key where applicable, IPFS raw-block CID for raw/sha2-256, CARv1 `car:…`, and derived/in-memory match notes.
- Inline CIDs recurse into the embedded v1 payload or 1,254B Full Address; CAR blocks recurse when a known domain preimage or raw address block is present.
- Scheme-3 PQ stealth meta-addresses are recognized but not decoded in this app.

## 4. QR Transport

- QR is shown **inside the Inspector modal, visible by default when the Inspector opens**, for address, CID, CAR, and stealth-meta values. Compact panel: small QR box beside two metadata lines (version/modules/ECC and chars/bytes + verify note). The QR button toggles it off/on.
- Inspector Full Address (`tacit2:`/`tacitp2:`) output shows checksum/modulus validation and the derived 32B Address ID. Address ID input matching a derived page row (or in-memory `pastedBundle`) validates the Full Address automatically; otherwise it explains external resolution.
- There is no QR in the derived list/Addresses view and no QR icons in table cells.
- Metadata shows version, module count, ECC level, character count, and UTF-8 byte count.
- Offline compact SVG generated by `../src/qr.ts` over the `qr` package.
- Uses Tacit light/dark CSS variables (`--qr-bg`, `--qr-fg`), a center Tacit logo, and ECC fallback `quartile → medium → low` (long ~2.5 KB whole addresses use low ECC, typically version 37; >version-40 capacity errors cleanly).
- QR is a display convenience; verify decoded text/digest/checksum before use and scan locally where practical.

## 5. Offline Build and PWA

- `../scripts/build.ts` bundles `src/app.ts` (minified), embeds gzip+base64 Starfish WASM, base64 glue, and base64 fonts into `dist/index.html`.
- No remote runtime URLs; all runtime network requests are limited to initial page/assets load before service-worker caching. Repository and specs links are ordinary outbound links.
- **GitHub Pages subpath support:** page asset URLs, manifest `start_url`/`scope`/icons, service-worker registration (`./sw.js`, explicit `{ scope: './' }`), precache entries, and offline navigation fallback are relative, so deployment under `/tacit-bip39/` (or any project-site path) works without a hard-coded base path.
- Precache list: page, manifest, 192/512 PNG icons, and official upstream `tacit-logo.svg`.
- Service worker is cache-versioned by a hash of HTML + static files.
- Lifecycle:
  - first install caches assets and claims the page without auto-reloading;
  - updates install into `waiting`; a top-positioned theme-aware banner (**Update now**) sends `SKIP_WAITING`, activates, and reloads only after an existing controller is replaced;
  - old caches are deleted on activation;
  - offline navigations fall back to cached `index.html`.
- `Install app` appears only when `beforeinstallprompt` fires and is hidden in standalone mode.

## 6. Local IPFS Smoke

- `../scripts/ipfs-smoke.ts` pins the deterministic Pool v2 domain preimage (`"tacit-pool-v2-address-id" ‖ whole`, 1,278B) through a local Kubo API (`127.0.0.1:5001`) and retrieves it from the gateway (`127.0.0.1:8080`).
- Overrides: `IPFS_API` / `IPFS_GATEWAY` or `TACIT_IPFS_API` / `TACIT_IPFS_GATEWAY`.
- Fixture CID: `bafkreicd3m7266l4722vg45uznwovorhctgolfc7dyqhcj5ey7j3xncgfe`.
- The smoke test verifies add/CID, recursive pin presence, and gateway byte/SHA-256 match. It does not unpin the fixture automatically.

## 7. Verification Expectations

- Build before tests; `dist/` tests read generated artifacts.
- Automated suite covers pinned vectors (including `../test/vectors.json` for local verification), address/CID/CAR/QR edges, deterministic fixed-seed fuzz, artifact checks, and Inspector/private-view routing guards.
- Browser check should verify: test vector load, both suite tab orders, compact value format, Pool v2 Address ID / Full Address Inspector, `pastedBundle` switching, unified lock state on all sections and Pool v2, warnings, QR theming/live update, scroll lock/unlock with pinned topbar, dark mode variables, narrow viewport behavior, and zero console errors.
