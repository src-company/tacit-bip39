# Tacit BIP-39 Standalone Converter

> **WARNING: Unaudited research tool. DO NOT USE THIS TOOL FOR REAL FUNDS.**
> This page derives real private keys in your browser. Treat the mnemonic, passphrase, seed, xprv/xpub, and all key material as bearer secrets. Never share screenshots or clipboards, and prefer audited hardware/HSM wallets for anything real.
>
> Only the theme preference is stored locally. Secrets live in page memory/DOM until the page closes; JS/DOM zeroization is not guaranteed.

A single-file, offline-first Tacit (`TAC`, SLIP-44 `74617`) key and address research tool. It derives Tacit v1 and Starfish V2 / Pool v2 keys from a BIP-39 mnemonic under the hardened profile:

```text
m / 44' / 74617' / account' / suite' / index'
```

It exposes only the Tacit v1 / v2 profile. All JavaScript, ML-KEM-768, Starfish WASM/glue, and fonts are embedded in `dist/index.html`.

- Repository: <https://github.com/src-company/tacit-bip39>
- Specs: <https://github.com/src-company/tacit-bip39/tree/main/specs>

## Quick Start

Requires Bun. Run from this directory:

```sh
bun install
bun run build
bun run test
```

Open `dist/index.html` through a local web server (for example `python3 -m http.server --directory dist`) to exercise the PWA/service worker. Opening the file directly still runs the derivation UI, but service-worker registration is unavailable on `file://`.

### Scripts

| Command | Purpose |
|---|---|
| `bun run build` | Build `dist/index.html`, `dist/sw.js`, and copy `static/` assets |
| `bun run test` | Run the Bun test suite; build first because tests verify `dist/` |
| `bun run ipfs:smoke` | Pin and retrieve the deterministic Pool v2 preimage on a local Kubo node |

## Using the App

1. Enter or generate a BIP-39 mnemonic (12-24 words), optionally add a passphrase, and choose an account.
2. Select **Suite `0'` - Tacit v1** or **Suite `1'` - Starfish V2 / Pool v2**. Invalid mnemonics and mismatched passphrases are rejected with no derivation; only valid inputs derive keys. Full Address (`tacit2:`/`tacitp2:`) Inspector output includes the derived 32B Address ID; pasting an Address ID on a derived page finds and validates the matching Full Address from the same path.
3. Browse the derived sub-tabs:
   - Suite `0'`: `Addresses`, `Legacy & chain`, `Keys & secrets`, `Alt encoding (CIDv1)`.
   - Suite `1'`: `Addresses`, `Pool v2 (tacitp2:)`, `Keys & secrets`, `Alt encoding (CIDv1)`.
4. Click any compact table value or looking-glass to open the **Inspector** (Derived-row context mode vs Pasted/input mode, with `pastedBundle` keeping a pasted Full Address in memory when switching to Address ID / Digest CID). QR is visible by default inside the Inspector and toggleable; the format switcher beside it stays visible when QR is closed.
5. One global icon-only lock state controls all secret inputs (mnemonic, both passphrase fields, seed, xprv) and secret table cells. Locked (default) blurs the mnemonic, masks both passphrases as password fields (editable; strength meter `Strength: none..max`), and shows `hidden` for secret cells. `Test vector` loads the canonical abandon…about mnemonic.
6. Derived rows are generated deterministically per page (`indexStart` + page size `10/25/50/100`) with synchronized top and bottom pagers over `0..2147483647`.

Key UI rules:

- **Warnings & entropy:** Red, role-specific warnings sit under each input/display area. v2 PQ keys inherit mnemonic entropy; prefer 24 words (18+ minimum for ML-KEM-768 target; see `specs/HD.md`).
- **Lock & QR boundaries:** One global icon-only lock state controls all secret inputs and cells. Public addresses/CIDs open the Inspector with QR visible by default (toggleable); raw private keys have no QR and no CID action.
- **Offline & persistence:** No copy buttons; only the light/dark theme preference is persisted in `localStorage`. Alt encoding includes a `Defaults: sha2-256 + base32` reset button.

See `specs/APP.md` for the full UI, Inspector, QR, PWA, and responsive specification.

## Repository Layout

| Path | Description |
|---|---|
| `dist/` | Build output (ignored by git): single-file PWA (inlined fonts/WASM/SVG logo), service worker, and manifest |
| `src/index.html` | HTML/CSS shell with placeholders for fonts, WASM/glue, and bundled JS |
| `src/lib.ts` | Pure derivation, address, CID/multibase/CAR, Pool v2, and stealth primitives |
| `src/app.ts` | UI state, tables, Inspector routing, QR/theme/PWA wiring |
| `src/ui.ts` | Presentation-only helpers (escaping, compact cells, inspect buttons); no crypto/codec logic |
| `src/qr.ts` | Themed compact QR SVG encoder over `qr` |
| `src/tac-codec.ts` | Standalone address codec mirror for local tests |
| `scripts/` | Build (`build.ts`), service-worker template (`sw.template.js`), local IPFS smoke test |
| `static/` | Official upstream `tacit-logo.svg` (inlined as a data URI at build time), manifest, and fonts |
| `vendor/` | Pinned upstream Starfish WASM/glue and Poseidon2 BLS12-381 helpers |
| `test/` | Bun tests, fixed-seed fuzz, routing guards, and `vectors.json` for local verification |
| `specs/` | Research specifications (see below) |

## Documentation

Protocol specifications follow a BIP/ERC-style format (preamble, `Abstract`, `Motivation`, `Specification`, `Rationale`, `Test Vectors`, `Security Considerations`, `References`). Repository docs (`README.md`, `specs/APP.md`, `AGENTS.md`) follow standard guide/engineering format.

### Protocol Specifications (`TAC-*`)

| Spec | Contents |
|---|---|
| [`specs/ADDR.md`](specs/ADDR.md) | `TAC-ADDR` - Canonical address formats, HRPs, lane layouts, ENSIP-9, primitive audit, citations |
| [`specs/HD.md`](specs/HD.md) | `TAC-HD` - BIP-39/BIP-32 all-hardened derivation profile and key-suite registry |
| [`specs/KEYS.md`](specs/KEYS.md) | `TAC-KEYS` - Upstream key map, reuse/rotation and signing edges, pinned vectors |
| [`specs/CID.md`](specs/CID.md) | `TAC-CID` - CIDv1, multibase/multihash, IPFS/CARv1, keystore, interop, open research |
| [`specs/V3.md`](specs/V3.md) | `TAC-V3` - Exploratory outlook: `tacit3` CIDv1 / 5+ GB prover DAG vs native multicodec |

### App and Contributor Docs

| Document | Contents |
|---|---|
| [`specs/APP.md`](specs/APP.md) | Standalone converter: tabs, Inspector, QR, PWA lifecycle, responsive rules |
| [`AGENTS.md`](AGENTS.md) | Working rules, invariants, and verification checklist for agents |

## Security Notes

- **v1 key reuse:** Tacit v1 reuses one secp256k1 `k` across BTC P2WPKH, BIP-341 Taproot, BIP-352, EVM confidential identity, the derived EVM account, the shield pool, and chain lanes. Compromise or quantum recovery of `k` compromises all v1 lanes; v2 `r` is isolated only if it is not derived from or reused with `k`.
- **Taproot/Ledger 2026 edge:** Ledger Bitcoin app `< 2.6.0` used biased BIP-340 nonces; repeated signatures on a reused Taproot key can leak `k`, compromising all v1 lanes. Use synthetic nonces, updated signer apps, and fresh `account'`/`index'` rotation.
- **v2 reuse:** Starfish V2 and Pool v2 intentionally share Suite `1'` and `v2Seed`; use fresh `account'`/`index'` for independent identities. `boxRoot` is shared across deployments by design.
- **Secret boundary:** Private keys, seeds, passphrases, `nk`, spend randomness, and deposit roots must never be CID-encoded, published, screenshotted, or pasted into third-party tools.
- **Not included:** BIP-49/84/86 paths, arbitrary BIP-32 path UI, decoy-passphrase UX, hardware signer flows, scheme-3 PQ stealth decoding, and production IPFS pinning policy. See `specs/CID.md` (`Rationale` / Open Research Items).

## Deployment / GitHub Pages

The GitHub Pages workflow (`.github/workflows/tacit-bip39-pages.yml`) installs dependencies, builds `dist/`, runs tests, and deploys `dist/` to a project site such as `https://src-company.github.io/tacit-bip39/`. Page assets, manifest URLs, service-worker registration/scope, precache entries, and offline navigation fallback are relative (`./…`) so the PWA works under that repository subpath; no hard-coded origin or root path is required. If the repository name or branch changes, update the GitHub links in `src/index.html` and `README.md`.

## Upstream Pin and Status

- Upstream reference: `z0r0z/tacit` commit `18df60f57215585ec21bdb00e00256c12668ec95`.
- Vendor WASM/glue under `vendor/` is pinned to that commit; the build can fetch the same pinned files only if they are missing.
- Current standalone build: about 1.0 MiB raw HTML (614 KiB gzip); embedded app JS about 222 KiB.
- References: [Ian Coleman BIP-39](https://iancoleman.io/bip39/) ([iancoleman/bip39](https://github.com/iancoleman/bip39)).
- Status: R&D / pre-standardization. Derivation paths, CIDv1/CARv1 profiles, and upstream Tacit interfaces are unaudited, subject to change, and open for review and future audits before any standardization.
- This directory is a self-contained standalone research repo.
