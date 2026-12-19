// Local IPFS smoke test: pin the Pool v2 domain preimage via Kubo HTTP API and retrieve it
// through the local gateway, verifying both CID and bytes. Defaults match IPFS Desktop / Kubo:
//   API      http://127.0.0.1:5001
//   Gateway  http://127.0.0.1:8080
// Override with IPFS_API / IPFS_GATEWAY or TACIT_IPFS_API / TACIT_IPFS_GATEWAY.
import { bytesToHex, cidv1RawSha256, mbEncode, poolV2Keys, poolV2ShortPreimage, prf, sha256 } from '../src/lib.ts'

const API = (process.env.TACIT_IPFS_API || process.env.IPFS_API || 'http://127.0.0.1:5001').replace(/\/$/, '')
const GATEWAY = (process.env.TACIT_IPFS_GATEWAY || process.env.IPFS_GATEWAY || 'http://127.0.0.1:8080').replace(/\/$/, '')

// Deterministic public test fixture (rootA = 0xa1 -> pool v2 address): never use a real user address.
const rootA = new Uint8Array(32).fill(0xa1)
const pool = poolV2Keys(prf(rootA, 'tacit-v2-seed'))
const preimage = poolV2ShortPreimage(pool.wholeBytes)
const expectedCid = mbEncode(cidv1RawSha256(preimage), 'b')
const expectedSha = bytesToHex(sha256(preimage))

async function post(url: string, body?: BodyInit): Promise<Response> {
  const res = await fetch(url, { method: 'POST', body })
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status} ${await res.text()}`)
  return res
}

console.log(`IPFS smoke: API=${API} gateway=${GATEWAY}`)
const version = await (await post(`${API}/api/v0/version`)).json() as { Version?: string }
console.log(`  node version: ${version.Version ?? 'unknown'}`)

const form = new FormData()
form.append('file', new Blob([preimage], { type: 'application/octet-stream' }), 'tacit-pool-v2-preimage.bin')
const added = await (await post(`${API}/api/v0/add?pin=true&cid-version=1&raw-leaves=true`, form)).text()
const addLines = added.trim().split('\n').filter(Boolean).map((line) => JSON.parse(line))
const hash = addLines.at(-1)?.Hash
if (hash !== expectedCid) throw new Error(`add returned ${hash}, expected ${expectedCid}`)
console.log(`  add+pin: ${hash} (${preimage.length}B preimage)`)

const pin = await (await post(`${API}/api/v0/pin/ls?arg=${encodeURIComponent(expectedCid)}`)).text()
if (!pin.includes(expectedCid) || !pin.includes('recursive')) throw new Error(`pin ls did not report pinned ${expectedCid}: ${pin}`)
console.log('  pin ls: recursive pin present')

const got = await fetch(`${GATEWAY}/ipfs/${expectedCid}`)
if (!got.ok) throw new Error(`gateway GET ${GATEWAY}/ipfs/${expectedCid}: HTTP ${got.status}`)
const bytes = new Uint8Array(await got.arrayBuffer())
if (bytes.length !== preimage.length || bytesToHex(bytes) !== bytesToHex(preimage) || bytesToHex(sha256(bytes)) !== expectedSha) throw new Error('gateway bytes do not match preimage/digest')
console.log(`  gateway GET: ${bytes.length}B, sha256=${expectedSha} (matches)`)

console.log(JSON.stringify({ ok: true, cid: expectedCid, bytes: bytes.length, preimage: 'tacit-pool-v2-address-id || wholeAddress', pinned: true }))
