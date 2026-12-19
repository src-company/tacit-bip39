// Tacit BIP-39 offline service worker. CACHE is injected by build.ts per build.
const CACHE = '__CACHE_VERSION__'
const ASSETS = [
  './',
  './index.html',
  './manifest.webmanifest',
  './icon-192.png',
  './icon-512.png',
  './tacit-logo.svg',
]

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) => cache.addAll(ASSETS)),
  )
})

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  )
})

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'SKIP_WAITING') self.skipWaiting()
})

self.addEventListener('fetch', (event) => {
  const req = event.request
  if (req.method !== 'GET') return
  const url = new URL(req.url)
  if (url.origin !== self.location.origin) return
  event.respondWith(
    caches.match(req).then((cached) => {
      if (cached) return cached
      return fetch(req).then((resp) => {
        if (resp && resp.ok) {
          const copy = resp.clone()
          caches.open(CACHE).then((cache) => cache.put(req, copy))
        }
        return resp
      }).catch(() => {
        if (req.mode === 'navigate') return caches.match('./index.html')
        return new Response('offline', { status: 503, statusText: 'offline' })
      })
    }),
  )
})
