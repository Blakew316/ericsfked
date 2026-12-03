/* Offline support for the installed app. Caches only the encrypted page, its icons, the encrypted case files
 * and the two PDF libraries in lib/.
 * The page comes from the network so a new build shows on the very next launch; after 3 seconds, or offline, the saved copy is used.
 * A case file never changes under the same address (its ?v= is the hash of its contents), so it is served from the device
 * once it has been fetched and is only downloaded again when the file itself changes. */
const CACHE = "workspace-v7", FILES = "files-v1";
const SHELL = ["./", "manifest.webmanifest", "icons/icon-192.png", "icons/apple-touch-icon.png"];

self.addEventListener("install", (e) => { e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL))); self.skipWaiting(); });
self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE && k !== FILES).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});

/** Device first for a case file or a library. A new version replaces the old copy of the same file. */
async function caseFile(request) {
  const cache = await caches.open(FILES), hit = await cache.match(request);
  if (hit) return hit;
  const res = await fetch(request);
  if (res.ok) {
    const copy = res.clone(), path = new URL(request.url).pathname;
    cache.put(request, copy).then(() => cache.keys()).then((keys) => Promise.all(keys.filter((k) => k.url !== request.url && new URL(k.url).pathname === path).map((k) => cache.delete(k)))).catch(() => {});
  }
  return res;
}

self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== "GET" || url.origin !== location.origin) return;
  if (url.pathname.includes("/vault/") || url.pathname.includes("/lib/")) return e.respondWith(caseFile(e.request));
  const saved = () => caches.match(e.request, { ignoreSearch: true }).then((hit) => hit || caches.match("./"));
  const fresh = fetch(e.request, { cache: "no-store" }).then((res) => { if (res.ok) { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(e.request, copy)); } return res; });
  e.waitUntil(fresh.catch(() => {}));
  e.respondWith(Promise.race([fresh, new Promise((_, no) => setTimeout(no, 3000))]).catch(() => saved().then((hit) => hit || fresh)));
});
