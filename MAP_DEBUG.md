# MAP_DEBUG.md — Global Threat Map stale-tile incident

## What happened (proven, not guessed)

The map showed "API KEY REQUIRED" tiles after a server restart. That
text is not in this repo (swept: zero hits in `app/`, `agentshield/`,
`migrations/`) — it is rendered by the tile server's own block page
when the browser requests tiles from a blocked/old provider.

Live-server proof (2026-12-02, server on port 8000, uptime ~8286s):

- `GET /dashboard/console-ui.js` → 200, and its bytes are
  byte-identical to `app/dashboard_web/console-ui.js` on disk
  (sha256 prefix `dc8a22ea34578c59`, 54305 bytes). One copy exists on
  disk (`Get-ChildItem -Recurse` finds exactly one `console-ui.js`).
- The served file already contained `basemaps.cartocdn`,
  `TILE_FAILOVER`, `LANDMASS`, `wireMapSearch` and zero
  `tile.openstreetmap` / `mapbox` / `googleapis` references.
- BUT the response had **no `Cache-Control` header**, so the browser
  was free to keep showing its cached OLD copy of the JS (from when
  the map used the OSM tile server directly) across restarts.
- `/dashboard_web/console-ui.js` (note `_web`) is **404**. The correct
  served path is `/dashboard/console-ui.js` (see
  `app/dashboard_api.py` `_register_console_files`).

Fixes applied:

1. `console.html` loads `console.css`, `console-api.js`,
   `console-ui.js` with `?v=20261202-3` (cache buster: new URL, so no
   stale copy can match).
2. Console files are served with `Cache-Control: no-store` whenever
   `AGENTSHIELD_ENV` is not `production` (`_dashboard_file`).
3. `console.log("KRYOMSHIELD MAP TILES:", mode, baseUrl, labelsUrl)` on
   every layer init/switch, so DevTools shows the exact tile URL.
4. Only keyless providers remain (see Esri-only update below).
   Offline SVG fallback now carries gray country TEXT labels (India,
   USA, UK, China, Brazil, Australia, Germany, Japan) and hollow city
   squares (Pune, Mumbai, Delhi, London, New York) — geography
   furniture, not threats (only threat pins are colored circles).
5. (Removed) The map demo toggle was deleted per user request: no
   "Show Demo Threats" button, no sample pins. Real pins only; the
   offline geography labels (countries/cities) remain as map
   furniture.

## Esri-only update (Street Dark/Light showed key-required tiles)

Street Dark / Street Light broke again with key-required tiles while
Satellite (Esri) kept working. Root cause: the CARTO CDN started
returning 403 key-required tiles. CARTO is now BANNED from the
console: zero `basemaps.cartocdn` / `carto.com/attributions`
references in any shipped JS (pinned by
`test_console_world_map_is_shared_leaflet_component` and
`test_no_keyed_tile_provider_anywhere_in_console`).

Current layers (all `server.arcgisonline.com`, keyless, Esri-only
attribution):

- Street Dark: `Canvas/World_Dark_Gray_Base` + `Canvas/World_Dark_Gray_Reference` labels
- Street Light: `Canvas/World_Light_Gray_Base` + `Canvas/World_Light_Gray_Reference` labels
- Street: `World_Street_Map` (built-in labels, no overlay)
- Satellite: `World_Imagery` (unchanged, it always worked)
- Hybrid: `World_Imagery` + `World_Dark_Gray_Reference` labels

Cache buster bumped to `?v=20261202-5` for `console-ui.js`,
`console.css`, `console-api.js`, so browsers drop the CARTO-era JS.
`no-store` dev headers are unchanged. Allowed tile hosts: ONLY
`server.arcgisonline.com` (+ `unpkg.com` for Leaflet itself,
`nominatim.openstreetmap.org` for search — APIs, not tiles).
5. Offline SVG fallback carries gray country TEXT labels (India, USA,
   UK, China, Brazil, Australia, Germany, Japan) and hollow city
   squares (Pune, Mumbai, Delhi, London, New York) — geography
   furniture, not threats (only threat pins are colored circles).
6. (Removed) The map demo toggle was deleted per user request: no
   "Show Demo Threats" button, no sample pins. Real pins only; the
   offline geography labels (countries/cities) remain as map
   furniture.

## Esri-only fix list (what changed in code)

1. `console-ui.js`: all 4 `basemaps.cartocdn.com` URLs deleted; 5
   Esri modes wired (Dark + labels, Light + labels, Street,
   Satellite, Hybrid + labels).
2. Attribution is Esri-only (`&copy; Esri — Source: Esri`); all
   CARTO/OSM attribution strings removed from tile layers.
3. `console.log("KRYOMSHIELD MAP TILES:", mode, baseUrl, labelsUrl)`
   still logs every init/switch — now showing Esri URLs.
4. `console.html` cache buster bumped to `?v=20261202-5` for the 3
   console core files, so the CARTO-era JS cannot stick around.

## How the user verifies (do this once after updating)

1. Restart the server fresh (kill the old python/uvicorn on 8000
   first — check `GET /health` `uptime_seconds` is small).
2. Hard refresh the console page:
   - Chrome/Edge: Ctrl+Shift+R, or DevTools → right-click the reload
     button → "Empty Cache and Hard Reload".
   - Firefox: Ctrl+F5.
3. DevTools → Console: look for
   `KRYOMSHIELD MAP TILES: dark https://server.arcgisonline.com/
   .../Canvas/World_Dark_Gray_Base/... + labels
   .../World_Dark_Gray_Reference/...`.
   That line proves which tile URL the running code uses. If it is
   missing or mentions `basemaps`, you are still on cached JS —
   repeat step 2.
4. DevTools → Network → filter `arcgisonline`: tile requests must be
   **200**, **zero 403**, **zero key-required tiles**. Filter
   `basemaps`: **zero requests** (CARTO banned). Filter
   `tile.openstreetmap`: **zero requests**. Filter `mapbox` /
   `googleapis`: **zero requests**.
5. Layers: switch Street Dark / Street Light / Street / Satellite /
   Hybrid — Dark and Light must show a real map (not key-required
   tiles); names stay visible on Dark/Light/Hybrid (explicit label
   overlays); pure Satellite and Street have built-in/no labels by
   design.
6. Search "Pune" → card "Pune, India - 0 threats found" + honest
   empty line (real mode). There is no demo toggle: only real pins
   or the empty state.
7. Response headers: click any `console-*.js` request → Headers must
   show `cache-control: no-store` (dev), so this never recurs.
