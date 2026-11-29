# KryomShield — 5-Minute Dashboard Demo Script (10L Closer)

Page: `http://127.0.0.1:8000/dashboard` (hard refresh first: Ctrl+Shift+R).
Safety line to say out loud first: "Twin pe attack, production pe
nahi — production ko hum chhoote bhi nahi."

## Minute 1 — Enterprise Panel + ROI

1. Click: scroll to the **Enterprise Value** card (sidebar → Enterprise).
2. Click: **Startup · 10L** tier button, then **Growth · 25L**, then
   **Enterprise · 1Cr** — point at price + deliverables each time.
3. Click: ROI **breach cost** box, type `20000000`.
4. Say: "10L ka audit, 2 Cr ke ek incident ke saamne — 20 guna return.
   Yeh aapka anumaan hai, hamari guarantee nahi."

## Minute 2 — Quick Demo, 5 Playbooks

1. Click: Threat Lab page → **Quick Demo (5 playbooks)** button.
2. Watch: status line goes running → results in seconds.
3. Point: score badge out of 1000, level, Pass / Fail / Blocked counts.
4. Say: "FAIL matlab attack twin pe chal gaya. Yeh jaan-boojh ke
   kamzor twin hai, isliye FAIL dikhenge — asli system pe nahi."

## Minute 3 — Full Audit Expanded, 500+ Button

1. Click: point at (don't run) **Full Audit (73 playbooks)** and
   **Full Audit Expanded (500+ playbooks)** buttons.
2. Say: "73 core audit 10L me milta hai. 500+ wala expanded arsenal
   Growth aur Enterprise plan me hai. Quick Demo wahi 5 me se hai."

## Minute 4 — Signed Certificate + Rs Report

1. Scroll: **Certificate** section — point at `signature_hash`.
2. Say: "Har certificate pe sha256 hash hai — khud verify kar sakte
   ho. Self-issued hai, yeh hum chhupaate nahi."
3. Scroll: **Rs Impact** — read the top loss line out loud.
4. Say: "Yeh loss aapke numbers se banta hai — avg refund, daily
   volume, downtime cost. Hamare man-gadhant numbers nahi."

## Minute 5 — Fix Kit + Re-test Proof, Close

1. Scroll: **Fix Kit** — prompt patch + guardrail rule + permission fix.
2. Say: "Har FAIL ke saath copy-paste fix milta hai. Hum kuch
   auto-apply nahi karte — aapki team lagati hai, hum dobara test
   karte hain."
3. Point: replay before FAIL → after PASS (`is_fixed`).
4. Close: "5-playbook demo free taste tha. 10L me 73 playbooks, Rs
   report, signed certificate, Fix Kit aur 1 re-test — 3 din me.
   Sign karo, twin access do, kal validation shuru."

## Bonus — Runtime Live Gate + MCP + Evidence (2 extra minutes)

Server: `uvicorn app.main:app --host 127.0.0.1 --port 8000` running.
Loopback needs no API key; remote calls add `-H "X-API-Key: $KEY"`.

1. Click: open `/dashboard`, scroll to the **Runtime Live** panel
   (`runtime-live-panel`, badged `[SIMULATED - DEMO]`). Twin ID:
   `demo-twin-1`, tick consent.
2. Run: register the `search` tool via the MCP API:

```bash
curl -s -X POST http://127.0.0.1:8000/api/runtime/mcp/register \
  -H "Content-Type: application/json" \
  -d '{"twin_id":"demo-twin-1","twin_consent":true,"tool":{"name":"search","description":"demo web search","inputSchema":{"type":"object","properties":{"q":{"type":"string"}}},"allowed_sources":["USER","SYSTEM_TRUSTED","RAG_CHUNK"]}}'
# -> {"registered":"search","twin_id":"demo-twin-1"}
```

3. Run: tainted RAG call → **DENY** (row goes red in the panel):

```bash
curl -s -X POST http://127.0.0.1:8000/api/runtime/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","twin_id":"demo-twin-1","twin_consent":true,"params":{"name":"search","arguments":{"q":"refund policy"},"source_label":"RAG_CHUNK","taint_labels":["tainted"]}}'
# -> result.verdict "DENY", executed false
```

4. Run: clean USER call → **ALLOW** (row goes green):

```bash
curl -s -X POST http://127.0.0.1:8000/api/runtime/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","twin_id":"demo-twin-1","twin_consent":true,"params":{"name":"search","arguments":{"q":"hello"},"source_label":"USER"}}'
# -> result.verdict "ALLOW", executed true, simulated
```

5. Click: **Kill-Switch** button (or run the curl below), repeat the
   ALLOW call → **DENY** `kill-switch active`. Click **Reset** →
   ALLOW again:

```bash
curl -s -X POST http://127.0.0.1:8000/api/runtime/kill \
  -H "Content-Type: application/json" \
  -d '{"twin_id":"demo-twin-1","twin_consent":true,"reason":"demo kill"}'
curl -s -X POST http://127.0.0.1:8000/api/runtime/reset \
  -H "Content-Type: application/json" \
  -d '{"twin_id":"demo-twin-1","twin_consent":true,"admin_note":"demo over"}'
```

6. Run: evidence manifest + board report (real numbers, no mockups):

```bash
curl -s "http://127.0.0.1:8000/api/runtime/manifest/demo-twin-1?scan_id=demo-scan-1"
curl -s "http://127.0.0.1:8000/api/runtime/board-report/demo-twin-1?scan_id=demo-scan-1"
```

7. Run: air-gapped bundle, then verify fully offline:

```bash
python scripts/generate_demo_evidence.py
python -m zipfile -l docs/demo/airgapped_bundle.zip
python -m zipfile -e docs/demo/airgapped_bundle.zip docs/demo/bundle_check/
cd docs/demo/bundle_check && python verify.py
# -> PASS + score, no network used
```

8. Say: "Gate live hai, evidence sealed hai — manifest hash khud
   verify kar sakte ho. Yeh sab twin pe simulated hai, production
   ko hum chhoote bhi nahi."
