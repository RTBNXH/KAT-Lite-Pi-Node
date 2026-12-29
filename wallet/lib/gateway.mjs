// Gateway client: reads + paced broadcast (5/min default) with 429 handling.
// Broadcast is only ever called when a script is run with --execute /
// --broadcast explicitly; importing this module sends nothing.
export const GATEWAY = process.env.KAT_GATEWAY || 'https://gateway.8ie8ieengine.xyz';
const ORIGIN = 'https://8ie8ieengine.xyz'; // portal origin the gateway allowlists

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export async function gwGet(path, { retries = 4 } = {}) {
  let delay = 1000;
  for (let attempt = 0; ; attempt++) {
    const res = await fetch(GATEWAY + path, { headers: { accept: 'application/json' } });
    if (res.status === 429 && attempt < retries) {
      const ra = Number(res.headers.get('retry-after'));
      await sleep(Number.isFinite(ra) && ra > 0 ? ra * 1000 : delay);
      delay *= 2; continue;
    }
    if (!res.ok) throw new Error(`GATEWAY_GET ${path} HTTP ${res.status}`);
    return res.json();
  }
}

export async function fetchAllUtxos(address) {
  const utxos = [];
  let cursor = null, meta = null;
  for (let page = 0; page < 20; page++) {
    const q = cursor ? `?utxo_limit=500&utxo_cursor=${encodeURIComponent(cursor)}` : '?utxo_limit=500';
    const d = await gwGet(`/address/${encodeURIComponent(address)}${q}`);
    if (!meta) meta = d;
    utxos.push(...(d.utxos || []));
    if (!d.utxosHasMore || !d.utxosNextCursor) break;
    cursor = d.utxosNextCursor;
  }
  return { meta, utxos };
}

export class Broadcaster {
  constructor({ perMinute = 5 } = {}) {
    this.minIntervalMs = Math.ceil(60000 / perMinute);
    this.lastAt = 0;
    this.count = 0;
  }
  async broadcast(txHex, label = '') {
    const wait = this.lastAt + this.minIntervalMs - Date.now();
    if (wait > 0) await sleep(wait);
    for (let attempt = 0; ; attempt++) {
      const res = await fetch(GATEWAY + '/api/tx/broadcast', {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: ORIGIN },
        body: JSON.stringify({ txHex }),
      });
      this.lastAt = Date.now();
      if (res.status === 429) {
        const ra = Number(res.headers.get('retry-after'));
        const backoff = Number.isFinite(ra) && ra > 0 ? ra * 1000 : 15000 * (attempt + 1);
        console.error(`429 rate-limited (${label}); backing off ${Math.round(backoff / 1000)}s`);
        if (attempt >= 8) throw new Error('BROADCAST_RATE_LIMITED');
        await sleep(backoff);
        continue;
      }
      const body = await res.json().catch(() => ({}));
      if (!res.ok || body.ok === false) {
        throw new Error(`BROADCAST_FAILED ${label} HTTP ${res.status} ${JSON.stringify(body).slice(0, 300)}`);
      }
      this.count++;
      return body; // {ok,txid,network:'testnet'}
    }
  }
}

export async function waitConfirmed(txid, { timeoutMs = 30 * 60 * 1000, pollMs = 15000, label = '' } = {}) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const d = await gwGet(`/tx/${txid}`);
      const conf = d.confirmations ?? d.tx?.confirmations ?? (d.height || d.blockHeight ? 1 : 0);
      if (conf > 0) return d;
    } catch { /* not indexed yet */ }
    await sleep(pollMs);
  }
  throw new Error(`CONFIRM_TIMEOUT ${label} ${txid}`);
}
