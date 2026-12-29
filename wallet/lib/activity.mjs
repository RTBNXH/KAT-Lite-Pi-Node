// Gateway address-activity normalization (KAT-2026-064).
// Live gateway shape (verified 2026-12-29): activity items are
// {txid, height, confirmations, type, label, receivedSat, sentSat,
//  deltaSat, coinbase} — there is NO time field and the signed amount
// is deltaSat. Mapping amountSat/time (names that do not exist) made
// the Pi wallet render "—" for every Time and Amount. Block time is
// enriched by the GUI from local katd first; gateway /tx blockTime is
// the labeled fallback (fetchTxTimes below).
const intOrNull = (v) => (Number.isSafeInteger(v) ? v : null);

export function normalizeActivity(raw) {
  const items = [];
  for (const a of Array.isArray(raw) ? raw : []) {
    if (!a || typeof a !== 'object') continue;
    const txid = a.txid || a.hash || a.id || '';
    if (!txid) continue;
    let amountSat = intOrNull(a.deltaSat ?? a.amountSat ?? a.netSat ?? a.valueSat);
    if (amountSat === null && intOrNull(a.receivedSat) !== null
        && intOrNull(a.sentSat) !== null) {
      amountSat = a.receivedSat - a.sentSat;
    }
    items.push({
      txid,
      height: intOrNull(a.height ?? a.blockHeight),
      confirmations: intOrNull(a.confirmations),
      time: intOrNull(a.time ?? a.timestamp ?? a.blockTime),
      amountSat,
      receivedSat: intOrNull(a.receivedSat),
      sentSat: intOrNull(a.sentSat),
      coinbase: a.coinbase === true || a.type === 'coinbase',
      type: a.type || a.direction || '',
      label: typeof a.label === 'string' ? a.label : '',
      source: 'gateway',
    });
  }
  return items.slice(0, 100);
}

// Gateway /tx blockTime for txids the local node could not time
// (katd down / block pruned). Bounded concurrency; failures are
// omitted, never fabricated. Returns {txid: blockTime}.
export async function fetchTxTimes(txids, gwGet, { concurrency = 5 } = {}) {
  const wanted = [...new Set((txids || []).filter(
    (t) => typeof t === 'string' && /^[0-9a-f]{64}$/.test(t)))].slice(0, 100);
  const times = {};
  let i = 0;
  async function worker() {
    while (i < wanted.length) {
      const txid = wanted[i++];
      try {
        const d = await gwGet(`/tx/${txid}`);
        const t = intOrNull(d?.tx?.blockTime ?? d?.blockTime);
        if (t && t > 0) times[txid] = t;
      } catch { /* leave unknown; GUI labels it, never dashes */ }
    }
  }
  await Promise.all(Array.from(
    { length: Math.min(concurrency, wanted.length) }, worker));
  return times;
}
