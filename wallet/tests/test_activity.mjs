// Offline tests: KAT-2026-064 gateway activity normalization.
// node tests/test_activity.mjs  (no network)
import assert from 'node:assert';
import { normalizeActivity, fetchTxTimes } from '../lib/activity.mjs';

// Live gateway shape: deltaSat/label/coinbase, no time field.
const items = normalizeActivity([
  { txid: 'aa'.repeat(32), height: 4700, confirmations: 36, type: 'coinbase',
    label: 'Coinbase', receivedSat: 1237500000, sentSat: 0,
    deltaSat: 1237500000, coinbase: true },
  { txid: 'cc'.repeat(32), height: 4650, confirmations: 86, type: 'transfer',
    label: 'Received 10 KAT (possible faucet claim — sender not verified)',
    receivedSat: 1000000000, sentSat: 0, deltaSat: 1000000000, coinbase: false },
  { txid: 'dd'.repeat(32), height: 4720, confirmations: 16, type: 'transfer',
    label: 'Transfer', receivedSat: 5198986000, sentSat: 5199988000,
    deltaSat: -1002000, coinbase: false },
  { garbage: true }, null,
]);
assert.equal(items.length, 3);
assert.equal(items[0].amountSat, 1237500000);
assert.equal(items[0].coinbase, true);
assert.equal(items[1].label.includes('faucet'), true);
assert.equal(items[2].amountSat, -1002000);
assert.equal(items[0].time, null); // enriched later, local katd first

// Gateway /tx blockTime fallback: bounded, failures omitted.
const times = await fetchTxTimes(
  ['aa'.repeat(32), 'bb'.repeat(32), 'not-a-txid'],
  async (path) => {
    if (path.includes('aa')) return { tx: { blockTime: 1798181892 } };
    throw new Error('HTTP 404');
  });
assert.deepEqual(times, { ['aa'.repeat(32)]: 1798181892 });
console.log('ALL ACTIVITY TESTS PASS');
