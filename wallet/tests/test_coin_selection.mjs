// Offline tests: KAT-2026-015 coin selection fail-closed.
// node tests/test_coin_selection.mjs  (no network, nothing broadcast)
import assert from 'node:assert';
import { utxoProtected, hasClassificationEvidence, selectCoins, transferVsize }
  from '../lib/kat.mjs';

const TX = '11'.repeat(32), TX2 = '22'.repeat(32);
const plain = { txid: TX, vout: 0, valueSat: 200_000_000, confirmations: 10,
  hasClassified: true, protected: false, spendable: true };

assert.equal(hasClassificationEvidence(plain), true);
assert.equal(utxoProtected(plain), false);
// protected/spendable boolean pair is evidence too
assert.equal(utxoProtected({ ...plain, hasClassified: undefined }), false);

// Every protection flavour is excluded (rare/push/unclassified incl.).
for (const flag of [
  { rareSats: ['uncommon'] }, { rareSat: 'rare' }, { rare_sat: ['x'] },
  { rareSatOnly: true }, { isRareSat: true },
  { pushEnvelope: true }, { push_envelope: true },
  { hasPushEnvelope: true }, { pushEnvelopes: [{}] }, { envelopes: [{}] },
  { inscriptions: ['x i0'] }, { runeBalances: { R: 1 } },
  { domain: 'a.kat' }, { unclassified: true },
  { classification: 'unclassified' }, { hasClassified: false },
  { classified: false }, { protectionUnknown: true },
  { protected: true }, { spendable: false },
  { coinbase: true, confirmations: 50 },
]) {
  assert.equal(utxoProtected({ ...plain, ...flag }), true, JSON.stringify(flag));
}
// Flag-stripped response (no classification evidence) fails closed.
const stripped = { txid: TX, vout: 0, valueSat: 200_000_000, confirmations: 10 };
assert.equal(hasClassificationEvidence(stripped), false);
assert.equal(utxoProtected(stripped), true);

// Selection: rare-only / unclassified-only wallets cannot fund a send.
const feeSatFor = (n, ch) => Math.ceil(transferVsize(n, ch ? 2 : 1) * 1);
for (const only of [{ ...plain, rareSats: ['uncommon'] },
                    { ...plain, pushEnvelope: true },
                    { ...plain, unclassified: true }, stripped]) {
  const sel = selectCoins([only], { targetSat: 100_000_000, feeSatFor });
  assert.equal(sel.ok, false);
  assert.equal(sel.spendableSat, 0);
  assert.equal(sel.excludedProtected.count, 1);
}
// Mixed: only the plain classified UTXO is selected.
const sel = selectCoins(
  [{ ...plain, txid: TX2, rareSats: ['uncommon'] }, plain],
  { targetSat: 100_000_000, feeSatFor });
assert.equal(sel.ok, true);
assert.deepEqual(sel.inputs.map((i) => i.txid), [TX]);

console.log('PASS coin selection: rare/push/unclassified/flag-stripped fail-closed');
