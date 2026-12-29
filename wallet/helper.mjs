// KAT Lite Pi wallet helper. JSON request on stdin, JSON reply on stdout.
// Secrets (password/mnemonic) travel ONLY via stdin/stdout pipes to the GUI —
// never argv, never logged. Testnet only (tkat1p).
import {
  generateMnemonic, validateMnemonic, createSignerFromMnemonic,
  encryptVault, decryptVault, decodeTaproot, selectCoins, signTransfer,
  transferVsize, satToKat,
} from './lib/kat.mjs';
import { fetchAllUtxos, Broadcaster, gwGet } from './lib/gateway.mjs';
import { normalizeActivity, fetchTxTimes } from './lib/activity.mjs';

const readStdin = () => new Promise((res) => {
  let s = ''; process.stdin.on('data', (d) => s += d);
  process.stdin.on('end', () => res(s));
});

async function signerFromVault(password, vault) {
  const material = await decryptVault(password, vault);
  if (material.kind !== 'bip39') throw new Error('VAULT_KIND_UNSUPPORTED');
  return createSignerFromMnemonic(material.mnemonic, '', material.coinType ?? 1);
}

async function main() {
  const req = JSON.parse(await readStdin());
  const out = (o) => process.stdout.write(JSON.stringify(o) + '\n');
  try {
    switch (req.cmd) {
      case 'generate': {
        // Onboarding step 1 (KAT-2026-029): words + address only, NO
        // vault yet. GUI shows words once, hides them, confirms 3
        // random positions, then asks password and calls 'import' to
        // create the vault — a failed confirmation saves nothing.
        const mnemonic = await generateMnemonic(128); // 12 words
        const signer = await createSignerFromMnemonic(mnemonic);
        out({ ok: true, address: signer.address, mnemonic });
        signer.destroy(); break;
      }
      case 'create': {
        const mnemonic = await generateMnemonic(128); // 12 words
        const signer = await createSignerFromMnemonic(mnemonic);
        const vault = await encryptVault(req.password, { kind: 'bip39', mnemonic, coinType: 1 });
        out({ ok: true, address: signer.address, mnemonic, vault });
        signer.destroy(); break;
      }
      case 'import': {
        if (!(await validateMnemonic(req.mnemonic))) throw new Error('INVALID_MNEMONIC');
        const signer = await createSignerFromMnemonic(req.mnemonic);
        const vault = await encryptVault(req.password,
          { kind: 'bip39', mnemonic: req.mnemonic.trim().toLowerCase().replace(/\s+/g, ' '), coinType: 1 });
        out({ ok: true, address: signer.address, vault });
        signer.destroy(); break;
      }
      case 'unlock': {
        const signer = await signerFromVault(req.password, req.vault);
        out({ ok: true, address: signer.address });
        signer.destroy(); break;
      }
      case 'validate': {
        out({ ok: true, valid: !!decodeTaproot(req.address, 'tkat') }); break;
      }
      case 'balance': {
        if (!decodeTaproot(req.address, 'tkat')) throw new Error('BAD_ADDRESS');
        const { meta, utxos } = await fetchAllUtxos(req.address);
        out({ ok: true, address: req.address,
          balanceKat: satToKat(meta.balanceSat || 0),
          spendableKat: satToKat(meta.spendableSat || 0),
          // Katoshi (display unit; 1 KAT = 100,000,000 Katoshi).
          // Null when the gateway did not report integer Katoshi —
          // the GUI labels that UNKNOWN, never invents a value.
          balanceSat: Number.isSafeInteger(meta.balanceSat) ? meta.balanceSat : null,
          spendableSat: Number.isSafeInteger(meta.spendableSat) ? meta.spendableSat : null,
          utxos: utxos.length, indexerHeight: meta.indexerHeight ?? null });
        break;
      }
      case 'activity': { // gateway address activity (read-only, best-effort)
        if (!decodeTaproot(req.address, 'tkat')) throw new Error('BAD_ADDRESS');
        const d = await gwGet(`/address/${encodeURIComponent(req.address)}?utxo_limit=1`);
        // KAT-2026-064: live items carry deltaSat/label/coinbase and
        // no time; normalizeActivity maps the real fields. The GUI
        // enriches block time from local katd, then 'tx_times'.
        const items = normalizeActivity(d.activity || d.transactions || d.history || []);
        out({ ok: true, activity: items, indexerHeight: d.indexerHeight ?? null });
        break;
      }
      case 'tx_times': { // gateway /tx blockTime fallback (labeled in GUI)
        const times = await fetchTxTimes(req.txids, gwGet);
        out({ ok: true, times, source: 'gateway' }); break;
      }
      case 'status': { // gateway chain status (read-only)
        const d = await gwGet('/status').catch(() => null);
        out({ ok: true, gateway: d }); break;
      }
      case 'utxos': {
        // Gateway-classified UTXOs for the GUI's local-RPC cross-check
        // (KAT-2026-007/015): classification evidence only; spendable
        // set is decided locally against katd's UTXO set.
        if (!decodeTaproot(req.address, 'tkat')) throw new Error('BAD_ADDRESS');
        const { meta, utxos } = await fetchAllUtxos(req.address);
        out({ ok: true, address: req.address, utxos,
          indexerHeight: meta.indexerHeight ?? null });
        break;
      }
      case 'sign':   // sign only; GUI broadcasts via local katd RPC
      case 'send': {
        // Fail-closed asset/PSBT gate (KATRUNES selector): only plain
        // KAT has a verified signing path here. A non-KAT asset
        // (KatRunes/Katordinals/KATLAS/characters/domains) or any
        // PSBT blocks before keys are touched — protected UTXOs are
        // never spent as plain KAT. Internal field names unchanged.
        if (req.psbt || req.psbtHex) throw new Error('PSBT_SIGNING_NOT_VERIFIED_FAIL_CLOSED');
        if (req.asset !== undefined && req.asset !== 'kat') {
          throw new Error('ASSET_SEND_NOT_VERIFIED_FAIL_CLOSED:' + String(req.asset).slice(0, 40));
        }
        if (!decodeTaproot(req.destination, 'tkat')) throw new Error('BAD_DESTINATION_ADDRESS');
        const amountSat = Math.round(Number(req.amountSat));
        const feeRate = Number(req.feeRateSatPerVb || 1);
        if (!Number.isSafeInteger(amountSat) || amountSat < 330) throw new Error('AMOUNT_TOO_SMALL_MIN_330_SAT');
        if (!(feeRate > 0 && feeRate <= 1000)) throw new Error('BAD_FEE_RATE');
        const signer = await signerFromVault(req.password, req.vault);
        try {
          let utxos = req.utxos; // offline dry-run may inject fake UTXOs
          if (!utxos) ({ utxos } = await fetchAllUtxos(signer.address));
          const sel = selectCoins(utxos, {
            targetSat: amountSat,
            feeSatFor: (n, withChange) => Math.ceil(transferVsize(n, withChange ? 2 : 1) * feeRate),
          });
          if (!sel.ok) throw new Error(sel.detail);
          const outputs = [{ address: req.destination, amountSat, role: 'destination' }];
          if (sel.changeSat > 0) outputs.push({ address: signer.address, amountSat: sel.changeSat, role: 'change' });
          const signed = await signTransfer({
            version: 3, chainId: 'kat-testnet', feeSat: sel.feeSat,
            transfer: { destination: req.destination, amountSat },
            inputs: sel.inputs, outputs,
          }, signer);
          if (req.cmd === 'sign') {
            // KAT-2026-007: signed locally, broadcast by the GUI via
            // local katd sendrawtransaction — never via gateway here.
            out({ ok: true, txHex: signed.txHex, txid: signed.txid,
              feeSat: sel.feeSat, changeSat: sel.changeSat,
              vsize: signed.vsize, inputs: sel.inputs.length,
              from: signer.address, note: 'signed, NOT broadcast' });
          } else if (req.dryRun) {
            out({ ok: true, dryRun: true, txid: signed.txid, feeSat: sel.feeSat,
              changeSat: sel.changeSat, vsize: signed.vsize, inputs: sel.inputs.length,
              from: signer.address, note: 'NOT broadcast (dry run)' });
          } else {
            const body = await new Broadcaster().broadcast(signed.txHex, 'kat-lite-send');
            out({ ok: true, txid: body.txid || signed.txid, feeSat: sel.feeSat,
              changeSat: sel.changeSat, vsize: signed.vsize, from: signer.address });
          }
        } finally { signer.destroy(); }
        break;
      }
      default: throw new Error('UNKNOWN_CMD');
    }
  } catch (e) {
    out({ ok: false, error: String(e && e.message || e).slice(0, 400) });
    process.exitCode = 1;
  }
}
main();
