// Upload one RunProof proof to Arweave via ArDrive Turbo (free tier < 100 KiB). Key from env only.
import fs from 'node:fs';
import Arweave from 'arweave';
import { TurboFactory } from '@ardrive/turbo-sdk';
import { rebuild } from './jwk.mjs';
const file = process.argv[2];
const jwk = rebuild(process.env.ARWEAVE_THROWAWAY_PQ);
const addr = await Arweave.init({}).wallets.jwkToAddress(jwk);
console.log('wallet', addr);
if (process.argv[3] === '--check') process.exit(0);
const size = fs.statSync(file).size;
if (size > 100 * 1024) throw new Error('over 100 KiB, refusing (free tier)');
const turbo = TurboFactory.authenticated({ privateKey: jwk });
const [cost] = await turbo.getUploadCosts({ bytes: [size] });
console.log('bytes', size, 'winc cost', cost.winc);
const bal = await turbo.getBalance(); console.log('balance winc', bal.winc); if (bal.winc !== '0') { console.log('wallet has balance, abort'); process.exit(2); }
const res = await turbo.uploadFile({
  fileStreamFactory: () => fs.createReadStream(file),
  fileSizeFactory: () => size,
  dataItemOpts: { tags: [
    { name: 'Content-Type', value: 'application/json' },
    { name: 'App-Name', value: 'RunProof' },
    { name: 'App-Version', value: '1' },
    { name: 'RunProof-Root', value: 'db9c873fadac9ae7ad16f6924c38394d6c14f1664d1c05b5870998f321eea337' },
  ] },
});
console.log(JSON.stringify(res, null, 1));
