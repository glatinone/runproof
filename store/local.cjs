#!/usr/bin/env node
'use strict';
// A local ArLocal harness; there is deliberately no network/gateway switch.
const fs = require('node:fs'), path = require('node:path'), os = require('node:os');
const {createHash} = require('node:crypto');
const {spawnSync} = require('node:child_process');
const assert = require('node:assert/strict');
const Arweave = require('arweave');
const {createData, bundleAndSignData, ArweaveSigner, Bundle} = require('arbundles');

const host = '127.0.0.1', port = Number(process.env.RUNPROOF_PORT || 1984);
assert(Number.isInteger(port) && port > 1023 && port <= 65535, 'invalid port');
const origin = 'http://' + host + ':' + port;
const ar = Arweave.init({protocol:'http', host, port});
const sha = b => createHash('sha256').update(b).digest('hex');
const digestTag = 'RunProof-SHA256';
const utf8 = b => Buffer.from(b, 'base64url').toString('utf8');
const proofBin = path.resolve(__dirname, '..', 'runproof');

async function request(route, data) {
  const resp = await fetch(origin + '/' + route, {
    redirect:'error', signal:AbortSignal.timeout(20000),
    ...(data ? {method:'POST', headers:{'Content-Type':'application/json'},
                 body:JSON.stringify(data)} : {})
  });
  const body = Buffer.from(await resp.arrayBuffer());
  if (!resp.ok) throw new Error(route + ': HTTP ' + resp.status + ' ' + body.toString().slice(0,100));
  return body;
}

async function start() {
  // ArLocal writes ./logs. Keep both the DB and logs inside a fresh, private temp dir.
  const ArLocal = require('arlocal').default;
  const working = fs.mkdtempSync(path.join(os.tmpdir(), 'runproof-arlocal-'));
  process.chdir(working);
  const gateway = new ArLocal(port, false, path.join(working, 'db'), false);
  const listen = gateway.app.listen.bind(gateway.app);
  gateway.app.listen = (n, cb) => listen(n, host, cb);
  process.once('exit', () => {
    process.chdir(os.tmpdir());
    fs.rmSync(working, {recursive:true, force:true});
  });
  await gateway.start();
  for (const signal of ['SIGINT','SIGTERM']) {
    process.once(signal, () => {
      gateway.server.close(() => process.exit(0));
      gateway.server.closeAllConnections();
    });
  }
}

async function account() {
  const wallet = await ar.wallets.generate();
  const addr = await ar.wallets.jwkToAddress(wallet);
  await request('mint/' + addr + '/100000000000000');
  return {wallet, signer:new ArweaveSigner(wallet)};
}

async function put(payload, {wallet, signer}) {
  const data = createData(payload, signer, {tags:[
    {name:'Content-Type', value:'application/json'},
    {name:'App-Name', value:'RunProof'},
    {name:digestTag, value:sha(payload)}
  ]});
  const bundle = await bundleAndSignData([data], signer);
  assert(await bundle.verify(), 'local item signature did not verify');
  const last_tx = (await request('tx_anchor')).toString().trim();
  const reward = (await request('price/' + bundle.getRaw().length)).toString().trim();
  const tx = await bundle.toTransaction({last_tx, reward}, ar, wallet);
  tx.addTag('Content-Type', 'application/octet-stream');
  tx.addTag('App-Name', 'RunProof');
  await ar.transactions.sign(tx, wallet);
  assert(await ar.transactions.verify(tx), 'outer transaction invalid before post');
  await request('tx', tx.toJSON());
  await request('mine');
  return tx.id;
}

async function get(id) {
  assert(/^[a-zA-Z0-9_-]{43}$/.test(id), 'invalid transaction ID');
  const meta = JSON.parse(await request('tx/' + id));
  const content = await request(id);
  assert.equal(meta.id, id);
  const tx = ar.transactions.fromRaw({...meta, data:''});
  assert(await ar.transactions.verify(tx), 'transaction signature invalid');
  const expected = tx.data_root;
  await tx.prepareChunks(content);
  assert.equal(tx.data_root, expected, 'outer data root mismatch');
  assert.equal(Number(meta.data_size), content.length);
  const tags = Object.fromEntries(meta.tags.map(t => [utf8(t.name), utf8(t.value)]));
  assert.equal(tags['Bundle-Format'], 'binary');
  assert.equal(tags['Bundle-Version'], '2.0.0');
  // A single-item ANS-104 bundle starts with two 32-byte LE lengths and an item ID.
  assert(content.length >= 96);
  assert.deepEqual(content.subarray(0,32), Buffer.from([1,...Array(31).fill(0)]));
  const length = Buffer.alloc(32); length.writeBigUInt64LE(BigInt(content.length-96));
  assert.deepEqual(content.subarray(32,64), length);
  const parsed = new Bundle(content);
  assert(await parsed.verify(), 'data item signature invalid');
  const item = parsed.get(0);
  assert.equal(item.id, content.subarray(64,96).toString('base64url'));
  const payload = Buffer.from(item.rawData);
  assert.equal(item.tags.find(t=>t.name===digestTag)?.value, sha(payload));
  return {content, meta, item_id:item.id, payload, tags};
}

async function batch(input, pub, target) {
  fs.mkdirSync(target, {recursive:true});
  const user = await account();
  const names = fs.readdirSync(input).filter(n=>n.endsWith('.json')).sort().slice(0,20);
  assert.equal(names.length, 20);
  const rows = [];
  for (const name of names) {
    const payload = fs.readFileSync(path.join(input, name));
    const id = await put(payload, user);
    const restored = await get(id);
    const base = path.join(target, path.basename(name, '.json'));
    fs.writeFileSync(base+'.ans104', restored.content);
    fs.writeFileSync(base+'.tx.json', JSON.stringify(restored.meta)+'\n');
    fs.writeFileSync(base+'.json', restored.payload);
    const verify = f => spawnSync(proofBin, ['verify', f, '--pub', pub],
      {encoding:'utf-8', timeout:10000});
    const good = verify(base+'.json');
    assert.equal(good.status, 0, good.stderr);
    assert(payload.equals(restored.payload), 'different bytes');
    const bad = Buffer.from(restored.payload);
    const key = '"signature":"';
    const offset = bad.indexOf(key) + key.length;
    assert(offset >= key.length);
    bad[offset] = bad[offset] === 48 ? 49 : 48;
    const edited = base+'.tampered.json';
    fs.writeFileSync(edited, bad);
    const rejected = verify(edited);
    assert(rejected.status === 1 && rejected.stderr.startsWith('INVALID: Ed25519 signature mismatch'),
           'expected valid JSON and invalid signature: ' + rejected.stderr);
    rows.push({name,tx_id:id,item_id:restored.item_id,
      sha256_uploaded:sha(payload), sha256_received:sha(restored.payload),
      sha256_ans104:sha(restored.content), tags:restored.tags,
      verify_exit:good.status, edited_offset:offset, edited_sha256:sha(bad),
      edited_exit:rejected.status, edited_reason:rejected.stderr.trim()});
    console.log(name + '  ' + id + '  ' + sha(payload) + '  verified; one byte rejected');
  }
  const report = {gateway:origin, total:rows.length,
    equal:rows.filter(r=>r.sha256_uploaded===r.sha256_received).length,
    verified:rows.filter(r=>r.verify_exit===0).length,
    rejected:rows.filter(r=>r.edited_exit===1).length, rows};
  fs.writeFileSync(path.join(target, 'results.json'), JSON.stringify(report,null,2)+'\n');
}

async function main() {
  const [op, ...args] = process.argv.slice(2);
  if (op === 'start') return start();
  const status = JSON.parse(await request('info'));
  assert.equal(status.network, 'arlocal.N.1', 'not ArLocal');
  if (op === 'put' && args.length === 1)
    return console.log(await put(fs.readFileSync(args[0]), await account()));
  if (op === 'get' && args.length === 2) {
    const result = await get(args[0]);
    fs.writeFileSync(args[1], result.payload, {flag:'wx'});
    return console.log('RESTORED  SHA-256 ' + sha(result.payload));
  }
  if (op === 'batch' && args.length === 3) return batch(...args);
  throw new Error('Usage: node store/local.cjs start | put FILE | get TXID OUT | batch INPUT PUB OUTDIR');
}
main().catch(e=>{ console.error(e.stack); process.exitCode=1; });
