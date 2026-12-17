// Generates a throwaway Arweave JWK and prints only "p.q" (enough to rebuild it) to stdout.
import Arweave from 'arweave';
const ar = Arweave.init({});
const jwk = await ar.wallets.generate();
const addr = await ar.wallets.jwkToAddress(jwk);
process.stderr.write('address ' + addr + '\n');
process.stdout.write(jwk.p + '.' + jwk.q);
