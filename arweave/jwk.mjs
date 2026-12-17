// Rebuild the full RSA JWK from p and q (env ARWEAVE_THROWAWAY_PQ = "p.q", base64url).
const b2n = s => BigInt('0x' + Buffer.from(s, 'base64url').toString('hex'));
const n2b = (n, len) => { let h = n.toString(16); if (h.length % 2) h = '0' + h; let b = Buffer.from(h, 'hex'); if (len && b.length < len) b = Buffer.concat([Buffer.alloc(len - b.length), b]); return b.toString('base64url'); };
const modinv = (a, m) => { let [g, x] = [a % m, 1n], [g1, x1] = [m, 0n]; while (g) { const q = g1 / g; [g1, g] = [g, g1 - q * g]; [x1, x] = [x, x1 - q * x]; } return ((x1 % m) + m) % m; };
export function rebuild(pq) {
  const [ps, qs] = pq.split('.'); const p = b2n(ps), q = b2n(qs); const n = p * q, e = 65537n;
  const d = modinv(e, (p - 1n) * (q - 1n));
  const len = Math.ceil(n.toString(16).length / 2);
  return { kty: 'RSA', e: 'AQAB', n: n2b(n, len), d: n2b(d, len), p: ps, q: qs, dp: n2b(d % (p - 1n)), dq: n2b(d % (q - 1n)), qi: n2b(modinv(q, p)) };
}
