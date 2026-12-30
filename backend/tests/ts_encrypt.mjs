// Helper for test_crosscheck_ts.py: runs the frontend's TypeScript Paillier code in Node.
// Reads JSON from stdin, writes JSON to stdout. (Node 22.18+ runs .ts files directly.)
import * as paillier from "../../frontend/src/crypto/paillier.ts";

let input = "";
for await (const chunk of process.stdin) input += chunk;
const req = JSON.parse(input);

const pk = paillier.publicKeyFromHex(req.n);

const out = {
  // The browser encrypts these plaintexts.
  encrypted: req.plaintexts.map((m) =>
    paillier.toHex(paillier.encrypt(pk, BigInt(m))),
  ),
  // The browser builds a one-hot ballot.
  ballot: paillier.encryptBallot(pk, req.ballot.options, req.ballot.choice),
  // The browser adds two ciphertexts that were produced by Python.
  added: paillier.toHex(
    paillier.add(
      pk,
      paillier.fromHex(req.add[0]),
      paillier.fromHex(req.add[1]),
    ),
  ),
};
process.stdout.write(JSON.stringify(out));
