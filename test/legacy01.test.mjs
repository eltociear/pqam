// vectors/pqam-0.1.json is frozen: the draft 0.1 conformance file as published at 72f3750. A 0.2
// verifier refuses every 0.1 object by default, and reproduces the 0.1 verdicts when the caller
// asks for 0.1 explicitly.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import * as P from "../src/index.mjs";

const FILE = new URL("../vectors/pqam-0.1.json", import.meta.url);
const RAW = readFileSync(FILE);
const V = JSON.parse(RAW.toString("utf8"));
const keysOf = (names) => names.map((n) => ({ alg: V.keys[n].alg, pub: V.keys[n].pub }));
const LEGACY = { versions: [P.LEGACY_VERSION] };
const run = (t, opts) => (t.kind === "mandate" ? P.verifyMandate(t.object, opts) : t.kind === "issued" ? P.verifyIssued(t.object, V.objects[t.mandate].object, opts) : P.verifyBy(t.object, keysOf(t.keys), opts));

test("the 0.1 file is frozen byte for byte", () => {
  assert.equal(createHash("sha256").update(RAW).digest("hex"), "3c4502da373547d1f38c299a46da40c0fc1b6a5886a2ba992bc216564b2b2307");
  assert.equal(V.v, "pqam/0.1");
});

for (const t of V.verify) {
  test(`0.1 verify, read as 0.1: ${t.name}`, () => {
    const r = run(t, LEGACY);
    assert.equal(r.ok, t.expect.ok, r.why);
    if (t.expect.code) assert.equal(r.code, t.expect.code, r.why);
  });
}

test("a default verifier refuses every 0.1 object", () => {
  for (const t of V.verify) {
    const r = run(t);
    assert.equal(r.ok, false, t.name);
    assert.equal(r.code, "Malformed", t.name);
  }
});

test("a 0.1 object cannot use what 0.2 added", () => {
  const m = structuredClone(V.objects.M1.object);
  m.parent = "00".repeat(32);
  assert.match(P.check(P.body(m), LEGACY).join("; "), /parent is new in pqam\/0\.2/);
  assert.match(P.check({ v: "pqam/0.1", type: "anchor" }, LEGACY).join("; "), /anchor is new in pqam\/0\.2/);
});
