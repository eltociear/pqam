import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { buildVectors, serialise, objectOf } from "../scripts/vectors.mjs";
import * as P from "../src/index.mjs";

const FILE = new URL("../vectors/pqam-0.2.json", import.meta.url);
const V = JSON.parse(readFileSync(FILE, "utf8"));
const keysOf = (names) => names.map((n) => ({ alg: V.keys[n].alg, pub: V.keys[n].pub }));

test("vectors file is reproduced byte for byte from the seeds", () => {
  assert.equal(serialise(buildVectors()), readFileSync(FILE, "utf8"));
});

test("vectors file is strict JSON: no lone surrogates anywhere", () => {
  const walk = (x, at) => {
    if (typeof x === "string") assert.ok(x.isWellFormed(), `lone surrogate at ${at}`);
    else if (x && typeof x === "object") for (const [k, v] of Object.entries(x)) { assert.ok(k.isWellFormed(), `lone surrogate in key at ${at}`); walk(v, `${at}.${k}`); }
  };
  walk(V, "$");
  assert.doesNotMatch(readFileSync(FILE, "utf8"), /\\ud[89ab][0-9a-f]{2}(?!\\ud[c-f])|(?<!\\ud[89ab][0-9a-f]{2})\\ud[c-f][0-9a-f]{2}/i);
});

test("canonical form, hash and signing message of every object", () => {
  for (const [name, d] of Object.entries(V.objects)) {
    if (!d.object) continue;
    assert.equal(P.canonicalize(P.body(d.object)), d.canonical, name);
    assert.equal(P.hashHex(d.object), d.hash, name);
    assert.equal(Buffer.from(P.signingMessage(d.object.type, P.hash(d.object), d.signers)).toString("hex"), d.message, name);
  }
});

for (const t of V.verify) {
  test(`verify: ${t.name}`, () => {
    const r = t.kind === "mandate" ? P.verifyMandate(objectOf(t)) : t.kind === "issued" ? P.verifyIssued(objectOf(t), V.objects[t.mandate].object) : P.verifyBy(objectOf(t), keysOf(t.keys));
    assert.equal(r.ok, t.expect.ok, r.why);
    if (!t.expect.ok) assert.equal(r.code, t.expect.code, r.why);
    if (t.expect.accepted !== undefined) assert.equal(r.accepted, t.expect.accepted);
    if (t.expect.pq_level !== undefined) assert.equal(r.pq_level, t.expect.pq_level);
    if (t.expect.accept_pq_level !== undefined) assert.equal(r.accept_pq_level, t.expect.accept_pq_level);
  });
}

for (const t of V.policy) {
  test(`policy: ${t.name}`, () => {
    const { verified_payees, ...ctx } = t.ctx;
    const r = P.evaluate(V.objects[t.mandate].object, t.request, { ...ctx, payeeRule: (p) => verified_payees.some((x) => P.sameAccount(x, p)) });
    assert.deepEqual({ decision: r.decision, reason: r.reason }, t.expect);
  });
}

const verifyOf = (t) => (t.kind === "mandate" ? P.verifyMandate(objectOf(t)) : t.kind === "issued" ? P.verifyIssued(objectOf(t), V.objects[t.mandate].object) : P.verifyBy(objectOf(t), keysOf(t.keys)));
for (const t of V.admission) {
  test(`admission: ${t.name}`, () => {
    const base = V.verify.find((x) => x.name === t.verify);
    assert.ok(base, `verify vector ${t.verify}`);
    const v = verifyOf(base);
    const r = P.admit(v, { policy: t.policy, time: t.time });
    assert.equal(r.admitted, t.expect.admitted);
    assert.equal(r.policy.verdict, t.expect.verdict);
    assert.equal(r.policy.reason, t.expect.reason);
    assert.equal(r.verification.ok, base.expect.ok, "the verification layer is reported unchanged");
  });
}

for (const t of V.dating) {
  test(`dating: ${t.name}`, () => {
    const obj = V.dating_objects[t.object];
    const d = P.dateOf(obj, t.anchors.map((n) => V.dating_objects.anchors[n]), { authorities: t.authorities.map(keysOf) });
    assert.equal(d.ok, t.expect.dated, JSON.stringify(d.considered));
    if (t.expect.dated) assert.equal(d.time.at, t.expect.at);
    else assert.equal(d.code, t.expect.code);
    const r = P.admit(P.verifyMandate(obj), { policy: t.policy, time: d.ok ? d.time : undefined });
    assert.equal(r.admitted, t.expect.admitted);
    assert.equal(r.policy.verdict, t.expect.verdict);
    assert.equal(r.policy.reason, t.expect.reason);
  });
}

for (const t of V.chains) {
  test(`chain: ${t.name}`, () => {
    const r = P.verifyChain(t.chain.map((n) => V.chain_objects[n]));
    assert.equal(r.ok, t.expect.ok, r.why);
    if (!t.expect.ok) {
      assert.equal(r.code, t.expect.code, r.why);
      assert.equal(r.at, t.expect.at, r.why);
    }
  });
}
