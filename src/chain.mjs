// Delegation chains: an agent hands part of its mandate to a sub-agent.
//
// A sub-mandate is an ordinary mandate whose issuer is the parent's AGENT (the delegating agent signs
// with the keys the parent mandate gave it) and whose `parent` field is the parent mandate's hash.
// Because `parent` is inside the signed body, a hop cannot be removed, reordered, or transplanted
// into another chain: each child names exactly one parent, and the parent's hash covers its own
// parent in turn (IETF draft-uppalapati-wimse-pq-agent-identity PQ-R3, second half). The signer-set
// digest in every signature does not give this: it binds WHO signed, not WHERE the object sits.
//
// A child may only narrow. verifyChain() refuses a hop that widens anything a verifier can compare
// without chain state. The enforcer still has to count a child's payments against every ancestor's
// window: the narrowing check is static, the windows are shared.
import { verifyMandate, hashHex, kid } from "./objects.mjs";
import { sameAccount } from "./policy.mjs";

export const MAX_CHAIN_DEPTH = 8;

const keySet = (keys) => keys.map((k) => kid(k.alg, k.pub)).sort().join(",");
const sameAsset = (a, b) => (a.startsWith("eip155:") ? a.toLowerCase() === b.toLowerCase() : a === b);
const big = (x) => BigInt(x);
const kycOf = (rule) => Number(/kyc>=([0-9])$/.exec(rule)[1]);

/** Reasons a child widens its parent (empty = narrows or equals). */
export function widens(parent, child) {
  const out = [];
  const P = parent.scope, C = child.scope;
  if (!sameAccount(parent.enforcer, child.enforcer)) out.push("enforcer differs");
  if (!C.assets.every((a) => P.assets.some((b) => sameAsset(a, b)))) out.push("scope.assets adds an asset");
  // Payees: a child may keep or shrink the list, and keep or tighten the rule; it may not add either.
  // A listed payee skips the rule check, so a child may list only payees the parent itself LISTS
  // (listing a payee the parent admits only by rule would let the child pay it unverified).
  if (C.payees !== undefined && !C.payees.every((p) => (P.payees ?? []).some((q) => sameAccount(p, q))))
    out.push("scope.payees lists a payee the parent does not list");
  if (C.payee_rule !== undefined && (P.payee_rule === undefined || kycOf(C.payee_rule) < kycOf(P.payee_rule))) out.push("scope.payee_rule is looser than the parent's");
  if (P.calls !== undefined && (C.calls === undefined || !C.calls.every((c) => P.calls.some((d) => sameAccount(c.target, d.target) && c.selector.toLowerCase() === d.selector.toLowerCase()))))
    out.push("scope.calls allows a call the parent does not");
  if (P.invoice === "required-signed" && C.invoice !== "required-signed") out.push("scope.invoice drops the signed-invoice requirement");
  const PL = parent.limits, CL = child.limits;
  if (big(CL.per_payment) > big(PL.per_payment)) out.push("limits.per_payment is higher");
  if (CL.window.kind !== PL.window.kind || CL.window.seconds !== PL.window.seconds) out.push("limits.window has another kind or length (not comparable)");
  else if (big(CL.window.max) > big(PL.window.max)) out.push("limits.window.max is higher");
  if (PL.approve_above !== undefined && (CL.approve_above === undefined || big(CL.approve_above) > big(PL.approve_above))) out.push("limits.approve_above is higher or dropped");
  if (CL.max_pending > PL.max_pending) out.push("limits.max_pending is higher");
  if (CL.pending_ttl > PL.pending_ttl) out.push("limits.pending_ttl is longer");
  if (child.not_before < parent.not_before) out.push("not_before is earlier");
  if (child.expires > parent.expires) out.push("expires is later");
  return out;
}

/**
 * Verify a delegation chain [root, child, grandchild, ...]. Every hop must verify and be accepted,
 * the root must have no parent, each child must name its parent's hash, be issued by exactly the
 * parent's agent keys, and narrow the parent.
 * @returns { ok: true, hashes, pq_levels } | { ok: false, code, why, at }  (at = index of the bad hop)
 *   codes: Malformed, (any verifyMandate code), BrokenChain, NotDelegated, Widens
 */
export function verifyChain(chain) {
  if (!Array.isArray(chain) || chain.length === 0) return { ok: false, code: "Malformed", why: "a chain is a non-empty list of mandates", at: 0 };
  if (chain.length > MAX_CHAIN_DEPTH) return { ok: false, code: "Malformed", why: `chain longer than ${MAX_CHAIN_DEPTH}`, at: MAX_CHAIN_DEPTH };
  const hashes = [];
  const pq_levels = [];
  for (let i = 0; i < chain.length; i++) {
    const m = chain[i];
    const v = verifyMandate(m);
    if (!v.ok) return { ok: false, code: v.code, why: v.why, at: i };
    hashes.push(v.hash);
    pq_levels.push(v.pq_level);
    if (i === 0) {
      if (m.parent !== undefined) return { ok: false, code: "BrokenChain", why: "the root names a parent: the chain is cut or reordered", at: 0 };
      continue;
    }
    const p = chain[i - 1];
    if (m.parent !== hashHex(p)) return { ok: false, code: "BrokenChain", why: `hop ${i} names parent ${m.parent ?? "(none)"}, not ${hashHex(p)}`, at: i };
    if (keySet(m.issuer.keys) !== keySet(p.agent.keys)) return { ok: false, code: "NotDelegated", why: `hop ${i} is not issued by the parent's agent keys`, at: i };
    const w = widens(p, m);
    if (w.length) return { ok: false, code: "Widens", why: `hop ${i}: ${w.join("; ")}`, at: i };
  }
  return { ok: true, hashes, pq_levels };
}
