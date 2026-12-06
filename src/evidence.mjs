// Dating evidence: when did a signed object provably exist?
//
// A mandate's not_before, a revoke's at and a receipt's at are what the SIGNER says. Years later, in
// a dispute, a genuine classical mandate signed before the transition date and one forged after a
// quantum computer exists and backdated are the same bytes: the claimed times prove nothing. So the
// time of an object is the time of the EARLIEST ANCHOR over it whose validity is established, and
// never a time the object claims (IETF draft-uppalapati-wimse-pq-agent-identity PQ-R7(a) and (e)).
//
// An anchor is a signed pqam object {type: "anchor", authority, of, at}: "authority saw evidence
// hash `of` at time `at`". It counts only if
//   1. it verifies against the keys it names (hybrid-AND, like every pqam signature),
//   2. that key set is one the verifier pinned as a time authority (an anchor's self-named keys
//      prove nothing on their own),
//   3. its own pq_level is at least min_pq_level: an anchor signed only classically can itself be
//      forged after Q-Day, which would let a forger backdate anything, and
//   4. `of` is the evidence hash of the object being dated (signatures and acceptance included, so
//      the anchor dates the signatures, not only the body).
// An RFC 3161 token or a PQ chain's inclusion proof can play the same role; this is the reference
// form, with the same four conditions.
import { kid, evidenceHashHex, hashHex, verifyAnchor } from "./objects.mjs";
import { MIN_EVIDENCE_LEVEL } from "./algs.mjs";

const keySet = (keys) => [...keys.map((k) => kid(k.alg, k.pub))].sort().join(",");

/**
 * @param obj         the signed object to date (mandate with accept, revoke, receipt, ...)
 * @param anchors     candidate anchor objects (any order; irrelevant or bad ones are skipped)
 * @param opts        { authorities: [[{alg,pub}, ...], ...]  pinned time-authority key sets,
 *                      min_pq_level?: number (default MIN_EVIDENCE_LEVEL) }
 * @returns { ok: true, time: { at, source: "anchor" }, anchor: <anchor hash>, considered: [...] }
 *       |  { ok: false, code: "NoAnchor", why, considered: [...] }
 *   `considered` lists every anchor and why it was used or skipped, for the record.
 */
export function dateOf(obj, anchors, { authorities = [], min_pq_level = MIN_EVIDENCE_LEVEL } = {}) {
  const target = evidenceHashHex(obj);
  const pinned = new Set(authorities.map(keySet));
  const considered = [];
  let best = null;
  for (const a of anchors ?? []) {
    const v = verifyAnchor(a);
    const id = v.code === "Malformed" ? null : hashHex(a);
    const skip = (why) => considered.push({ anchor: id, used: false, why });
    if (!v.ok) { skip(`${v.code}: ${v.why}`); continue; }
    if (a.of !== target) { skip("anchors another object"); continue; }
    if (!pinned.has(keySet(a.authority.keys))) { skip(`authority ${a.authority.id} is not a pinned time authority`); continue; }
    if (v.pq_level < min_pq_level) { skip(`anchor signed at pq_level ${v.pq_level}, below ${min_pq_level}: it could itself be forged and backdated`); continue; }
    considered.push({ anchor: id, used: true, at: a.at });
    if (!best || a.at < best.at) best = { at: a.at, anchor: id };
  }
  if (!best) return { ok: false, code: "NoAnchor", why: "no valid anchor from a pinned PQ time authority covers this object's evidence hash", considered };
  return { ok: true, time: { at: best.at, source: "anchor" }, anchor: best.anchor, considered };
}
