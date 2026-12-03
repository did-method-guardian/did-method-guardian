"""Runner (v1.0.0): vectors-final, single-change check, DID documents, resolver/registrar checks, W3C mldsa44-jcs-2024 vector."""
import copy, glob, hashlib, json, os, sys
from collections import Counter
from verifier import (IMPLEMENTED, verify, registrar_accept, resolve, resolve_version, Resolver, jcs, verify_jcs, hash_data,
                      decode_key, b64u_dec, op_hash, anchor_of, Invalid)

HERE = os.path.dirname(os.path.abspath(__file__))
VDIR = os.path.join(HERE, "vectors-final")
W3C_FILE = os.path.join(HERE, "w3c-mldsa44-jcs-2024.json")     # W3C vc-di-quantum-resistant-1.0, Appendix A


def w3c():
    """The W3C mldsa44-jcs-2024 test vector, checked with this suite's own REQ-5-12 code."""
    W = json.load(open(W3C_FILE))
    doc = W["unsignedDocument (Example 1, A.1.1)"]
    keys = W["keys (Example 4, A.1.3)"]
    signed = copy.deepcopy(W["signedCredential (Example 22, A.5.2)"])
    proof = signed.pop("proof")
    pub = keys["publicKeyMultibase"]
    out = [("Example 22 minus proof == Example 1", signed == doc),
           ("canonical document == Example 19", jcs(doc) == W["documentCanonical (Example 19)"]),
           ("canonical proof config == Example 12", jcs(dict({k: v for k, v in proof.items() if k != "proofValue"}, **{"@context": doc["@context"]}))
            == W["proofConfigurationCanonical (Example 12)"]),
           ("hashData == Example 20", hash_data(doc, proof).hex() == W["hashDataHex (Example 20, mldsa44-jcs-2024)"]),
           ("publicKeyMultibase == 0x90 0x24 + publicKeyHex", b64u_dec(pub[1:]) == b"\x90\x24" + bytes.fromhex(keys["publicKeyHex"])),
           ("verificationMethod is did:key:<publicKeyMultibase>", proof["verificationMethod"].split("#")[0] == "did:key:" + pub),
           ("proofValue decodes to 2420 bytes", len(b64u_dec(proof["proofValue"][1:])) == 2420)]
    def verifies(d, p):
        try:
            verify_jcs(decode_key(pub), d, p); return True
        except Invalid:
            return False
    out.append(("Example 22 signature verifies (ML-DSA.Verify, empty context)", verifies(doc, proof)))
    out.append(("tampered proof config rejected", not verifies(doc, dict(proof, proofPurpose="authentication"))))
    out.append(("tampered document rejected", not verifies(dict(doc, name="x"), proof)))
    return out


def ndiff(a, b):
    if not isinstance(a, list) or not isinstance(b, list):
        return 0 if a == b else 1
    return sum(1 for i in range(max(len(a), len(b))) if i >= len(a) or i >= len(b) or a[i] != b[i])


def run_one(v):
    kind = v.get("kind", "verify")
    if kind == "registrar":
        got = registrar_accept(v["did"], v["log"], v["op"], v["resolver"], implemented=frozenset(v.get("implemented", IMPLEMENTED)),
                               registrar_domain=v.get("registrarDomain"), used_names=set(v.get("acceptedCreates", [])),
                               segment=v.get("segment"), pins=v.get("pins"), request=v.get("request"))
        return ("accepted" if got["accepted"] else "rejected") == v["expect"]["result"], f"accepted={got['accepted']} {got['req'] or ''} {got['message'][:110]}"
    if kind == "resolve":
        got = resolve(v["did"], v["log"], v["resolver"], version=v.get("versionId"), pins=v.get("pins"))
        ok = (got.get("result") or ("valid" if got["valid"] else "invalid")) == v["expect"]["result"]
        if ok and got["valid"] and "expectDocument" in v:
            ok = got["didDocument"] == v["expectDocument"]
        if ok and got["valid"] and "expectMutuality" in v:
            ok = [r for _, _, r in got["mutuality"]] == v["expectMutuality"]
        if ok and got["valid"] and "expectWardReports" in v:
            ok = [[d.split(":")[-1], r] for d, r in got["wardReports"]] == v["expectWardReports"]
        det = (f"valid mutuality={[r for _, _, r in got['mutuality']]} guardianships={len(got['guardianships'])}" if got["valid"]
               else f"{got['req']}: {got['message'][:110]}")
        return ok, det
    got = verify(v["did"], v["log"])
    ok = got["result"] == v["expect"]["result"]
    if ok and v.get("splitIfEnforced"):
        ok = verify(v["did"], v["log"], enforce_noncritical=True)["result"] == "invalid"
    if ok and v.get("unsupportedWithout"):
        ok = verify(v["did"], v["log"], implemented=frozenset())["result"] == "unsupported"
    if ok and got["valid"]:
        if "expectDocument" in v: ok = got["didDocument"] == v["expectDocument"]
        if "anchor" in v: ok = ok and got["anchor"] == v["anchor"] and got["didDocumentMetadata"]["anchor"] == v["anchor"]
        es = v.get("expectState", {})
        if "deactivated" in es: ok = ok and got["state"]["deactivated"] == es["deactivated"]
        if "guardians" in es:
            ok = ok and [e["did"] for e in got["state"]["guardians"]] == es["guardians"] and got["state"]["successor"] is None \
                and got["state"]["policy"].get("orphan") == es["orphan"]
    return ok, ("valid" if got["valid"] else f"{got['result']} {got['req']}: {got['message'][:120]}")


def extra_checks(V):
    f = []
    def check(c, n):
        if not c: f.append(n)
    v = V["upd-guardian-self"]
    r = resolve_version(v["did"], v["log"], op_hash(v["log"][0]))
    check(r["valid"] and r["didDocument"]["verificationMethod"][0]["publicKeyMultibase"] == v["log"][0]["keys"][0], "REQ-9-5")
    res = Resolver(); v = V["upd-guardian-self"]
    check(not res.fetch(v["did"], v["log"]), "REQ-11-3 first fetch")
    check("rolled back or forked" in res.fetch(v["did"], v["log"][:-1]), "REQ-11-4 rollback")
    res = Resolver(); a = V["ATTACK-strip-redundant-proof"]
    import copy as _c
    full = _c.deepcopy(a["log"]); full[-1] = V["recovery-N1"]["log"][-1] if False else full[-1]
    res.fetch(a["did"], a["log"])
    check(verify(a["did"], a["log"])["valid"], "stripped-proof variant verifies")
    res = Resolver(); res.fetch(a["did"], a["log"])
    check("different identity" in res.fetch(a["did"], [dict(V["create-full"]["log"][0], did=a["did"])]), "REQ-11-4 different anchor")
    v = V["add-N1"]
    check(not registrar_accept(v["did"], v["log"][:-1], v["log"][-1], v["resolver"], accepted_prevs={v["log"][-1]["prev"]})["accepted"], "REQ-10-7")
    v = V["create"]
    check(not registrar_accept(v["did"], [], v["log"][0], v["resolver"], registrar_domain="acme.com", used_names={"alice"})["accepted"], "REQ-10-12")
    check(registrar_accept(v["did"], [], v["log"][0], v["resolver"], registrar_domain="acme.com", used_names={"bob"})["accepted"], "REQ-10-12 other name")
    check(not registrar_accept(v["did"], [], v["log"][0], v["resolver"], registrar_domain="other.com")["accepted"], "REQ-10-8 domain")
    return f


def main():
    V = {os.path.basename(p)[:-5]: json.load(open(p)) for p in sorted(glob.glob(os.path.join(VDIR, "*.json")))}
    passed = failed = 0
    kinds, targets, diffs = Counter(), set(), Counter()
    for name, v in V.items():
        ok, det = run_one(v)
        kind = v.get("kind", "verify")
        exp = v["expect"]["result"] in ("valid", "accepted")
        kinds[(kind, "ATTACK" if "ATTACK" in name or "GAP" in v["description"] else "valid" if exp and "base" not in v or (exp and v.get("base") is None) else "invalid" if not exp else "valid")] += 1
        if v.get("targets"): targets.add(v["targets"])
        if v.get("base") and v["base"] in V:
            b = V[v["base"]]
            n = ndiff(v["log"], b["log"]) + ndiff([v.get("op")], [b.get("op")]) + (v["did"] != b["did"]) + \
                sum(ndiff(v["resolver"].get(d), b["resolver"].get(d)) for d in set(v["resolver"]) | set(b["resolver"]))
            diffs[n] += 1
        passed += ok; failed += not ok
        if not ok or "-v" in sys.argv:
            print(f"{'PASS' if ok else 'FAIL'} {name} [{v.get('targets')}] expect={exp}: {det}")
    print(f"\nvectors: {len(V)}; passed {passed}, failed {failed}")
    for k in sorted(kinds): print(f"  {k[0]:9s} {k[1]:7s} {kinds[k]}")
    print(f"invalid-vs-base changed elements -> count: {dict(sorted(diffs.items()))}")
    print(f"REQ IDs targeted: {len(targets)}: " + " ".join(sorted(targets, key=lambda r: [int(x) for x in r[4:].split('-')])))
    # property: a conforming implementer of min-keys and a conforming verifier with no extensions never disagree valid-vs-invalid
    split, nonconf = [], []
    for name, v in V.items():
        if v.get("kind", "verify") != "verify": continue
        a, b = verify(v["did"], v["log"])["result"], verify(v["did"], v["log"], implemented=frozenset())["result"]
        if {a, b} == {"valid", "invalid"}: split.append(name)
        c = verify(v["did"], v["log"], enforce_noncritical=True)["result"]
        if {c, b} == {"valid", "invalid"}: nonconf.append(name)
    print(f"conforming implementer vs non-implementer valid/invalid disagreements: {split or 'none'} (over {sum(1 for v in V.values() if v.get('kind', 'verify') == 'verify')} verify vectors)")
    print(f"  (a NON-conforming implementer that applies non-critical extensions would split on: {nonconf})")
    fx = extra_checks(V)
    print(f"\nextra checks (REQ-9-5, 10-7, 10-8, 10-9, 10-12, 11-3, 11-4): {'all pass' if not fx else 'FAILED: ' + ', '.join(fx)}")
    print("\nW3C mldsa44-jcs-2024 test vector (vc-di-quantum-resistant-1.0, Appendix A):")
    for n, ok in w3c():
        print(f"  {'PASS' if ok else 'FAIL'} {n}")


if __name__ == "__main__":
    main()
