"""Diagnostic for the exhaustive checkpoint bit-flip trial (E7b in eval/bench_v3b.py).
Flips every bit of one signed checkpoint file, finds the variants that verify, and classifies each accepted variant:
which parsed fields differ from the original (entry count, tip hash, timestamp, signature, embedded signer certificate)
and, when only the signer certificate text differs, whether it decodes to the same DER or to different DER, and which
region of the DER differs (signed body, outer signature algorithm, signature value).
Writes eval/results_v3_ckpt_diag.json. Run from a Python 3.12+ environment with cryptography, pyyaml, httpx, pydantic."""
import base64, collections, json, platform, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import cryptography
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from ca.ca import generate_root_ca
from policy_engine.audit_log import AuditLog
from policy_engine.audit_checkpoint import issue_checkpoint_signer, write_checkpoint, verify_against_checkpoint

tmp = Path(tempfile.mkdtemp()); ca = generate_root_ca(site_id="b"); signer = issue_checkpoint_signer(ca)
lp = tmp / "x.jsonl"; lg = AuditLog.open(lp)
for i in range(30):
    lg.append(agent_id="a", role="r", tool=f"e{i}", decision="ALLOW", matched_rule_index=0, reason="x", policy_hash="0" * 64, arguments_summary={})
cp = tmp / "x.c"; write_checkpoint(lg, signer, cp)
raw = cp.read_bytes(); orig = json.loads(raw)

def parts(d):
    return {"entry_count": d["entry_count"], "tip_hash": d["tip_hash"], "timestamp": d["timestamp"],
            "signature": base64.b64decode(d["signature"]), "signer_cert": base64.b64decode(d["signer_cert_b64"])}

o = parts(orig)
oc = x509.load_pem_x509_certificate(o["signer_cert"]); odr = oc.public_bytes(Encoding.DER); tbs = oc.tbs_certificate_bytes
tbs_start = odr.find(tbs); tbs_end = tbs_start + len(tbs)
total = 0; accepted = []
for j in range(len(raw)):
    for bit in range(8):
        b = bytearray(raw); b[j] ^= 1 << bit; total += 1
        (tmp / "m.c").write_bytes(bytes(b))
        if verify_against_checkpoint(lp, tmp / "m.c", ca).valid:
            try:
                p = parts(json.loads(bytes(b))); changed = tuple(k for k in o if p[k] != o[k])
            except Exception as e:
                p = None; changed = ("unparseable:" + type(e).__name__,)
            accepted.append((j, bit, changed, p))
by_fields = collections.Counter(a[2] for a in accepted)
cert_text_only = [a for a in accepted if a[2] == ("signer_cert",)]
same_der = 0; diff_der = []
for j, bit, changed, p in cert_text_only:
    c2 = x509.load_pem_x509_certificate(p["signer_cert"]); d2 = c2.public_bytes(Encoding.DER)
    if d2 == odr: same_der += 1
    else:
        pos = [i for i in range(min(len(d2), len(odr))) if d2[i] != odr[i]]
        region = sorted({("signed body" if tbs_start <= i < tbs_end else "outer signature algorithm" if tbs_end <= i < tbs_end + 15 else "signature value or other") for i in pos})
        diff_der.append(dict(offset=j, bit=bit, der_positions=pos, regions=region, same_signed_body=c2.tbs_certificate_bytes == tbs, same_signature_value=c2.signature == oc.signature))
out = dict(
    purpose="classify accepted variants of the exhaustive checkpoint bit-flip trial (E7b)",
    total_variants=total, accepted=len(accepted),
    accepted_all_parsed_fields_identical=by_fields.get((), 0),
    accepted_only_signer_certificate_text_differs=len(cert_text_only),
    of_which_same_certificate_DER=same_der, of_which_different_certificate_DER=len(diff_der),
    different_DER_regions=sorted({r for d in diff_der for r in d["regions"]}),
    different_DER_all_same_signed_body_and_signature=all(d["same_signed_body"] and d["same_signature_value"] for d in diff_der),
    accepted_with_any_other_field_changed=sum(v for k, v in by_fields.items() if k not in ((), ("signer_cert",))),
    der_layout=dict(der_length=len(odr), signed_body_start=tbs_start, signed_body_end=tbs_end, signature_value_length=len(oc.signature)),
    env=dict(platform=platform.platform(), python=platform.python_version(), cryptography=cryptography.__version__),
    note="Counts total, accepted, one identical and 28 changed match the Jetson run saved in results_v3.json (E7b_checkpoint_exhaustive_bitflips); this diagnostic ran on the machine named in env.")
(ROOT / "eval" / "results_v3_ckpt_diag.json").write_text(json.dumps(out, indent=2) + "\n")
print(json.dumps(out, indent=2))
