
import sys, os, warnings
warnings.filterwarnings("ignore")
sys.path.insert(0, ".")
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from ca.ca import generate_root_ca, issue_agent_certificate, verify_agent_certificate
ca = generate_root_ca(site_id="bench-site")
cert = issue_agent_certificate(ca, agent_id="f", role="predictive-maintenance-agent")
pem = cert.cert_pem
o = x509.load_pem_x509_certificate(pem)
oid = verify_agent_certificate(ca, pem)
rows = []
for j in range(len(pem)):
    for bit in range(8):
        b = bytearray(pem); b[j] ^= 1 << bit
        try: vid = verify_agent_certificate(ca, bytes(b))
        except Exception: continue
        c = x509.load_pem_x509_certificate(bytes(b))
        rows.append(dict(pos=j, tbs_same=c.tbs_certificate_bytes == o.tbs_certificate_bytes, sig_same=c.signature == o.signature,
                         identity_same=(vid.agent_id, vid.role, vid.not_valid_after) == (oid.agent_id, oid.role, oid.not_valid_after),
                         der_same=c.public_bytes(Encoding.DER) == o.public_bytes(Encoding.DER)))
print("accepted", len(rows))
print("tbs_same", sum(r["tbs_same"] for r in rows), "sig_same", sum(r["sig_same"] for r in rows), "identity_same", sum(r["identity_same"] for r in rows))
print("accepted AND identity/tbs/signature all unchanged:", sum(1 for r in rows if r["tbs_same"] and r["sig_same"] and r["identity_same"]))
bad = [r for r in rows if not (r["tbs_same"] and r["identity_same"])]
print("accepted with CHANGED tbs or identity (would be a forgery):", len(bad), bad[:3])
nd = [r for r in rows if not r["der_same"]]
print("der differs but tbs+identity same:", sum(1 for r in nd if r["tbs_same"] and r["identity_same"]), "| positions", sorted({r["pos"] for r in nd})[:20], "| pem len", len(pem))
