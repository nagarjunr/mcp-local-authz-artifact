"""Follow-up checks for results_v3: unaligned checkpoint truncation, exhaustive checkpoint bit flips,
and an itemised list of OPA-vs-engine disagreements. Merges into eval/results_v3.json."""
import base64, json, os, random, subprocess, sys, tempfile, time
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import httpx, yaml
from ca.ca import generate_root_ca
from policy_engine.audit_log import AuditLog
from policy_engine.audit_checkpoint import issue_checkpoint_signer, write_checkpoint, verify_against_checkpoint
from policy_engine.policy import load_policy, authorize

OUT = ROOT / "eval" / "results_v3.json"; R = json.load(open(OUT)); random.seed(5)
tmp = Path(tempfile.mkdtemp()); ca = generate_root_ca(site_id="b"); signer = issue_checkpoint_signer(ca)

def entries(lg, n, tag="e"):
    for i in range(n): lg.append(agent_id="a", role="r", tool=f"{tag}{i}", decision="ALLOW", matched_rule_index=0, reason="x", policy_hash="0"*64, arguments_summary={})

# 1. unaligned: 55 entries, checkpoint every 10 -> last checkpoint at 50, five entries unprotected
res = {}
for k in (1, 3, 5, 6, 8, 12):
    det = 0
    for _ in range(100):
        lp = tmp / f"u{random.random()}.jsonl"; cp = lp.with_suffix(".c"); lg = AuditLog.open(lp)
        for i in range(55):
            entries(lg, 1, f"x{i}_")
            if (i + 1) % 10 == 0: write_checkpoint(lg, signer, cp)
        L = lp.read_text().splitlines(); lp.write_text("\n".join(L[:-k]) + "\n")
        det += 0 if verify_against_checkpoint(lp, cp, ca).valid else 1
    res[f"truncate_last_{k}"] = f"{det}/100"
R["E7b_unaligned_truncation_55_entries_checkpoint_every_10"] = res

# 2. exhaustive single-bit flips of one checkpoint file
lp = tmp / "x.jsonl"; lg = AuditLog.open(lp); entries(lg, 30); cp = tmp / "x.c"; write_checkpoint(lg, signer, cp)
raw = cp.read_bytes(); orig = json.loads(raw)
def fields(d): return (d["entry_count"], d["tip_hash"], d["timestamp"], base64.b64decode(d["signature"]), base64.b64decode(d["signer_cert_b64"]))
acc = []; total = 0
for j in range(len(raw)):
    for bit in range(8):
        b = bytearray(raw); b[j] ^= 1 << bit; total += 1
        (tmp / "m.c").write_bytes(bytes(b))
        if verify_against_checkpoint(lp, tmp / "m.c", ca).valid:
            try: same = fields(json.loads(bytes(b))) == fields(orig)
            except Exception: same = None
            acc.append((j, same))
R["E7b_checkpoint_exhaustive_bitflips"] = dict(total=total, accepted=len(acc), accepted_with_all_signed_fields_identical=sum(1 for a in acc if a[1] is True), accepted_with_changed_fields=sum(1 for a in acc if a[1] is False))

# 3. OPA disagreements
pol = yaml.safe_load((ROOT / "examples" / "policy.example.yaml").read_text())
d = tmp / "o"; d.mkdir(); (d / "data.json").write_text(json.dumps({"roles": pol["roles"]}))
(d / "authz.rego").write_text('package authz\nimport rego.v1\ndefault allow := false\nmatching contains i if {\n  some i, rule in data.roles[input.role].rules\n  some t in rule.tools\n  glob.match(t, [], input.tool)\n}\nfirst := min(matching)\nallow if { data.roles[input.role].rules[first].effect == "ALLOW" }\n')
p = subprocess.Popen([os.path.expanduser("~/opa/opa"), "run", "--server", "--addr", "127.0.0.1:8182", str(d / "authz.rego"), str(d / "data.json")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    cl = httpx.Client(base_url="http://127.0.0.1:8182", timeout=10)
    for _ in range(60):
        try:
            if cl.get("/health").status_code == 200: break
        except Exception: time.sleep(0.25)
    local = load_policy(ROOT / "examples" / "policy.example.yaml"); tools = sorted({t for r in pol["roles"].values() for rl in r["rules"] for t in rl["tools"] if "*" not in t})
    dis = []
    for role, rd in pol["roles"].items():
        for tool in tools:
            a = cl.post("/v1/data/authz/allow", json={"input": {"role": role, "tool": tool}}).json().get("result", False)
            lr = authorize(local, role=role, tool=tool, arguments={})
            b = lr.decision.value == "ALLOW"
            if a != b:
                idx = lr.matched_rule_index
                conds = [r.get("conditions") for r in rd["rules"] if tool in r["tools"] and r.get("conditions")]
                dis.append(dict(role=role, tool=tool, opa="ALLOW" if a else "DENY", engine=lr.decision.value, rule_has_conditions=bool(conds), reason=lr.reason[:90]))
    R["E8b_opa_disagreements"] = dis
finally:
    p.terminate()
OUT.write_text(json.dumps(R, indent=1))
print(json.dumps({k: R[k] for k in ("E7b_unaligned_truncation_55_entries_checkpoint_every_10", "E7b_checkpoint_exhaustive_bitflips", "E8b_opa_disagreements")}, indent=1))
