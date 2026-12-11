"""Quantitative evaluation for the control-plane-optional authorization middleware.

Runs on the target edge device (Jetson Orin Nano) against a real Mosquitto broker, using the
real, unmodified vendored mqtt MCP server. Writes results to eval/results_authz.json.

Measurements:
  E1  end-to-end per-call latency, with vs without the middleware (in-process MCP client)
  E2  cost breakdown of one authorization decision (cert verify, policy decision, audit append)
  E3  scaling: decision latency vs policy size; audit verify time vs log length
  E4  concurrency: throughput and tail latency vs number of concurrent agents
  E5  security trials: audit tamper detection (by tamper type), policy tamper, certificate forgery,
      certificate expiry boundary
"""
import asyncio, base64, copy, datetime, json, os, random, statistics as st, sys, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("MQTT_HOST", "127.0.0.1")
os.environ.setdefault("MQTT_PORT", "1883")

import yaml
from fastmcp import Client
from ca.ca import (generate_root_ca, issue_agent_certificate, verify_agent_certificate, CertificateError)
from policy_engine.audit_log import AuditLog, verify_chain
from policy_engine.policy import load_policy, authorize
from policy_engine.policy_signing import sign_policy_file, load_and_verify_policy, PolicySignatureError

POLICY = ROOT / "examples" / "policy.example.yaml"
OUT = ROOT / "eval" / "results_authz.json"
R = {}
random.seed(7)


def pct(xs, p):
    xs = sorted(xs); k = (len(xs) - 1) * p / 100; f = int(k); c = min(f + 1, len(xs) - 1)
    return xs[f] + (xs[c] - xs[f]) * (k - f)


def summ(xs_ms):
    return dict(n=len(xs_ms), mean=round(st.mean(xs_ms), 4), p50=round(pct(xs_ms, 50), 4),
                p95=round(pct(xs_ms, 95), 4), p99=round(pct(xs_ms, 99), 4), max=round(max(xs_ms), 4))


def meta(cert_pem): return {"agent_cert_b64": base64.b64encode(cert_pem).decode("ascii")}


async def e1_e2():
    import retrofit.mqtt_retrofit as mr
    ca = generate_root_ca(site_id="bench-site")
    pol = load_policy(POLICY)
    tmp = Path(tempfile.mkdtemp())
    log = AuditLog.open(tmp / "audit.jsonl")
    cert = issue_agent_certificate(ca, agent_id="pm-bench", role="predictive-maintenance-agent")
    m = meta(cert.cert_pem)
    N, WARM = 1500, 100

    # baseline: the real server, no middleware
    base_mcp = mr.mqtt_server.mcp
    ex = getattr(base_mcp, "_mcp_local_authz_middleware", None)
    if ex is not None and ex in base_mcp.middleware: base_mcp.middleware.remove(ex)
    base = []
    async with Client(base_mcp) as c:
        for i in range(N + WARM):
            t = time.perf_counter(); await c.call_tool("get_connection_status", {}); d = time.perf_counter() - t
            if i >= WARM: base.append(d * 1e3)
    # with middleware
    amcp = mr.build_authorized_mqtt_server(ca=ca, policy=pol, audit_log=log)
    auth = []
    async with Client(amcp) as c:
        for i in range(N + WARM):
            t = time.perf_counter(); await c.call_tool("get_connection_status", {}, meta=m); d = time.perf_counter() - t
            if i >= WARM: auth.append(d * 1e3)
    # denied path
    den = []
    async with Client(amcp) as c:
        for i in range(500):
            t = time.perf_counter()
            try: await c.call_tool("publish_message", {"topic": "x/y", "payload": "z"}, meta=m)
            except Exception: pass
            den.append((time.perf_counter() - t) * 1e3)
    R["E1_end_to_end_ms"] = dict(no_middleware=summ(base), with_middleware_allowed=summ(auth), with_middleware_denied=summ(den),
                                 added_mean_ms=round(st.mean(auth) - st.mean(base), 4),
                                 added_p50_ms=round(pct(auth, 50) - pct(base, 50), 4),
                                 added_p99_ms=round(pct(auth, 99) - pct(base, 99), 4))

    # E2 component breakdown (pure functions, no MCP transport)
    M = 3000
    cs, ds, as_ = [], [], []
    ident = verify_agent_certificate(ca, cert.cert_pem)
    for _ in range(M):
        t = time.perf_counter(); verify_agent_certificate(ca, cert.cert_pem); cs.append((time.perf_counter() - t) * 1e3)
        t = time.perf_counter(); authorize(pol, role=ident.role, tool="get_connection_status", arguments={}); ds.append((time.perf_counter() - t) * 1e3)
    log2 = AuditLog.open(tmp / "audit2.jsonl")
    for _ in range(M):
        t = time.perf_counter()
        log2.append(agent_id="a", role="r", tool="get_connection_status", decision="ALLOW", matched_rule_index=0,
                    reason="bench", policy_hash="0" * 64, arguments_summary={})
        as_.append((time.perf_counter() - t) * 1e3)
    R["E2_components_ms"] = dict(certificate_verification=summ(cs), policy_decision=summ(ds), audit_append=summ(as_))
    # issuance and signing (commissioning-time, one-off)
    iss, sg, vf = [], [], []
    for _ in range(200):
        t = time.perf_counter(); issue_agent_certificate(ca, agent_id="x", role="predictive-maintenance-agent"); iss.append((time.perf_counter() - t) * 1e3)
    pp = tmp / "policy.yaml"; pp.write_text(POLICY.read_text())
    for _ in range(200):
        t = time.perf_counter(); sign_policy_file(ca, pp); sg.append((time.perf_counter() - t) * 1e3)
        t = time.perf_counter(); load_and_verify_policy(ca, pp); vf.append((time.perf_counter() - t) * 1e3)
    R["E2_commissioning_ms"] = dict(issue_agent_certificate=summ(iss), sign_policy=summ(sg), verify_and_load_policy=summ(vf))
    return ca, pol, tmp


def e3(ca, pol, tmp):
    base = yaml.safe_load(POLICY.read_text())
    role = "predictive-maintenance-agent"
    rows = []
    for n in (10, 100, 1000, 5000):
        d = copy.deepcopy(base)
        extra = [dict(tools=[f"unused_tool_{i}"], effect="ALLOW") for i in range(n)]
        d["roles"][role]["rules"] = extra + d["roles"][role]["rules"]   # worst case: the real rule is last
        p = tmp / f"p{n}.yaml"; p.write_text(yaml.safe_dump(d))
        pl = load_policy(p)
        xs = []
        for _ in range(400):
            t = time.perf_counter(); authorize(pl, role=role, tool="get_connection_status", arguments={}); xs.append((time.perf_counter() - t) * 1e3)
        rows.append(dict(rules_before_match=n, **summ(xs)))
    R["E3_decision_vs_policy_size"] = rows
    rows = []
    for n in (100, 1000, 10000, 50000):
        lp = tmp / f"log{n}.jsonl"; lg = AuditLog.open(lp)
        for i in range(n):
            lg.append(agent_id="a", role="r", tool="t", decision="ALLOW", matched_rule_index=0, reason="b", policy_hash="0" * 64, arguments_summary={})
        t = time.perf_counter(); res = verify_chain(lp); dt = (time.perf_counter() - t) * 1e3
        rows.append(dict(entries=n, verify_ms=round(dt, 1), ok=bool(getattr(res, "ok", getattr(res, "valid", None))), file_bytes=lp.stat().st_size))
    R["E3_audit_verify_vs_length"] = rows


async def e4(ca, pol, tmp):
    import retrofit.mqtt_retrofit as mr
    rows = []
    for conc in (1, 4, 16, 32):
        log = AuditLog.open(tmp / f"c{conc}.jsonl")
        amcp = mr.build_authorized_mqtt_server(ca=ca, policy=pol, audit_log=log)
        certs = [issue_agent_certificate(ca, agent_id=f"a{i}", role="predictive-maintenance-agent") for i in range(conc)]
        per = max(1, 1200 // conc); lat = []

        async def worker(i):
            async with Client(amcp) as c:
                m = meta(certs[i].cert_pem)
                for _ in range(per):
                    t = time.perf_counter(); await c.call_tool("get_connection_status", {}, meta=m); lat.append((time.perf_counter() - t) * 1e3)
        t0 = time.perf_counter(); await asyncio.gather(*[worker(i) for i in range(conc)]); wall = time.perf_counter() - t0
        res = verify_chain(tmp / f"c{conc}.jsonl")
        rows.append(dict(concurrent_agents=conc, calls=len(lat), throughput_per_s=round(len(lat) / wall, 1),
                         chain_intact=bool(getattr(res, "ok", getattr(res, "valid", None))), **summ(lat)))
    R["E4_concurrency"] = rows


async def e5(ca, pol, tmp):
    import retrofit.mqtt_retrofit as mr
    # --- audit tamper detection by type
    def build(n=60):
        p = tmp / f"t{random.random()}.jsonl"; lg = AuditLog.open(p)
        for i in range(n):
            lg.append(agent_id=f"a{i%3}", role="r", tool=f"tool{i}", decision="ALLOW" if i % 2 else "DENY", matched_rule_index=i % 4,
                      reason="x", policy_hash="0" * 64, arguments_summary={"i": i})
        return p
    ok_flag = lambda r: bool(getattr(r, "ok", getattr(r, "valid", None)))
    kinds = {"modify_field": 0, "delete_middle": 0, "reorder_adjacent": 0, "insert_forged_entry": 0,
             "truncate_tail": 0, "replace_whole_log_with_consistent_recomputed_chain": 0}
    T = 100
    for _ in range(T):
        for k in kinds:
            p = build(); L = p.read_text().splitlines(); i = random.randrange(1, len(L) - 2)
            if k == "modify_field":
                e = json.loads(L[i]); e["decision"] = "ALLOW" if e["decision"] == "DENY" else "DENY"; L[i] = json.dumps(e)
            elif k == "delete_middle": del L[i]
            elif k == "reorder_adjacent": L[i], L[i + 1] = L[i + 1], L[i]
            elif k == "insert_forged_entry":
                e = json.loads(L[i]); e["tool"] = "forged"; L.insert(i, json.dumps(e))
            elif k == "truncate_tail": L = L[:-random.randint(1, 5)]
            elif k == "replace_whole_log_with_consistent_recomputed_chain":
                lg = AuditLog.open(tmp / f"r{random.random()}.jsonl")
                for e in L:
                    d = json.loads(e); lg.append(agent_id=d["agent_id"], role=d["role"], tool=d["tool"], decision="ALLOW", matched_rule_index=d["matched_rule_index"],
                                                 reason=d["reason"], policy_hash=d["policy_hash"], arguments_summary={})
                p = lg.log_path
                kinds[k] += 0 if ok_flag(verify_chain(p)) else 1
                continue
            p.write_text("\n".join(L) + "\n")
            kinds[k] += 0 if ok_flag(verify_chain(p)) else 1
    R["E5_audit_tamper_detection"] = {k: f"{v}/{T}" for k, v in kinds.items()}

    # --- policy tamper: random single-byte flips in a signed policy
    pp = tmp / "sp.yaml"; pp.write_text(POLICY.read_text()); sign_policy_file(ca, pp)
    raw = pp.read_bytes(); rejected = 0; N = 300
    for _ in range(N):
        b = bytearray(raw); j = random.randrange(len(b)); b[j] ^= 1 << random.randrange(8)
        q = tmp / "mut.yaml"; q.write_bytes(bytes(b))
        sig = pp.with_suffix(pp.suffix + ".sig") if False else None
        # copy the signature next to the mutated file using the module's own naming rule
        from policy_engine.policy_signing import signature_path_for
        signature_path_for(q).write_bytes(signature_path_for(pp).read_bytes())
        try: load_and_verify_policy(ca, q)
        except Exception: rejected += 1
    # wrong signer
    other = generate_root_ca(site_id="other")
    try: load_and_verify_policy(other, pp); wrong = "ACCEPTED"
    except Exception: wrong = "rejected"
    R["E5_policy_tamper"] = dict(single_bit_flip_rejected=f"{rejected}/{N}", signed_by_other_root_ca=wrong)

    # --- certificate mutation: EXHAUSTIVE single-bit flips of one certificate, classified by outcome.
    # (An earlier version counted any exception as "rejected", which hid library exceptions that
    # bypassed the identity-failure audit path.)
    import collections, warnings
    warnings.filterwarnings("ignore")
    from cryptography import x509
    cert = issue_agent_certificate(ca, agent_id="f", role="predictive-maintenance-agent")
    orig = x509.load_pem_x509_certificate(cert.cert_pem)
    kinds = collections.Counter(); acc_changed = 0
    for j in range(len(cert.cert_pem)):
        for bit in range(8):
            bb = bytearray(cert.cert_pem); bb[j] ^= 1 << bit
            try:
                vid = verify_agent_certificate(ca, bytes(bb)); kinds["accepted"] += 1
                c2 = x509.load_pem_x509_certificate(bytes(bb))
                if c2.tbs_certificate_bytes != orig.tbs_certificate_bytes or c2.signature != orig.signature: acc_changed += 1
            except CertificateError: kinds["CertificateError"] += 1
            except Exception as e: kinds["OTHER_" + type(e).__name__] += 1
    foreign = issue_agent_certificate(other, agent_id="f", role="emergency-response-agent")
    try: verify_agent_certificate(ca, foreign.cert_pem); fr = "ACCEPTED"
    except Exception: fr = "rejected"
    R["E5_certificate"] = dict(exhaustive_single_bit_flips=dict(kinds), total=sum(kinds.values()), accepted_with_changed_signed_content_or_signature=acc_changed, cert_from_other_root_ca=fr)

    # --- expiry boundary through the full MCP path
    short = issue_agent_certificate(ca, agent_id="s", role="predictive-maintenance-agent", validity=datetime.timedelta(seconds=3))
    amcp = mr.build_authorized_mqtt_server(ca=ca, policy=pol, audit_log=AuditLog.open(tmp / "exp.jsonl"))
    res = {}
    async with Client(amcp) as c:
        for label, wait in (("t+0.5s", 0.5), ("t+4s", 3.5)):
            await asyncio.sleep(wait)
            try: await c.call_tool("get_connection_status", {}, meta=meta(short.cert_pem)); res[label] = "allowed"
            except Exception: res[label] = "denied"
    R["E5_expiry_boundary_3s_cert"] = res


async def main():
    ca, pol, tmp = await e1_e2()
    e3(ca, pol, tmp)
    await e4(ca, pol, tmp)
    await e5(ca, pol, tmp)
    R["env"] = dict(python=sys.version.split()[0], host=os.uname().machine, time=datetime.datetime.now(datetime.timezone.utc).isoformat())
    OUT.write_text(json.dumps(R, indent=1))
    print(json.dumps(R, indent=1))


asyncio.run(main())
