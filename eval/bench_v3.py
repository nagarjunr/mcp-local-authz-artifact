"""Additional measurements for the revised paper (run on the Jetson Orin Nano).

E6  signed-checkpoint cost: per-call overhead on the real MQTT retrofit at several intervals
E7  tamper trials with checkpoints: truncation, rewrite, rollback, forged and edited checkpoints
E8  baseline: Open Policy Agent (OPA) as a local REST sidecar vs this project's in-process decision

Writes eval/results_v3.json.
"""
import asyncio, base64, copy, datetime, json, os, random, statistics as st, subprocess, sys, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("MQTT_HOST", "127.0.0.1"); os.environ.setdefault("MQTT_PORT", "1883")

import httpx, yaml
from fastmcp import Client
from ca.ca import generate_root_ca, issue_agent_certificate, verify_agent_certificate
from policy_engine.audit_log import AuditLog, verify_chain
from policy_engine.audit_checkpoint import issue_checkpoint_signer, write_checkpoint, verify_against_checkpoint
from policy_engine.policy import load_policy, authorize

POLICY = ROOT / "examples" / "policy.example.yaml"
OUT = ROOT / "eval" / "results_v3.json"
OPA = os.path.expanduser("~/opa/opa")
R = {}
random.seed(11)


def pct(xs, p):
    xs = sorted(xs); k = (len(xs) - 1) * p / 100; f = int(k); c = min(f + 1, len(xs) - 1)
    return xs[f] + (xs[c] - xs[f]) * (k - f)


def summ(xs):
    return dict(n=len(xs), mean=round(st.mean(xs), 4), p50=round(pct(xs, 50), 4), p95=round(pct(xs, 95), 4), p99=round(pct(xs, 99), 4))


def meta(pem): return {"agent_cert_b64": base64.b64encode(pem).decode("ascii")}


def entries(log, n, tag="t"):
    for i in range(n):
        log.append(agent_id=f"a{i%3}", role="r", tool=f"{tag}{i}", decision="ALLOW" if i % 2 else "DENY", matched_rule_index=i % 4,
                   reason="x", policy_hash="0" * 64, arguments_summary={"i": i})


async def e6():
    import retrofit.mqtt_retrofit as mr
    from policy_engine.middleware import LocalAuthorizationMiddleware
    ca = generate_root_ca(site_id="bench"); pol = load_policy(POLICY)
    signer = issue_checkpoint_signer(ca)
    cert = issue_agent_certificate(ca, agent_id="pm", role="predictive-maintenance-agent"); m = meta(cert.cert_pem)
    tmp = Path(tempfile.mkdtemp())
    rows = {}
    for label, every in (("no_checkpoint", None), ("every_100", 100), ("every_10", 10), ("every_1", 1)):
        log = AuditLog.open(tmp / f"{label}.jsonl")
        srv = mr.mqtt_server.mcp
        ex = getattr(srv, "_mcp_local_authz_middleware", None)
        if ex is not None and ex in srv.middleware: srv.middleware.remove(ex)
        mw = LocalAuthorizationMiddleware(ca=ca, policy=pol, audit_log=log,
                                          checkpoint_signer=signer if every else None,
                                          checkpoint_path=(tmp / f"{label}.ckpt") if every else None,
                                          checkpoint_every=every or 1)
        srv.add_middleware(mw); srv._mcp_local_authz_middleware = mw
        xs = []
        async with Client(srv) as c:
            for i in range(1100):
                t = time.perf_counter(); await c.call_tool("get_connection_status", {}, meta=m); d = (time.perf_counter() - t) * 1e3
                if i >= 100: xs.append(d)
        rows[label] = summ(xs)
        if every:
            r = verify_against_checkpoint(tmp / f"{label}.jsonl", tmp / f"{label}.ckpt", ca)
            rows[label]["checkpoint_verifies_after_run"] = r.valid
    R["E6_end_to_end_ms_by_checkpoint_interval"] = rows
    # pure cost of one checkpoint and of verification vs length
    log = AuditLog.open(tmp / "c.jsonl"); entries(log, 100)
    xs = []
    for _ in range(1000):
        t = time.perf_counter(); write_checkpoint(log, signer, tmp / "c.ckpt"); xs.append((time.perf_counter() - t) * 1e3)
    R["E6_write_checkpoint_ms"] = summ(xs)
    ver = []
    for n in (100, 1000, 10000):
        lg = AuditLog.open(tmp / f"v{n}.jsonl"); entries(lg, n); write_checkpoint(lg, signer, tmp / f"v{n}.ckpt")
        t = time.perf_counter(); r = verify_against_checkpoint(tmp / f"v{n}.jsonl", tmp / f"v{n}.ckpt", ca); dt = (time.perf_counter() - t) * 1e3
        ver.append(dict(entries=n, verify_ms=round(dt, 1), ok=r.valid))
    R["E6_verify_against_checkpoint"] = ver
    return ca, signer, tmp


def e7(ca, signer, tmp):
    T = 100
    res = {}
    # truncation of the last k entries, by checkpoint interval (60 entries total)
    for every in (1, 10, 50):
        for k in (1, 3, 5, 10):
            det = 0
            for _ in range(T):
                lp = tmp / f"t{random.random()}.jsonl"; cp = lp.with_suffix(".ckpt"); lg = AuditLog.open(lp)
                for i in range(60):
                    entries(lg, 1, tag=f"x{i}_")
                    if (i + 1) % every == 0: write_checkpoint(lg, signer, cp)
                L = lp.read_text().splitlines(); lp.write_text("\n".join(L[:-k]) + "\n")
                det += 0 if verify_against_checkpoint(lp, cp, ca).valid else 1
            res[f"truncate_last_{k}__checkpoint_every_{every}"] = f"{det}/{T}"
    # full rewrite with recomputed chain
    det = 0
    for _ in range(T):
        lp = tmp / f"w{random.random()}.jsonl"; cp = lp.with_suffix(".ckpt"); lg = AuditLog.open(lp); entries(lg, 40); write_checkpoint(lg, signer, cp)
        fg = AuditLog.open(tmp / f"f{random.random()}.jsonl")
        for ln in lp.read_text().splitlines():
            d = json.loads(ln); fg.append(agent_id=d["agent_id"], role=d["role"], tool=d["tool"], decision="ALLOW", matched_rule_index=d["matched_rule_index"],
                                          reason=d["reason"], policy_hash=d["policy_hash"], arguments_summary={})
        det += 0 if verify_against_checkpoint(fg.log_path, cp, ca).valid else 1
    res["rewrite_recomputed_chain"] = f"{det}/{T}"
    # rollback: restore an older signed checkpoint and truncate to match
    d_plain = d_trusted = 0
    for _ in range(T):
        lp = tmp / f"b{random.random()}.jsonl"; cp = lp.with_suffix(".ckpt"); lg = AuditLog.open(lp)
        entries(lg, 20); write_checkpoint(lg, signer, cp); old = cp.read_text()
        entries(lg, 20, tag="n"); write_checkpoint(lg, signer, cp)
        L = lp.read_text().splitlines(); lp.write_text("\n".join(L[:20]) + "\n"); cp.write_text(old)
        d_plain += 0 if verify_against_checkpoint(lp, cp, ca).valid else 1
        d_trusted += 0 if verify_against_checkpoint(lp, cp, ca, trusted_min_count=40).valid else 1
    res["rollback_without_trusted_copy"] = f"{d_plain}/{T}"; res["rollback_with_trusted_copy"] = f"{d_trusted}/{T}"
    # forged / edited checkpoints
    other = issue_checkpoint_signer(generate_root_ca(site_id="evil")); agent = issue_agent_certificate(ca, agent_id="r", role="predictive-maintenance-agent")
    lp = tmp / "fk.jsonl"; lg = AuditLog.open(lp); entries(lg, 30)
    for name, sg in (("checkpoint_signed_by_other_ca", other), ("checkpoint_signed_by_ordinary_agent_cert", agent)):
        write_checkpoint(lg, sg, tmp / "fk.ckpt"); res[name] = "rejected" if not verify_against_checkpoint(lp, tmp / "fk.ckpt", ca).valid else "ACCEPTED"
    write_checkpoint(lg, signer, tmp / "ok.ckpt"); raw = (tmp / "ok.ckpt").read_text(); rej = 0; N = 300
    for _ in range(N):
        b = bytearray(raw.encode()); j = random.randrange(len(b)); b[j] ^= 1 << random.randrange(8)
        (tmp / "mut.ckpt").write_bytes(bytes(b))
        rej += 0 if verify_against_checkpoint(lp, tmp / "mut.ckpt", ca).valid else 1
    res["checkpoint_single_bit_flip_rejected"] = f"{rej}/{N}"
    R["E7_checkpoint_trials"] = res


def e8(ca):
    # equivalent policy in Rego: first matching rule (by glob over tool names) decides; conditions are NOT modelled
    pol = yaml.safe_load(POLICY.read_text())
    tmp = Path(tempfile.mkdtemp()); (tmp / "data.json").write_text(json.dumps({"roles": pol["roles"]}))
    (tmp / "authz.rego").write_text('''package authz
import rego.v1
default allow := false
matching contains i if {
  some i, rule in data.roles[input.role].rules
  some t in rule.tools
  glob.match(t, [], input.tool)
}
first := min(matching)
allow if { data.roles[input.role].rules[first].effect == "ALLOW" }
''')
    proc = subprocess.Popen([OPA, "run", "--server", "--addr", "127.0.0.1:8181", str(tmp / "authz.rego"), str(tmp / "data.json")],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        cl = httpx.Client(base_url="http://127.0.0.1:8181", timeout=10)
        for _ in range(60):
            try:
                if cl.get("/health").status_code == 200: break
            except Exception: time.sleep(0.25)
        body = {"input": {"role": "predictive-maintenance-agent", "tool": "get_connection_status"}}
        assert cl.post("/v1/data/authz/allow", json=body).json().get("result") is True
        # agreement with this project's engine over every (role, tool) pair in the policy's vocabulary
        local = load_policy(POLICY); tools = sorted({t for r in pol["roles"].values() for rl in r["rules"] for t in rl["tools"] if "*" not in t})
        agree = tot = 0
        for role in pol["roles"]:
            for tool in tools:
                a = cl.post("/v1/data/authz/allow", json={"input": {"role": role, "tool": tool}}).json().get("result", False)
                b = authorize(local, role=role, tool=tool, arguments={}).decision.value == "ALLOW"
                tot += 1; agree += (a == b)
        for _ in range(200): cl.post("/v1/data/authz/allow", json=body)   # warm-up
        http, evalns = [], []
        for _ in range(2000):
            t = time.perf_counter(); r = cl.post("/v1/data/authz/allow?metrics=true", json=body); http.append((time.perf_counter() - t) * 1e3)
            evalns.append(r.json()["metrics"]["timer_rego_query_eval_ns"] / 1e6)
        ps = [load_policy(POLICY)]
        loc = []
        for _ in range(2000):
            t = time.perf_counter(); authorize(ps[0], role="predictive-maintenance-agent", tool="get_connection_status", arguments={}); loc.append((time.perf_counter() - t) * 1e3)
        ver = subprocess.run([OPA, "version"], capture_output=True, text=True).stdout.split("\n")[0]
        R["E8_opa_baseline"] = dict(opa_version=ver, opa_rest_roundtrip_ms=summ(http), opa_internal_eval_ms=summ(evalns), this_project_in_process_decision_ms=summ(loc),
                                    decision_agreement=f"{agree}/{tot} (role, tool) pairs",
                                    note="Rego models tool-name globs and effects only; argument-prefix and time-window conditions are not modelled, which favours OPA")
    finally:
        proc.terminate()


async def main():
    ca, signer, tmp = await e6()
    e7(ca, signer, tmp)
    e8(ca)
    R["env"] = dict(python=sys.version.split()[0], time=datetime.datetime.now(datetime.timezone.utc).isoformat())
    OUT.write_text(json.dumps(R, indent=1)); print(json.dumps(R, indent=1))

asyncio.run(main())
