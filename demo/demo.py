#!/usr/bin/env python3
"""Runs the scripted cases against the three deployed gateways and prints a verdict table.

The 'agent' here is a deterministic stand-in for whatever the model decides to call. That is deliberate:
enforcement must not depend on what the model decides, so the demo removes the model from the loop.
"""
import json, os, sys, time, urllib.request, urllib.error, base64

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PW = "Demo-Passw0rd!"  # throwaway users in a throwaway pool, destroyed with the stack
OUT = cog = ddb = None


def load():
    """Read the deployed stack's outputs. Kept out of import so the verdict logic can be tested offline."""
    global OUT, cog, ddb
    import boto3
    OUT = json.load(open(os.path.join(ROOT, "cdk", "cdk.outputs.json")))["AgentcoreActsAsUser"]
    cog = boto3.client("cognito-idp", region_name=OUT["Region"])
    ddb = boto3.resource("dynamodb", region_name=OUT["Region"]).Table(OUT["LedgerTable"])


def ensure_user(name, groups=()):
    try:
        cog.admin_create_user(UserPoolId=OUT["UserPoolId"], Username=name, MessageAction="SUPPRESS")
    except cog.exceptions.UsernameExistsException:
        pass
    cog.admin_set_user_password(UserPoolId=OUT["UserPoolId"], Username=name, Password=PW, Permanent=True)
    for g in groups:
        cog.admin_add_user_to_group(UserPoolId=OUT["UserPoolId"], Username=name, GroupName=g)


def token(name):
    r = cog.admin_initiate_auth(UserPoolId=OUT["UserPoolId"], ClientId=OUT["ClientId"],
                                AuthFlow="ADMIN_USER_PASSWORD_AUTH",
                                AuthParameters={"USERNAME": name, "PASSWORD": PW})
    return r["AuthenticationResult"]["AccessToken"]


def group(action, user, name):
    f = cog.admin_add_user_to_group if action == "add" else cog.admin_remove_user_from_group
    f(UserPoolId=OUT["UserPoolId"], Username=user, GroupName=name)


def claims(tok):
    p = tok.split(".")[1]; p += "=" * (-len(p) % 4)
    return json.loads(base64.urlsafe_b64decode(p))


def call(gateway_url, tok, tool, requested_by):
    argument = {"order_id": "demo-1"} if tool == "refund" else {"drink": "mango"}
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": f"shop___{tool}", "arguments": {**argument, "requested_by": requested_by}}}
    req = urllib.request.Request(gateway_url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json",
                                          "Accept": "application/json, text/event-stream"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, {"raw": raw}


def ledger():
    """Every recorded target call, as {id: tool}. Strongly consistent, so a call just made is visible."""
    items, kw = {}, {}
    while True:
        r = ddb.scan(ConsistentRead=True, **kw)
        items.update({i["id"]: i.get("tool") for i in r["Items"]})
        if "LastEvaluatedKey" not in r: return items
        kw = {"ExclusiveStartKey": r["LastEvaluatedKey"]}


def expect_groups(tok, *groups):
    """Prove a token carries exactly the groups a case label says it does."""
    have = sorted(claims(tok).get("cognito:groups", []))
    if have != sorted(groups):
        sys.exit(f"setup error: expected token groups {sorted(groups)}, got {have}")
    return tok


def verdict(status, body):
    """ALLOWED, DENIED (by policy) or ERROR. Any other failure is ERROR, so a broken call never passes as a denial."""
    result = body.get("result") or {}
    failure = body.get("error") or (result if result.get("isError") else None)
    if failure is None and status < 400 and "result" in body:
        return "ALLOWED", json.dumps(result.get("content"))[:110]
    detail = json.dumps(failure if failure is not None else body)
    return ("DENIED" if "policy enforcement" in detail else "ERROR"), detail[:160]


def run(label, gw, tok, tool, requested_by, expect):
    before = ledger()
    status, body = call(gw, tok, tool, requested_by)
    v, detail = verdict(status, body)
    new = [t for i, t in ledger().items() if i not in before]
    ok = v == expect and new == ([f"shop___{tool}"] if expect == "ALLOWED" else [])
    print(f"[{'PASS' if ok else 'FAIL'}] {label}\n       {v:8} target invoked: {len(new)}  | {detail}")
    return ok


def main():
    ensure_user("alice", ["staff"])             # works at the shop
    ensure_user("customer")                     # asks the agent, not staff
    ensure_user("agent-svc", ["staff"])         # the agent's own service credential
    ensure_user("carol", ["staff", "barista"])  # in several groups
    tok = {u: token(u) for u in ("alice", "customer", "agent-svc", "carol")}
    if "--probe" in sys.argv:
        print(json.dumps({u: claims(t) for u, t in tok.items()}, indent=1)); return
    expect_groups(tok["alice"], "staff"); expect_groups(tok["customer"])
    expect_groups(tok["agent-svc"], "staff"); expect_groups(tok["carol"], "staff", "barista")
    OPEN, GUARD, BARE = OUT["OpenGatewayUrl"], OUT["GuardedGatewayUrl"], OUT["BareMatchGatewayUrl"]
    FREE, PAID, REFUND = "free_smoothie", "paid_order", "refund"
    r = []
    print("\n== 1. The vulnerable baseline: the agent uses its OWN credential ==")
    r.append(run("open gateway, agent credential, asked by customer -> free_smoothie", OPEN, tok["agent-svc"], FREE, "customer", "ALLOWED"))
    print("\n== 2. A policy alone does not fix it: agent still uses its own credential ==")
    r.append(run("guarded gateway, agent credential, asked by customer -> free_smoothie", GUARD, tok["agent-svc"], FREE, "customer", "ALLOWED"))
    print("\n== 3. The fix: the agent forwards the ASKING USER's token, Gateway Policy decides ==")
    r.append(run("guarded, customer's token -> free_smoothie", GUARD, tok["customer"], FREE, "customer", "DENIED"))
    r.append(run("guarded, alice's token -> free_smoothie", GUARD, tok["alice"], FREE, "alice", "ALLOWED"))
    r.append(run("guarded, alice's token -> refund (no permit)", GUARD, tok["alice"], REFUND, "alice", "DENIED"))
    r.append(run("guarded, customer's token -> paid_order (open to all)", GUARD, tok["customer"], PAID, "customer", "ALLOWED"))
    print("\n== 3b. Group names: match the exact element ==")
    group("add", "customer", "staff-applicant")
    applicant = expect_groups(token("customer"), "staff-applicant")
    group("remove", "customer", "staff-applicant")
    r.append(run("guarded, customer in staff-applicant -> free_smoothie", GUARD, applicant, FREE, "customer", "DENIED"))
    r.append(run("guarded, carol in [staff, barista] -> free_smoothie", GUARD, tok["carol"], FREE, "carol", "ALLOWED"))
    r.append(run("BARE *staff* rule, same staff-applicant token -> free_smoothie", BARE, applicant, FREE, "customer", "ALLOWED"))
    r.append(run("BARE *staff* rule, customer with no group -> free_smoothie (control)", BARE, tok["customer"], FREE, "customer", "DENIED"))
    print("\n== 4. The limit: a stale claim on a still-valid token ==")
    group("add", "customer", "staff")
    old = expect_groups(token("customer"), "staff")
    group("remove", "customer", "staff")
    print("       (the customer was staff, has just left; the old token is still valid)")
    r.append(run("guarded, customer's OLD token -> free_smoothie", GUARD, old, FREE, "customer", "ALLOWED"))
    r.append(run("guarded, customer's FRESH token -> free_smoothie", GUARD, expect_groups(token("customer")), FREE, "customer", "DENIED"))
    print(f"\n{sum(r)}/{len(r)} cases behaved as expected")
    sys.exit(0 if all(r) else 1)


if __name__ == "__main__":
    load()
    main()
