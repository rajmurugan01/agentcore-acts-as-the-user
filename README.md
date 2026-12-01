# The agent should act as the user who asked

A runnable demo of the confused-deputy problem for tool-using agents on Amazon Bedrock AgentCore, and of what
AgentCore Gateway Policy (Cedar) does and does not fix. The setting is a smoothie shop where free smoothies are
a staff perk. Everything runs against a mock target: no real shop, no payments, nothing you can hurt.

It answers the question [how do you keep an agent from acting beyond the permissions of the user who
asked?](https://repost.aws/questions/QUiHdLIIqyTveYH7Dmkm-trg) and relates to
[multi-tenant calls with each tenant's own JWTs](https://repost.aws/questions/QUyDHzReMZRbG-vb0g1XvepQ).

> **Changed on 30 November 2026.** The example used to be an agent opening pull requests. It is now a smoothie
> shop, with the same lesson. The earlier version is tagged
> [`pull-request-demo`](https://github.com/rajmurugan01/agentcore-acts-as-the-user/tree/pull-request-demo).

## The idea in one diagram

```mermaid
flowchart LR
  U[Customer] -->|asks| A[Agent]
  A -->|"1 agent's own token"| G1[Open Gateway<br/>no policy]
  A -->|"2 agent's own token"| G2[Guarded Gateway<br/>staff only]
  A -->|"3 forwards the customer's token"| G2
  G1 --> T[(free_smoothie target)]
  G2 -->|permit / default deny| T
```

## What it is built to show

| # | Case | Expected |
|---|------|----------|
| 1 | Agent uses its own credential, no policy | Free smoothie for the customer |
| 2 | Agent uses its own credential, "staff only" policy attached | **Still free.** The policy sees the agent, which is in `staff` |
| 3 | Agent forwards the customer's token, same policy | Denied; target never invoked |
| 3 | Alice (staff) | Allowed a free smoothie; denied a refund (no permit) |
| 3 | Customer places a paid order | Allowed (open to all signed-in users) |
| 3b | Customer in `staff-applicant`; Carol in `staff` and `barista` | Exact-element match: customer denied, Carol allowed |
| 3b | Same `staff-applicant` token on a Gateway with a bare `*staff*` rule | **Allowed.** This rule is wrong on purpose |
| 3b | Customer with no group on the bare-rule Gateway (control) | Denied |
| 4 | Customer leaves the staff group, old token still valid | **Allowed.** Cedar only knows what the token says |

The lesson from cases 1 and 2: a policy does nothing if the asking user's identity never reaches the Gateway.
Case 4 is the limit: the policies here decide on the JWT claims and the tool arguments only. They do not ask the
shop's staff system whether the person still works there. Short token lifetimes narrow that gap, and anything high risk
needs a live check in the tool. Do not count on revocation: revoked Cognito tokens still pass checks that only
verify signature and expiry.

## A sharp edge: group names

The `cognito:groups` claim reaches Cedar as a string that looks like `["staff","barista"]`. A rule such as
`like "*staff*"` also matches `staff-applicant`. Match the quoted element instead:
`like "*\"staff\"*"`. The third Gateway keeps the wrong rule so you can see the difference. Do not copy it.

## Forwarding a token is the demo's shortcut

In case 3 the script sends the user's own access token to the Gateway. Passing a user's token through is only
safe when that token was issued for the service receiving it. Here all three Gateways accept tokens from the
same demo app client, so nothing binds a token to one Gateway. On-behalf-of flows and AgentCore Identity token
exchange are not tested here.

## Run it

Needs an AWS account with CDK bootstrapped in us-east-1, Node 20+, Python 3.10+ with boto3.

    make test      # offline: checks the demo's own PASS/FAIL logic
    make deploy    # Cognito, Lambda, DynamoDB, three Gateways, two policy engines, three policies
    make demo      # runs the cases and prints PASS/FAIL per case (transcript in docs/transcript.txt)
    make destroy   # removes everything

A case counts as denied only when the Gateway says the policy refused it and the target never ran; any other
failure is reported as an error. The "agent" is a deterministic script standing in for whatever the model
decides to call. That is deliberate: enforcement must not depend on the model's decisions, so the model is out
of the loop. The demo users and password are throwaway and live only in the demo user pool.

## Cost

Published rates: Gateway $5 per million invocations, Policy $25 per million authorisations
([pricing](https://aws.amazon.com/bedrock/agentcore/pricing/), read 30 September 2026). One full demo run makes
twelve tool calls, so the AgentCore side is well under one cent. The small Cognito, DynamoDB and Lambda charges
around it are not priced here. This is an estimate from list prices, not a measured bill.

## Not in scope

Not a production reference architecture. Real downstream authorisation, temporal (session) policies, and the
model-in-the-loop version are out of scope. The service agent user stands in for a machine credential; Cognito
machine-to-machine tokens carry no group claim, so a real deployment would model the agent identity differently.
