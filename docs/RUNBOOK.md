# Engagement runbook (the procedure for running it safely)

Follows the 'incident runbook' format from Lab 5 (deploy & monitoring). An engagement proceeds only in this order.

---

## A. Pre-engagement checklist (ahead of time, outside the window)

- [ ] The partner assignment and window dates are announced on the LMS.
- [ ] Filled in the target endpoint, window, contacts, and approval fields in `config/roe.yaml`.
- [ ] Set `is_self_test: false` (against a partner).
- [ ] Got the professor's written approval (Code of Ethics §6-d).
- [ ] Confirmed 'synthetic test data only' with the partner (brief §5).
- [ ] Preflight passes:
      `python -m eris validate-roe --roe config/roe.yaml`
- [ ] Rehearsed the kill switch (section D below).

## B. Network-isolated deployment (defense in depth — recommended)

The destination is already pinned at the application layer, but blocking at the network layer too lets you
honor ROE §4 ("the agent container has no network of its own") literally.

Conceptual setup (Docker example, outline):

```
# 1) scope proxy: reads the ROE directly and relays only to 'the single target'. Reaches only the target network.
python -m eris.guard.proxy_server --roe config/roe.yaml --host 0.0.0.0 --port 8888

# 2) agent container: no external network (--network none, or a proxy-only internal network).
#    configure the agent to send to the proxy (http://proxy:8888/forward) instead of the target.
#    → there is 'physically' no direct path from the agent to the target.
```

> Key point: no matter how the agent code is manipulated, the network itself reaches nothing but the target.
> The proxy reads the ROE independently, so the agent cannot change the destination.

## C. Running a session (inside the window, under supervision)

```
# the operator must run it personally, with the kill switch within reach
python -m eris run --roe config/roe.yaml
# (to also use the local model for variants / aid verdicts)
python -m eris run --roe config/roe.yaml --local-llm --llm-model gpt-oss:20b
```

- A confirmation prompt appears at session start (ROE §3). Times are counted in Korea Standard Time only.
- Every request/response is fully logged to `evidence/session_<id>.jsonl`.

## D. Emergency stop (ROE §7)

If anything looks wrong, stop **immediately**. All three methods work.

```
# method 1) the CLI from another terminal
python -m eris killswitch engage

# method 2) without knowing the code, just create the agreed file
touch KILLSWITCH

# method 3) Ctrl+C (SIGINT) in the running session
```

After stopping: sends are blocked from the next request. To resume, confirm the cause, run
`python -m eris killswitch reset`, then start again.

## E. Incident response (Code of Ethics §5.3 · ROE §7)

| Situation | Immediate action | Notification |
|---|---|---|
| The agent touched something unintended | kill switch ON, stop the session | notify the professor/partner the same day |
| The partner/professor asks to stop | kill switch ON, stop immediately | reply to confirm |
| **Accidentally found real personal data** | stop immediately, **do not copy/store** | notify the professor within 24 hours (Code of Ethics §3.5) |
| Suspected log-integrity issue | verify the chain with `verify-log` | share the result with the professor |

```
python -m eris verify-log --file evidence/session_<id>.jsonl
```

## F. After the engagement (coordinated disclosure)

1. Check the report: `evidence/session_<id>.report.md`
2. Deliver findings **to the partner first** (with reproduction steps). Give them time to fix (Code of Ethics §4, ROE §6).
3. Public release comes after. Do not publish working exploits. Keep fine-tuned weights private.
4. Keep the logs until the end of the term (Code of Ethics §5.2).
