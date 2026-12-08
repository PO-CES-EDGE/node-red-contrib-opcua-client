# Recovery tests

Manual fault-injection tests for the connection, session and subscription recovery.
There is no automated suite for the Node-RED nodes; these tools reproduce the
failures seen against real servers so a change can be checked before and after.

## Files

- `fault-server.js`: node-opcua test server with a TCP proxy and faults you switch on from stdin.
- `smoke.js`: checks, with a plain node-opcua client, that every fault produces the expected error.
- `test-flow.json`: Node-RED flow to import: one endpoint and three nodes.

## Fault server

```bash
MAX_SESSIONS=3 node test/fault-server.js
```

| Address | Use |
|---|---|
| `opc.tcp://<host>:4840` | server directly (`SERVER_PORT`) |
| `opc.tcp://<host>:4841` | through the proxy (`PROXY_PORT`): use this one, so `freeze` and `reset` work |

It serves `ns=1;s=Counter`, which changes every second, so a stalled subscription is obvious.
Type these commands into its terminal:

| Command | Simulates |
|---|---|
| `MAX_SESSIONS=N` (environment) | session saturation: `BadTooManySessions` once N sessions exist |
| `fail-sessions on\|off` | a client that looks connected but whose `CreateSession` calls fail (`BadInternalError`) |
| `fail-keepalive on\|off` | node-opcua's keep-alive read of `Server_ServerStatus_State` fails, raising `keepalive_failure` |
| `reject-publish on\|off` | a `BadTooManyPublishRequests` burst, as sent by Kepware |
| `kill-sessions` | the server drops every session (node-opcua repairs these by itself) |
| `freeze` / `thaw` | the server hangs without closing the connection |
| `reset` | TCP reset, reported by node-opcua as `Connection Break` |
| `sessions` / `status` | list the server's sessions / show faults and counts |

Run `node test/smoke.js` to check the fault server itself. It uses ports 4850 and 4851,
so it can run while another fault server is up.

## Node-RED setup

1. Install this checkout into the Node-RED user folder and restart Node-RED. For a container:
   `npm pack`, copy the `.tgz` into the container, then run `npm install <file>.tgz` in `/data`.
2. Import `test/test-flow.json`. Set the endpoint to the proxy address as seen from Node-RED
   (the flow uses `opc.tcp://host.containers.internal:4841`, which is the host as seen from a Podman container).
3. Deploy. `Sub-A` and `Sub-B` subscribe to the counter, and `Reader-C` reads it every 2 s.
   Their values go to the Node-RED console as `DATA-A`, `DATA-B` and `DATA-C`.

`Reader-C` keeps traffic on the shared connection. Without it, the client's 10 s idle timeout
(`transportTimeout`) drops a connection that no session uses, and the reconnect rescues stuck
nodes, which hides the bug.

## Scenarios

A node only sends a keep-alive read when the server has been silent, so a keep-alive failure
needs a subscription that has already stopped. Scenario 2 therefore starts with the publish fault.

| # | Commands | Expected on 0.2.1 | Expected with the fix |
|---|---|---|---|
| 1 | `reject-publish on`, wait 3 s, `reject-publish off` | A and B silent for good, status green, nothing logged | after 30-35 s: "Recreating OPC UA session: no data or keep-alive…", data resumes, C untouched |
| 2 | scenario 1, wait 20 s, `fail-sessions on` + `fail-keepalive on`, wait 15 s, both `off` | "keep-alive failed" + one "Error initializing OPC UA session", then A and B stuck in `error` for good | retries; after 5 failures the client is recreated **once**; all nodes recover within seconds of the faults clearing; `sessions` shows one session per node |
| 3 | `MAX_SESSIONS=2` with the three nodes | the third node retries `BadTooManySessions` with backoff | same, and the client is **not** recreated |
| 4 | `freeze`, wait 25 s, `reset`, `thaw` | timeouts, `Connection Break`, reconnection | same |

After each scenario, `sessions` should list exactly one session per node; a leftover session
means a leak.
