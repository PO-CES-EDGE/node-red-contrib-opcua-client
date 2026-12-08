// Checks that every fault of fault-server.js produces the expected error in a plain
// node-opcua client (no Node-RED involved):  node test/smoke.js
"use strict";
const { spawn } = require("child_process");
const path = require("path");
const opcua = require("node-opcua");

// Own ports, so the smoke test can run next to a fault server used by Node-RED
const SERVER_PORT = process.env.SMOKE_SERVER_PORT || "4850";
const PROXY_PORT = process.env.SMOKE_PROXY_PORT || "4851";

const delay = (ms) => new Promise((r) => setTimeout(r, ms));
const server = spawn(process.execPath, [path.join(__dirname, "fault-server.js")], {
    env: { ...process.env, MAX_SESSIONS: "2", SERVER_PORT, PROXY_PORT }, stdio: ["pipe", "pipe", "inherit"],
});
let out = "";
server.stdout.on("data", (d) => { out += d; process.stdout.write(`  [srv] ${d}`); });
const send = (cmd) => server.stdin.write(cmd + "\n");
const waitFor = async (text) => { for (let i = 0; i < 100 && !out.includes(text); i++) await delay(100); };

const results = [];
const check = (name, ok, detail) => { results.push(`${ok ? "PASS" : "FAIL"} ${name}${detail ? ": " + detail : ""}`); };

async function main() {
    await waitFor("Proxy:");
    const client = opcua.OPCUAClient.create({ endpointMustExist: false, connectionStrategy: { maxRetry: 1, initialDelay: 500, maxDelay: 1000 } });
    await client.connect(`opc.tcp://localhost:${PROXY_PORT}`);

    // 1. session saturation
    const sessions = [await client.createSession(), await client.createSession()];
    try { await client.createSession(); check("saturation", false, "third session accepted"); }
    catch (e) { check("saturation", /BadTooManySessions/.test(e.message), e.message); }
    await sessions.pop().close();

    // 2. non-capacity CreateSession failure with the channel up
    send("fail-sessions on"); await delay(200);
    try { await client.createSession(); check("fail-sessions", false, "session accepted"); }
    catch (e) { check("fail-sessions", /BadInternalError/.test(e.message), e.message); }
    send("fail-sessions off"); await delay(200);

    // 3. publish rejection drives the client's publish limit to 0: data stops for good
    const session = sessions[0];
    const subscription = await session.createSubscription2({ requestedPublishingInterval: 500, requestedMaxKeepAliveCount: 4, publishingEnabled: true });
    let events = 0;
    subscription.on("keepalive", () => events++).on("received_notifications", () => events++);
    await subscription.monitor({ nodeId: "ns=1;s=Counter", attributeId: opcua.AttributeIds.Value }, { samplingInterval: 200, queueSize: 1 }, opcua.TimestampsToReturn.Both);
    await delay(2000);
    check("data flowing", events > 0, `${events} events`);
    send("reject-publish on"); await delay(1500);
    send("reject-publish off");
    const engine = session.getPublishEngine();
    const before = events;
    await delay(4000);
    check("publish stall reproduced", events === before && engine.nbMaxPublishRequestsAcceptedByServer === 0,
        `events after fault cleared=${events - before}, nbMaxPublishRequestsAcceptedByServer=${engine.nbMaxPublishRequestsAcceptedByServer}`);

    // 4. keep-alive read (Server_ServerStatus_State) fails, other reads still work
    send("fail-keepalive on"); await delay(200);
    try { await session.read({ nodeId: "i=2259", attributeId: opcua.AttributeIds.Value }); check("fail-keepalive", false, "keep-alive read succeeded"); }
    catch (e) { check("fail-keepalive", /BadInternalError/.test(e.message), e.message); }
    const counter = await session.read({ nodeId: "ns=1;s=Counter", attributeId: opcua.AttributeIds.Value });
    check("other reads unaffected", counter.statusCode.isGood(), counter.statusCode.toString());
    send("fail-keepalive off"); await delay(200);

    // 5. RST on the proxy -> Connection Break
    const lost = new Promise((resolve) => client.once("connection_lost", resolve));
    send("reset");
    const reason = await Promise.race([lost, delay(5000).then(() => "timeout")]);
    check("reset -> connection_lost", reason !== "timeout", `${reason}`);

    await client.disconnect().catch(() => {});
}

main()
    .catch((e) => results.push(`ERROR ${e.stack}`))
    .finally(async () => {
        send("quit"); await delay(500); server.kill();
        console.log("\n" + results.join("\n"));
        process.exit(results.every((r) => r.startsWith("PASS")) ? 0 : 1);
    });
