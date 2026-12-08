// OPC UA test server with fault injection, for exercising the recovery paths of
// node-red-contrib-opcua-client. See test/README.md.
//
//   MAX_SESSIONS=3 node test/fault-server.js
//
// Point the Node-RED endpoint at the PROXY url (opc.tcp://<host>:4841) to be able to
// freeze/reset the TCP connection; the direct url (port 4840) skips the proxy.
// Type `help` on stdin for the commands.
"use strict";
const net = require("net");
const readline = require("readline");
const opcua = require("node-opcua");

const SERVER_PORT = parseInt(process.env.SERVER_PORT || "4840");
const PROXY_PORT = parseInt(process.env.PROXY_PORT || "4841");
const MAX_SESSIONS = parseInt(process.env.MAX_SESSIONS || "3");

const faults = { failSessions: false, failKeepalive: false, rejectPublish: false };

// --- Publish fault: reject every queued and new PublishRequest with BadTooManyPublishRequests,
// the way the Kepware log showed. The client's publish engine then lowers its limit to 0.
const originalOnPublish = opcua.ServerSidePublishEngine.prototype._on_PublishRequest;
opcua.ServerSidePublishEngine.prototype._on_PublishRequest = function (request, callback) {
    originalOnPublish.call(this, request, callback);
    if (faults.rejectPublish) {
        this._cancelPendingPublishRequest(opcua.StatusCodes.BadTooManyPublishRequests);
    }
};

// --- TCP proxy: lets us hang the connection (freeze) or break it with a RST (reset)
const proxySockets = new Set();
let frozen = false;
const proxy = net.createServer((client) => {
    const upstream = net.connect(SERVER_PORT, "127.0.0.1");
    const pair = { client, upstream };
    proxySockets.add(pair);
    const forward = (from, to) => from.on("data", (chunk) => { if (!frozen) to.write(chunk); });
    forward(client, upstream);
    forward(upstream, client);
    const end = () => { proxySockets.delete(pair); client.destroy(); upstream.destroy(); };
    client.on("close", end).on("error", end);
    upstream.on("close", end).on("error", end);
});

function resetConnections() {
    for (const { client, upstream } of proxySockets) {
        // RST rather than FIN: the client sees ECONNRESET -> node-opcua "Connection Break"
        if (client.resetAndDestroy) client.resetAndDestroy(); else client.destroy();
        upstream.destroy();
    }
    proxySockets.clear();
}

async function main() {
    const server = new opcua.OPCUAServer({
        port: SERVER_PORT,
        serverCapabilities: { maxSessions: MAX_SESSIONS },
        maxConnectionsPerEndpoint: 100,
    });
    await server.initialize();

    // --- CreateSession fault: answer with a non-capacity error while the channel stays up,
    // i.e. a client that looks connected but cannot create sessions
    const originalCreateSession = server._on_CreateSessionRequest.bind(server);
    server._on_CreateSessionRequest = async (message, channel) => {
        if (faults.failSessions) {
            console.log("[fault] rejecting CreateSession with BadInternalError");
            const fault = new opcua.ServiceFault({ responseHeader: { serviceResult: opcua.StatusCodes.BadInternalError } });
            channel.send_response("MSG", fault, message);
            return;
        }
        return originalCreateSession(message, channel);
    };

    // --- Keep-alive fault: fail node-opcua's keep-alive read (Server_ServerStatus_State, i=2259),
    // which raises "keepalive_failure" on the client session (like the timed-out ReadRequest on Kepware)
    const originalRead = server._on_ReadRequest.bind(server);
    server._on_ReadRequest = (message, channel) => {
        const nodes = message.request.nodesToRead || [];
        if (faults.failKeepalive && nodes.some((n) => n.nodeId.namespace === 0 && n.nodeId.value === 2259)) {
            const fault = new opcua.ServiceFault({ responseHeader: { serviceResult: opcua.StatusCodes.BadInternalError } });
            channel.send_response("MSG", fault, message);
            return;
        }
        return originalRead(message, channel);
    };

    // Test variables: Counter changes every second, so a stalled subscription is obvious
    const namespace = server.engine.addressSpace.getOwnNamespace();
    const device = namespace.addObject({ organizedBy: server.engine.addressSpace.rootFolder.objects, browseName: "TestDevice" });
    let counter = 0;
    setInterval(() => counter++, 1000);
    namespace.addVariable({
        componentOf: device, nodeId: "s=Counter", browseName: "Counter", dataType: "UInt32",
        value: { get: () => new opcua.Variant({ dataType: opcua.DataType.UInt32, value: counter }) },
    });

    server.on("create_session", () => console.log(`[server] session created (${server.currentSessionCount}/${MAX_SESSIONS})`));
    server.on("session_closed", (_, reason) => console.log(`[server] session closed: ${reason} (${server.currentSessionCount}/${MAX_SESSIONS})`));

    await server.start();
    proxy.listen(PROXY_PORT);
    console.log(`Server: opc.tcp://localhost:${SERVER_PORT}  Proxy: opc.tcp://localhost:${PROXY_PORT}`);
    console.log(`maxSessions=${MAX_SESSIONS}. Subscribe to ns=1;s=Counter. Type 'help' for commands.`);

    const commands = {
        help: () => console.log([
            "status                     faults, sessions, proxy connections",
            "fail-sessions on|off       reject CreateSession with BadInternalError (channel stays up)",
            "fail-keepalive on|off      fail the client's keep-alive read (-> keepalive_failure)",
            "reject-publish on|off      reject all PublishRequests with BadTooManyPublishRequests",
            "kill-sessions              close every session server-side (client sees session_closed)",
            "freeze | thaw              stop/resume forwarding on the proxy (hung server, no RST)",
            "reset                      RST every proxied connection (-> 'Connection Break')",
            "quit",
        ].join("\n")),
        status: () => console.log({ ...faults, frozen, sessions: `${server.currentSessionCount}/${MAX_SESSIONS}`, proxyConnections: proxySockets.size }),
        "fail-sessions": (arg) => { faults.failSessions = arg === "on"; commands.status(); },
        "fail-keepalive": (arg) => { faults.failKeepalive = arg === "on"; commands.status(); },
        "reject-publish": (arg) => { faults.rejectPublish = arg === "on"; commands.status(); },
        "kill-sessions": () => {
            for (const session of Object.values(server.engine._sessions)) {
                server.engine.closeSession(session.authenticationToken, true, "Forcing");
            }
            commands.status();
        },
        sessions: () => {
            for (const s of Object.values(server.engine._sessions)) {
                console.log(`  session name=${s.sessionName} status=${s.status} created=${new Date(s.creationDate).toISOString()} ` +
                    `channel=${s.channel ? s.channel.channelId : "none"} lastContact=${Math.round((Date.now() - s.clientLastContactTime) / 1000)}s ago ` +
                    `subscriptions=${s.currentSubscriptionCount}`);
            }
        },
        freeze: () => { frozen = true; commands.status(); },
        thaw: () => { frozen = false; commands.status(); },
        reset: () => { resetConnections(); commands.status(); },
        quit: async () => { proxy.close(); resetConnections(); await server.shutdown(); process.exit(0); },
    };
    readline.createInterface({ input: process.stdin }).on("line", (line) => {
        const [name, arg] = line.trim().split(/\s+/);
        if (!name) return;
        (commands[name] || (() => console.log(`unknown command '${name}', try 'help'`)))(arg);
    });
}

main().catch((error) => { console.error(error); process.exit(1); });
