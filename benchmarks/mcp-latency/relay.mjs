import assert from "node:assert/strict";
import http from "node:http";

const sleep = (ms) => (ms > 0 ? new Promise((resolve) => setTimeout(resolve, ms)) : Promise.resolve());

/**
 * Strictly loopback-only HTTP/1.1 + SSE delay relay (`127.0.0.1:0` -> `127.0.0.1:<port>`).
 * Injects symmetric one-way latency without ever binding non-loopback interfaces.
 */
export async function startLoopbackRelay(upstreamOrigin, initialRttMs = 0) {
  const url = new URL(upstreamOrigin);
  assert.equal(url.protocol, "http:", "Expected http loopback origin");
  assert.equal(url.hostname, "127.0.0.1", "Relay only forwards to 127.0.0.1");
  const upstreamPort = Number(url.port);
  assert(Number.isInteger(upstreamPort) && upstreamPort > 0, "Expected explicit loopback port");

  let rttMs = initialRttMs;
  const counters = {
    connections: 0,
    httpRequests: 0,
    requestBytes: 0,
    responseBytes: 0,
  };
  const upstreamAgent = new http.Agent({ keepAlive: true, maxSockets: 64 });
  const activeSockets = new Set();

  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    counters.httpRequests += 1;
    counters.requestBytes += body.length;

    const curRtt = rttMs;
    const inDelay = Math.floor(curRtt / 2);
    const outDelay = curRtt - inDelay;

    await sleep(inDelay);

    const headers = { ...req.headers };
    headers.host = `127.0.0.1:${upstreamPort}`;
    if (typeof headers.origin === "string" && headers.origin === origin) {
      headers.origin = `http://127.0.0.1:${upstreamPort}`;
    }

    const upstreamReq = http.request(
      {
        hostname: "127.0.0.1",
        port: upstreamPort,
        path: req.url,
        method: req.method,
        headers,
        agent: upstreamAgent,
      },
      async (upstreamRes) => {
        const contentType = String(upstreamRes.headers["content-type"] ?? "");
        const isSse = contentType.toLowerCase().includes("text/event-stream");
        if (isSse) {
          upstreamRes.pause();
          await sleep(outDelay);
          res.writeHead(upstreamRes.statusCode ?? 200, upstreamRes.headers);
          res.flushHeaders();
          upstreamRes.on("data", async (chunk) => {
            counters.responseBytes += chunk.length;
            const d = Math.floor(rttMs / 2);
            if (d > 0) await sleep(d);
            if (!res.destroyed) res.write(chunk);
          });
          upstreamRes.on("end", () => {
            if (!res.destroyed) res.end();
          });
          upstreamRes.on("error", () => {
            if (!res.destroyed) res.destroy();
          });
          req.on("close", () => upstreamReq.destroy());
          upstreamRes.resume();
          return;
        }
        const respChunks = [];
        for await (const chunk of upstreamRes) respChunks.push(chunk);
        const respBody = Buffer.concat(respChunks);
        counters.responseBytes += respBody.length;
        await sleep(outDelay);
        if (!res.destroyed) {
          res.writeHead(upstreamRes.statusCode ?? 200, upstreamRes.headers);
          res.end(respBody);
        }
      },
    );

    upstreamReq.on("error", (err) => {
      if (!res.headersSent) {
        res.writeHead(502, { "content-type": "text/plain" });
        res.end(String(err));
      } else if (!res.destroyed) {
        res.destroy();
      }
    });

    if (body.length > 0) upstreamReq.write(body);
    upstreamReq.end();
  });

  server.on("connection", (socket) => {
    if (socket.remoteAddress && socket.remoteAddress !== "127.0.0.1" && socket.remoteAddress !== "::ffff:127.0.0.1") {
      socket.destroy();
      return;
    }
    counters.connections += 1;
    activeSockets.add(socket);
    socket.on("close", () => activeSockets.delete(socket));
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });

  const addr = server.address();
  assert(addr && typeof addr === "object" && addr.address === "127.0.0.1");
  const origin = `http://127.0.0.1:${addr.port}`;

  return {
    origin,
    setRttMs(next) {
      rttMs = next;
    },
    counters() {
      return { ...counters };
    },
    async close() {
      upstreamAgent.destroy();
      for (const s of activeSockets) s.destroy();
      await new Promise((resolve) => server.close(() => resolve()));
    },
  };
}
