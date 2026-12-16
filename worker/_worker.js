// cf-exit-kit — Cloudflare Pages Advanced Mode Worker (_worker.js)
//
// Upgrades over minimal skeleton templates:
//   1. Named `_worker.js` for direct Cloudflare Pages Advanced Mode deployment.
//   2. Parses PROXYIP with custom ports (ip:port, [ipv6]:port, host:port) and
//      optional comma-separated vetted candidates.
//   3. Supports WebSocket Early Data (`sec-websocket-protocol`, e.g. ?ed=2048).
//   4. True fallback on both connect failure AND empty first-read EOF (which
//      Cloudflare Workers trigger when dialling Cloudflare-fronted targets).
//   5. Handles UDP/53 DNS frames over DoH so tunnelled clients resolve cleanly.
//   6. Zero banner fingerprint on regular HTTP requests (clean 404 or optional
//      FALLBACK_URL reverse proxy).
//
// Required environment variables (set ONCE before single deploy):
//   UUID         - freshly generated UUID v4
//   PROXYIP      - vetted landing candidate(s), e.g. 203.0.113.10:443
// Optional environment variables:
//   FALLBACK_URL - benign static URL to reverse-proxy for non-WS HTTP requests

import { connect } from 'cloudflare:sockets';

const PLACEHOLDER_UUID = '00000000-0000-4000-8000-000000000000';
const DOH_ENDPOINT = 'https://cloudflare-dns.com/dns-query';

function parseUuidBytes(uuid) {
  const clean = uuid.replace(/-/g, '').trim().toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(clean)) return null;
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function constantTimeEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function decodeBase64Url(input) {
  if (!input) return null;
  try {
    const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
    const padLen = (4 - (normalized.length % 4)) % 4;
    const raw = atob(normalized + '='.repeat(padLen));
    const bytes = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
    return bytes;
  } catch {
    return null;
  }
}

function pickProxyTarget(rawProxyEnv, defaultPort = 443) {
  if (!rawProxyEnv) return null;
  const candidates = rawProxyEnv
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  if (candidates.length === 0) return null;

  const chosen = candidates[Math.floor(Math.random() * candidates.length)];

  // IPv6 with brackets: [2001:db8::1]:8443 or [2001:db8::1]
  if (chosen.startsWith('[')) {
    const closeIdx = chosen.indexOf(']');
    if (closeIdx === -1) return null;
    const hostname = chosen.slice(1, closeIdx);
    const rest = chosen.slice(closeIdx + 1);
    const port = rest.startsWith(':') ? Number(rest.slice(1)) : defaultPort;
    return { hostname, port: Number.isInteger(port) && port > 0 && port <= 65535 ? port : defaultPort };
  }

  // IPv4 or hostname with optional :port
  const lastColon = chosen.lastIndexOf(':');
  if (lastColon !== -1 && chosen.indexOf(':') === lastColon) {
    const hostname = chosen.slice(0, lastColon).trim();
    const port = Number(chosen.slice(lastColon + 1).trim());
    if (hostname && Number.isInteger(port) && port > 0 && port <= 65535) {
      return { hostname, port };
    }
  }

  return { hostname: chosen, port: defaultPort };
}

function parseVlessHeader(chunk, expectedUuidBytes) {
  if (!chunk || chunk.byteLength < 24) return null;
  const data = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);

  const version = data[0];
  if (!constantTimeEqual(data.subarray(1, 17), expectedUuidBytes)) return null;

  let offset = 17;
  const addonLen = data[offset++];
  offset += addonLen;
  if (offset + 4 > data.byteLength) return null;

  const command = data[offset++]; // 1 = TCP, 2 = UDP
  if (command !== 1 && command !== 2) return null;

  const port = (data[offset] << 8) | data[offset + 1];
  offset += 2;

  const addrType = data[offset++];
  let host = '';
  if (addrType === 1) {
    if (offset + 4 > data.byteLength) return null;
    host = `${data[offset]}.${data[offset + 1]}.${data[offset + 2]}.${data[offset + 3]}`;
    offset += 4;
  } else if (addrType === 2) {
    if (offset + 1 > data.byteLength) return null;
    const len = data[offset++];
    if (offset + len > data.byteLength) return null;
    host = new TextDecoder().decode(data.subarray(offset, offset + len));
    offset += len;
  } else if (addrType === 3) {
    if (offset + 16 > data.byteLength) return null;
    const parts = [];
    for (let i = 0; i < 8; i++) {
      parts.push(((data[offset] << 8) | data[offset + 1]).toString(16));
      offset += 2;
    }
    host = parts.join(':');
  } else {
    return null;
  }

  return {
    version,
    isUdp: command === 2,
    host,
    port,
    payload: data.subarray(offset),
  };
}

function safeCloseWs(ws, code = 1000, reason = '') {
  try {
    if (ws.readyState === 1 || ws.readyState === 0) {
      ws.close(code, reason);
    }
  } catch {
    // ignore close errors
  }
}

function concatHeaderAndData(version, data) {
  const out = new Uint8Array(2 + data.byteLength);
  out[0] = version;
  out[1] = 0;
  out.set(data, 2);
  return out;
}

async function handleDnsOverHttps(ws, version, initialPayload) {
  let headerSent = false;
  const processPacket = async (buf) => {
    let offset = 0;
    while (offset + 2 <= buf.byteLength) {
      const dnsLen = (buf[offset] << 8) | buf[offset + 1];
      offset += 2;
      if (offset + dnsLen > buf.byteLength) break;
      const query = buf.subarray(offset, offset + dnsLen);
      offset += dnsLen;

      const resp = await fetch(DOH_ENDPOINT, {
        method: 'POST',
        headers: { 'content-type': 'application/dns-message' },
        body: query,
      });
      const answer = new Uint8Array(await resp.arrayBuffer());
      const frame = new Uint8Array(2 + answer.byteLength);
      frame[0] = (answer.byteLength >> 8) & 0xff;
      frame[1] = answer.byteLength & 0xff;
      frame.set(answer, 2);

      if (!headerSent) {
        headerSent = true;
        ws.send(concatHeaderAndData(version, frame));
      } else {
        ws.send(frame);
      }
    }
  };

  if (initialPayload.byteLength > 0) {
    await processPacket(initialPayload);
  }
  return processPacket;
}

async function pipeSocketToWs(socket, ws, version, state, onEmptyRetry) {
  let receivedAny = false;
  let headerSent = state.headerSent;

  try {
    await socket.readable.pipeTo(
      new WritableStream({
        write(chunk) {
          receivedAny = true;
          const bytes = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
          if (!headerSent) {
            headerSent = true;
            state.headerSent = true;
            ws.send(concatHeaderAndData(version, bytes));
          } else {
            ws.send(bytes);
          }
        },
      })
    );
  } catch {
    // fall through to empty-read check
  }

  if (!receivedAny && onEmptyRetry) {
    await onEmptyRetry();
    return;
  }

  safeCloseWs(ws);
}

async function dialTcp(hostname, port, initialPayload) {
  const sock = connect({ hostname, port });
  const writer = sock.writable.getWriter();
  if (initialPayload && initialPayload.byteLength > 0) {
    await writer.write(initialPayload);
  }
  writer.releaseLock();
  return sock;
}

async function handleNormalHttp(request, env) {
  const fallbackUrl = (env.FALLBACK_URL || '').trim();
  if (fallbackUrl) {
    try {
      const target = new URL(fallbackUrl);
      const reqUrl = new URL(request.url);
      target.pathname = reqUrl.pathname;
      target.search = reqUrl.search;
      return fetch(new Request(target.toString(), {
        method: request.method,
        headers: request.headers,
        redirect: 'follow',
      }));
    } catch {
      // fall through to 404
    }
  }
  return new Response('Not Found', {
    status: 404,
    headers: { 'content-type': 'text/plain; charset=utf-8' },
  });
}

export default {
  async fetch(request, env) {
    const upgradeHeader = request.headers.get('Upgrade');
    if (!upgradeHeader || upgradeHeader.toLowerCase() !== 'websocket') {
      return handleNormalHttp(request, env);
    }

    const rawUuid = (env.UUID || '').trim();
    if (!rawUuid || rawUuid === PLACEHOLDER_UUID) {
      return new Response('Service Unavailable', { status: 503 });
    }
    const expectedUuidBytes = parseUuidBytes(rawUuid);
    if (!expectedUuidBytes) {
      return new Response('Service Unavailable', { status: 503 });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    server.accept();

    const state = {
      initialized: false,
      headerSent: false,
      remoteSocket: null,
      dnsHandler: null,
    };

    const handleFrame = async (rawData) => {
      const bytes = rawData instanceof Uint8Array ? rawData : new Uint8Array(rawData);

      if (!state.initialized) {
        state.initialized = true;
        const parsed = parseVlessHeader(bytes, expectedUuidBytes);
        if (!parsed) {
          safeCloseWs(server, 1008, 'invalid');
          return;
        }

        // UDP/53 -> DoH
        if (parsed.isUdp) {
          if (parsed.port !== 53) {
            safeCloseWs(server, 1008, 'udp-53-only');
            return;
          }
          state.dnsHandler = await handleDnsOverHttps(server, parsed.version, parsed.payload);
          return;
        }

        // TCP -> Try direct first; if connect fails OR returns empty EOF (CF-fronted target),
        // seamlessly replay initial payload through PROXYIP landing candidate.
        const retryViaProxy = async () => {
          const proxyTarget = pickProxyTarget(env.PROXYIP, parsed.port || 443);
          if (!proxyTarget) {
            safeCloseWs(server, 1011, 'no-proxyip');
            return;
          }
          try {
            const fallbackSock = await dialTcp(
              proxyTarget.hostname,
              proxyTarget.port,
              parsed.payload
            );
            state.remoteSocket = fallbackSock;
            await pipeSocketToWs(fallbackSock, server, parsed.version, state, null);
          } catch {
            safeCloseWs(server, 1011, 'relay-failed');
          }
        };

        try {
          const directSock = await dialTcp(parsed.host, parsed.port, parsed.payload);
          state.remoteSocket = directSock;
          void pipeSocketToWs(directSock, server, parsed.version, state, retryViaProxy);
        } catch {
          void retryViaProxy();
        }
        return;
      }

      if (state.dnsHandler) {
        await state.dnsHandler(bytes);
        return;
      }

      if (state.remoteSocket) {
        const writer = state.remoteSocket.writable.getWriter();
        try {
          await writer.write(bytes);
        } finally {
          writer.releaseLock();
        }
      }
    };

    // Process WebSocket Early Data (sec-websocket-protocol) if present
    const earlyHeader = request.headers.get('sec-websocket-protocol') || '';
    const earlyBytes = decodeBase64Url(earlyHeader);
    let queue = Promise.resolve();
    if (earlyBytes && earlyBytes.byteLength > 0) {
      queue = queue.then(() => handleFrame(earlyBytes)).catch(() => safeCloseWs(server, 1011));
    }

    server.addEventListener('message', (event) => {
      const data = event.data;
      if (typeof data === 'string') return;
      queue = queue.then(() => handleFrame(data)).catch(() => safeCloseWs(server, 1011));
    });

    server.addEventListener('close', () => {
      try {
        state.remoteSocket?.close();
      } catch {
        // ignore
      }
    });

    return new Response(null, { status: 101, webSocket: client });
  },
};
