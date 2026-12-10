import { execFile } from "node:child_process";
import * as http from "node:http";
import * as https from "node:https";
import * as net from "node:net";
import { Readable } from "node:stream";
import * as tls from "node:tls";

const PROXY_CONNECT_TIMEOUT_MS = 10_000;
const TLS_HANDSHAKE_TIMEOUT_MS = 15_000;
const REGISTRY_TIMEOUT_MS = 2_000;
const MAX_PROXY_URL_LENGTH = 2_048;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const NULL_BODY_STATUSES = new Set([204, 205, 304]);
const SUPPORTED_PROXY_PROTOCOLS = new Set(["http:", "https:", "socks5:", "socks5h:", "socks:"]);
const WINDOWS_PROXY_REG_KEY = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";

export interface WindowsSystemProxy {
  readonly enabled: boolean;
  readonly server: string;
  readonly override?: string;
}

export interface ProxyFetchOptions {
  readonly env?: NodeJS.ProcessEnv;
  readonly platform?: NodeJS.Platform;
  readonly directFetch?: typeof fetch;
  readonly readWindowsProxy?: (signal?: AbortSignal) => Promise<WindowsSystemProxy | undefined>;
  readonly connectTimeoutMs?: number;
  readonly tlsOptions?: Partial<tls.ConnectionOptions>;
}

class ProxyConnectError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "ProxyConnectError";
  }
}

/**
 * Create a fetch function for external model downloads that respects
 * HTTP(S)_PROXY / ALL_PROXY / NO_PROXY and Windows System Proxy settings
 * while keeping loopback traffic direct and preserving strict TLS and redirect checks.
 */
export function createProxyAwareFetch(options: ProxyFetchOptions = {}): typeof fetch {
  const env = options.env ?? process.env;
  const platform = options.platform ?? process.platform;
  const directFetch = options.directFetch ?? fetch;
  const readWindows = options.readWindowsProxy ?? readWindowsSystemProxy;
  const connectTimeoutMs = options.connectTimeoutMs ?? PROXY_CONNECT_TIMEOUT_MS;
  let windowsProxyPromise: Promise<WindowsSystemProxy | undefined> | undefined;

  const loadWindowsProxy = (signal?: AbortSignal): Promise<WindowsSystemProxy | undefined> => {
    if (platform !== "win32") return Promise.resolve(undefined);
    if (!windowsProxyPromise) {
      windowsProxyPromise = readWindows(signal).catch(error => {
        if (signal?.aborted) throw error;
        return undefined;
      });
    }
    return windowsProxyPromise;
  };

  return (async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const rawUrl = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const target = new URL(rawUrl);
    if (target.protocol !== "https:" && target.protocol !== "http:") {
      return directFetch(input, init);
    }
    if (isLoopbackHost(target.hostname)) {
      return directFetch(input, init);
    }

    const signal = init?.signal ?? undefined;
    signal?.throwIfAborted();

    const envResult = resolveEnvProxy(target, env);
    let proxy = envResult.proxy;
    if (!envResult.decided) {
      const windowsProxy = await loadWindowsProxy(signal);
      signal?.throwIfAborted();
      proxy = resolveWindowsProxy(target, windowsProxy);
    }

    if (!proxy) {
      return directFetch(input, init);
    }

    try {
      return await fetchViaProxy(target, proxy, init, connectTimeoutMs, options.tlsOptions);
    } catch (error) {
      if (error instanceof ProxyConnectError && !signal?.aborted) {
        return directFetch(input, init);
      }
      throw error;
    }
  }) as typeof fetch;
}

export function resolveProxyForUrl(
  target: URL,
  env: NodeJS.ProcessEnv,
  windowsProxy?: WindowsSystemProxy,
): URL | undefined {
  if (target.protocol !== "https:" && target.protocol !== "http:") return undefined;
  if (isLoopbackHost(target.hostname)) return undefined;
  const envResult = resolveEnvProxy(target, env);
  if (envResult.decided) return envResult.proxy;
  return resolveWindowsProxy(target, windowsProxy);
}

export function parseWindowsProxyRegistryOutput(stdout: string): WindowsSystemProxy | undefined {
  let enabled: boolean | undefined;
  let server = "";
  let override: string | undefined;
  for (const line of stdout.split(/\r?\n/u)) {
    const enableMatch = /^\s*ProxyEnable\s+REG_DWORD\s+(0x[0-9a-f]+|\d+)\s*$/iu.exec(line);
    if (enableMatch?.[1]) {
      enabled = Number.parseInt(enableMatch[1], enableMatch[1].toLowerCase().startsWith("0x") ? 16 : 10) !== 0;
      continue;
    }
    const serverMatch = /^\s*ProxyServer\s+REG_SZ\s+(.+?)\s*$/iu.exec(line);
    if (serverMatch?.[1]) {
      server = serverMatch[1].trim();
      continue;
    }
    const overrideMatch = /^\s*ProxyOverride\s+REG_SZ\s+(.+?)\s*$/iu.exec(line);
    if (overrideMatch?.[1]) {
      override = overrideMatch[1].trim();
    }
  }
  if (!enabled || !server) return undefined;
  return {
    enabled: true,
    server,
    ...(override ? { override } : {}),
  };
}

export function shouldBypassProxy(target: URL, rawList: string, delimiter: "," | ";" = ","): boolean {
  const host = stripIpv6Brackets(target.hostname.toLowerCase());
  const port = String(resolvePort(target));
  const pattern = delimiter === ";" ? /;/u : /[,;]/u;
  for (const rawEntry of rawList.split(pattern)) {
    const entry = rawEntry.trim().toLowerCase();
    if (!entry) continue;
    if (entry === "*") return true;
    if (entry === "<local>") {
      if (!host.includes(".")) return true;
      continue;
    }
    const { hostPattern, portPattern } = splitBypassHostPort(entry);
    if (!hostPattern) continue;
    if (portPattern && portPattern !== port) continue;
    if (hostPattern.includes("*")) {
      const regex = new RegExp(`^${escapeRegExpExceptWildcard(hostPattern)}$`, "u");
      if (regex.test(host)) return true;
      continue;
    }
    const domain = hostPattern.startsWith(".") ? hostPattern.slice(1) : hostPattern;
    if (!domain) continue;
    if (host === domain || host.endsWith(`.${domain}`)) return true;
  }
  return false;
}

function resolveEnvProxy(
  target: URL,
  env: NodeJS.ProcessEnv,
): { readonly decided: boolean; readonly proxy: URL | undefined } {
  const noProxy = readEnv(env, "NO_PROXY", "no_proxy");
  if (noProxy && shouldBypassProxy(target, noProxy, ",")) {
    return { decided: true, proxy: undefined };
  }
  const candidates =
    target.protocol === "https:"
      ? [
          readEnv(env, "HTTPS_PROXY", "https_proxy"),
          readEnv(env, "HTTP_PROXY", "http_proxy"),
          readEnv(env, "ALL_PROXY", "all_proxy"),
        ]
      : [
          readEnv(env, "HTTP_PROXY", "http_proxy"),
          readEnv(env, "ALL_PROXY", "all_proxy"),
        ];
  for (const raw of candidates) {
    if (raw !== undefined && raw.trim() !== "") {
      return { decided: true, proxy: parseProxyUrl(raw) };
    }
  }
  return { decided: false, proxy: undefined };
}

function resolveWindowsProxy(target: URL, windowsProxy: WindowsSystemProxy | undefined): URL | undefined {
  if (!windowsProxy || !windowsProxy.enabled || !windowsProxy.server.trim()) return undefined;
  if (windowsProxy.override && shouldBypassProxy(target, windowsProxy.override, ";")) return undefined;

  const rawServer = windowsProxy.server.trim();
  if (!rawServer.includes("=")) {
    return parseProxyUrl(rawServer);
  }

  const perScheme = new Map<string, string>();
  for (const segment of rawServer.split(";")) {
    const index = segment.indexOf("=");
    if (index <= 0) continue;
    const key = segment.slice(0, index).trim().toLowerCase();
    const value = segment.slice(index + 1).trim();
    if (key && value) perScheme.set(key, value);
  }

  const ordered =
    target.protocol === "https:"
      ? [
          perScheme.get("https"),
          perScheme.get("http"),
          perScheme.get("socks") ? ensureScheme(perScheme.get("socks")!, "socks5h://") : undefined,
        ]
      : [
          perScheme.get("http"),
          perScheme.get("socks") ? ensureScheme(perScheme.get("socks")!, "socks5h://") : undefined,
        ];
  for (const candidate of ordered) {
    if (!candidate) continue;
    const parsed = parseProxyUrl(candidate);
    if (parsed) return parsed;
  }
  return undefined;
}

function parseProxyUrl(raw: string): URL | undefined {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_PROXY_URL_LENGTH || /[\p{Cc}\s]/u.test(trimmed)) return undefined;
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//iu.test(trimmed) ? trimmed : `http://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    return undefined;
  }
  if (!SUPPORTED_PROXY_PROTOCOLS.has(parsed.protocol) || !parsed.hostname) return undefined;
  const port = resolvePort(parsed);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65_535) return undefined;
  return parsed;
}

function ensureScheme(raw: string, scheme: string): string {
  return /^[a-z][a-z0-9+.-]*:\/\//iu.test(raw) ? raw : `${scheme}${raw}`;
}

function readEnv(env: NodeJS.ProcessEnv, ...preferredNames: readonly string[]): string | undefined {
  for (const name of preferredNames) {
    const value = env[name];
    if (value !== undefined) return value;
  }
  const upper = new Set(preferredNames.map(name => name.toUpperCase()));
  for (const [key, value] of Object.entries(env)) {
    if (value !== undefined && upper.has(key.toUpperCase())) return value;
  }
  return undefined;
}

function readWindowsSystemProxy(signal?: AbortSignal): Promise<WindowsSystemProxy | undefined> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(abortError(signal));
      return;
    }
    execFile(
      "reg.exe",
      ["query", WINDOWS_PROXY_REG_KEY],
      {
        windowsHide: true,
        timeout: REGISTRY_TIMEOUT_MS,
        maxBuffer: 64 * 1024,
        ...(signal ? { signal } : {}),
      },
      (error, stdout) => {
        if (error) {
          if (signal?.aborted) reject(abortError(signal));
          else resolve(undefined);
          return;
        }
        resolve(parseWindowsProxyRegistryOutput(stdout));
      },
    );
  });
}

async function fetchViaProxy(
  target: URL,
  proxy: URL,
  init: RequestInit | undefined,
  connectTimeoutMs: number,
  tlsOptions?: Partial<tls.ConnectionOptions>,
): Promise<Response> {
  const signal = init?.signal ?? undefined;
  signal?.throwIfAborted();
  const method = (init?.method ?? "GET").toUpperCase();
  const redirectMode = init?.redirect ?? "manual";

  if (target.protocol === "http:" && (proxy.protocol === "http:" || proxy.protocol === "https:")) {
    return requestHttpOverHttpProxy(target, proxy, method, redirectMode, signal, connectTimeoutMs, tlsOptions);
  }

  const rawSocket =
    proxy.protocol === "http:" || proxy.protocol === "https:"
      ? await openHttpConnectTunnel(target, proxy, signal, connectTimeoutMs, tlsOptions)
      : await openSocks5Tunnel(target, proxy, signal, connectTimeoutMs);

  let transportSocket: net.Socket;
  if (target.protocol === "https:") {
    try {
      transportSocket = await upgradeToTls(rawSocket, target.hostname, signal, tlsOptions);
    } catch (error) {
      rawSocket.destroy();
      throw error;
    }
  } else {
    transportSocket = rawSocket;
  }

  return sendHttpOverSocket(target, transportSocket, method, redirectMode, signal);
}

function openHttpConnectTunnel(
  target: URL,
  proxy: URL,
  signal: AbortSignal | undefined,
  connectTimeoutMs: number,
  tlsOptions?: Partial<tls.ConnectionOptions>,
): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(abortError(signal));
      return;
    }
    const authority = `${formatHostForAuthority(target.hostname)}:${resolvePort(target)}`;
    const headers: http.OutgoingHttpHeaders = {
      Host: authority,
      "Proxy-Connection": "Keep-Alive",
    };
    const proxyAuth = buildProxyAuthorizationHeader(proxy);
    if (proxyAuth) headers["Proxy-Authorization"] = proxyAuth;

    const proxyHost = stripIpv6Brackets(proxy.hostname);
    const proxyPort = resolvePort(proxy);
    let settled = false;

    const req =
      proxy.protocol === "https:"
        ? https.request({
            host: proxyHost,
            port: proxyPort,
            method: "CONNECT",
            path: authority,
            headers,
            agent: false,
            rejectUnauthorized: true,
            ...(net.isIP(proxyHost) ? {} : { servername: proxyHost }),
            ...tlsOptions,
          })
        : http.request({
            host: proxyHost,
            port: proxyPort,
            method: "CONNECT",
            path: authority,
            headers,
            agent: false,
          });

    const timer = setTimeout(() => {
      fail(new ProxyConnectError("proxy CONNECT timed out"));
    }, connectTimeoutMs);
    timer.unref();

    const onAbort = () => {
      fail(abortError(signal!));
    };

    const cleanup = () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
    };

    const fail = (error: unknown) => {
      if (settled) return;
      settled = true;
      cleanup();
      req.destroy();
      reject(error);
    };

    signal?.addEventListener("abort", onAbort, { once: true });

    req.once("connect", (res, socket, head) => {
      if (settled) {
        socket.destroy();
        return;
      }
      if (res.statusCode !== 200) {
        socket.destroy();
        fail(new ProxyConnectError(`proxy CONNECT failed with status ${res.statusCode ?? 0}`));
        return;
      }
      settled = true;
      cleanup();
      if (head.length > 0) socket.unshift(head);
      resolve(socket);
    });

    req.once("error", error => {
      fail(signal?.aborted ? abortError(signal) : new ProxyConnectError("proxy CONNECT failed", { cause: error }));
    });

    req.end();
  });
}

async function openSocks5Tunnel(
  target: URL,
  proxy: URL,
  signal: AbortSignal | undefined,
  connectTimeoutMs: number,
): Promise<net.Socket> {
  const proxyHost = stripIpv6Brackets(proxy.hostname);
  const proxyPort = resolvePort(proxy);
  const timeoutSignal = AbortSignal.timeout(connectTimeoutMs);
  const handshakeSignal = signal ? AbortSignal.any([signal, timeoutSignal]) : timeoutSignal;

  const socket = await new Promise<net.Socket>((resolve, reject) => {
    if (handshakeSignal.aborted) {
      reject(
        signal?.aborted
          ? abortError(signal)
          : new ProxyConnectError("SOCKS5 proxy connection timed out"),
      );
      return;
    }
    let settled = false;
    const sock = net.connect({ host: proxyHost, port: proxyPort });
    const onAbort = () => {
      if (settled) return;
      settled = true;
      sock.destroy();
      reject(
        signal?.aborted
          ? abortError(signal)
          : new ProxyConnectError("SOCKS5 proxy connection timed out"),
      );
    };
    const cleanup = () => {
      handshakeSignal.removeEventListener("abort", onAbort);
    };
    handshakeSignal.addEventListener("abort", onAbort, { once: true });
    sock.once("connect", () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(sock);
    });
    sock.once("error", error => {
      if (settled) return;
      settled = true;
      cleanup();
      sock.destroy();
      reject(
        signal?.aborted
          ? abortError(signal)
          : new ProxyConnectError("SOCKS5 proxy connection failed", { cause: error }),
      );
    });
  });

  const reader = createSocketByteReader(socket);
  try {
    const hasAuth = Boolean(proxy.username || proxy.password);
    const greeting = hasAuth ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00]);
    await writeSocket(socket, greeting, handshakeSignal);
    const selection = await reader.readExact(2, handshakeSignal);
    if (selection[0] !== 0x05) throw new ProxyConnectError("invalid SOCKS5 greeting response");

    if (selection[1] === 0x02) {
      if (!hasAuth) throw new ProxyConnectError("SOCKS5 proxy requires authentication");
      const user = Buffer.from(decodeURIComponent(proxy.username), "utf8");
      const pass = Buffer.from(decodeURIComponent(proxy.password), "utf8");
      if (user.length === 0 || user.length > 255 || pass.length > 255) {
        throw new ProxyConnectError("invalid SOCKS5 credentials");
      }
      const authPacket = Buffer.concat([Buffer.from([0x01, user.length]), user, Buffer.from([pass.length]), pass]);
      await writeSocket(socket, authPacket, handshakeSignal);
      const authReply = await reader.readExact(2, handshakeSignal);
      if (authReply[0] !== 0x01 || authReply[1] !== 0x00) {
        throw new ProxyConnectError("SOCKS5 authentication failed");
      }
    } else if (selection[1] !== 0x00) {
      throw new ProxyConnectError("SOCKS5 proxy rejected authentication method");
    }

    const targetHost = stripIpv6Brackets(target.hostname);
    const targetPort = resolvePort(target);
    const portBytes = Buffer.alloc(2);
    portBytes.writeUInt16BE(targetPort, 0);

    let addressPayload: Buffer;
    if (net.isIP(targetHost) === 4) {
      const octets = targetHost.split(".").map(part => Number.parseInt(part, 10));
      addressPayload = Buffer.from([0x01, ...octets]);
    } else {
      const hostBytes = Buffer.from(targetHost, "ascii");
      if (hostBytes.length === 0 || hostBytes.length > 255) {
        throw new ProxyConnectError("invalid target host for SOCKS5");
      }
      addressPayload = Buffer.concat([Buffer.from([0x03, hostBytes.length]), hostBytes]);
    }

    await writeSocket(socket, Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), addressPayload, portBytes]), handshakeSignal);
    const replyHeader = await reader.readExact(4, handshakeSignal);
    if (replyHeader[0] !== 0x05 || replyHeader[1] !== 0x00) {
      throw new ProxyConnectError(`SOCKS5 CONNECT rejected with code ${replyHeader[1] ?? -1}`);
    }
    const atyp = replyHeader[3];
    if (atyp === 0x01) {
      await reader.readExact(6, handshakeSignal);
    } else if (atyp === 0x03) {
      const lenBuf = await reader.readExact(1, handshakeSignal);
      await reader.readExact((lenBuf[0] ?? 0) + 2, handshakeSignal);
    } else if (atyp === 0x04) {
      await reader.readExact(18, handshakeSignal);
    } else {
      throw new ProxyConnectError("invalid SOCKS5 reply address type");
    }

    reader.detach();
    return socket;
  } catch (error) {
    reader.detach();
    socket.destroy();
    if (signal?.aborted) throw abortError(signal);
    if (error instanceof ProxyConnectError) throw error;
    throw new ProxyConnectError("SOCKS5 handshake failed", { cause: error });
  }
}

function upgradeToTls(
  socket: net.Socket,
  hostname: string,
  signal: AbortSignal | undefined,
  tlsOptions?: Partial<tls.ConnectionOptions>,
): Promise<tls.TLSSocket> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      socket.destroy();
      reject(abortError(signal));
      return;
    }
    const bareHost = stripIpv6Brackets(hostname);
    let settled = false;
    const tlsSocket = tls.connect({
      socket,
      rejectUnauthorized: true,
      ...(net.isIP(bareHost) ? {} : { servername: bareHost }),
      ...tlsOptions,
    });

    const timer = setTimeout(() => {
      fail(new Error("TLS handshake over proxy timed out"));
    }, TLS_HANDSHAKE_TIMEOUT_MS);
    timer.unref();

    const onAbort = () => fail(abortError(signal!));

    const cleanup = () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
    };

    const fail = (error: unknown) => {
      if (settled) return;
      settled = true;
      cleanup();
      tlsSocket.destroy();
      reject(error);
    };

    signal?.addEventListener("abort", onAbort, { once: true });

    tlsSocket.once("secureConnect", () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(tlsSocket);
    });

    tlsSocket.once("error", error => {
      fail(signal?.aborted ? abortError(signal) : error);
    });
  });
}

function sendHttpOverSocket(
  target: URL,
  socket: net.Socket,
  method: string,
  redirectMode: RequestRedirect,
  signal: AbortSignal | undefined,
): Promise<Response> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      socket.destroy();
      reject(abortError(signal));
      return;
    }
    let settled = false;
    const req = http.request({
      method,
      host: stripIpv6Brackets(target.hostname),
      port: resolvePort(target),
      path: `${target.pathname}${target.search}`,
      createConnection: () => socket,
      headers: {
        Host: target.host,
        "User-Agent": "starlite-desktop",
        Accept: "*/*",
        Connection: "close",
      },
    });

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      cleanup();
      req.destroy(new Error("response headers timed out over proxy"));
      reject(new Error("response headers timed out over proxy"));
    }, TLS_HANDSHAKE_TIMEOUT_MS);
    timer.unref();

    const onAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      req.destroy(abortError(signal!));
      reject(abortError(signal!));
    };

    const cleanup = () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
    };

    signal?.addEventListener("abort", onAbort, { once: true });

    req.once("response", res => {
      if (settled) {
        res.destroy();
        return;
      }
      settled = true;
      cleanup();
      try {
        resolve(incomingMessageToResponse(res, req, redirectMode, signal));
      } catch (error) {
        res.destroy();
        req.destroy();
        reject(error);
      }
    });

    req.once("error", error => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(signal?.aborted ? abortError(signal) : error);
    });

    req.end();
  });
}

function requestHttpOverHttpProxy(
  target: URL,
  proxy: URL,
  method: string,
  redirectMode: RequestRedirect,
  signal: AbortSignal | undefined,
  connectTimeoutMs: number,
  tlsOptions?: Partial<tls.ConnectionOptions>,
): Promise<Response> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(abortError(signal));
      return;
    }
    const proxyHost = stripIpv6Brackets(proxy.hostname);
    const proxyPort = resolvePort(proxy);
    const headers: http.OutgoingHttpHeaders = {
      Host: target.host,
      "User-Agent": "starlite-desktop",
      Accept: "*/*",
      Connection: "close",
    };
    const proxyAuth = buildProxyAuthorizationHeader(proxy);
    if (proxyAuth) headers["Proxy-Authorization"] = proxyAuth;

    let settled = false;
    let connected = false;
    const req =
      proxy.protocol === "https:"
        ? https.request({
            host: proxyHost,
            port: proxyPort,
            method,
            path: target.href,
            headers,
            agent: false,
            rejectUnauthorized: true,
            ...(net.isIP(proxyHost) ? {} : { servername: proxyHost }),
            ...tlsOptions,
          })
        : http.request({
            host: proxyHost,
            port: proxyPort,
            method,
            path: target.href,
            headers,
            agent: false,
          });

    const timer = setTimeout(() => {
      if (settled || connected) return;
      settled = true;
      cleanup();
      req.destroy();
      reject(new ProxyConnectError("HTTP proxy connection timed out"));
    }, connectTimeoutMs);
    timer.unref();

    const onAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      req.destroy(abortError(signal!));
      reject(abortError(signal!));
    };

    const cleanup = () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
    };

    signal?.addEventListener("abort", onAbort, { once: true });

    req.once("socket", sock => {
      sock.once("connect", () => {
        connected = true;
        clearTimeout(timer);
      });
    });

    req.once("response", res => {
      if (settled) {
        res.destroy();
        return;
      }
      settled = true;
      cleanup();
      try {
        resolve(incomingMessageToResponse(res, req, redirectMode, signal));
      } catch (error) {
        res.destroy();
        req.destroy();
        reject(error);
      }
    });

    req.once("error", error => {
      if (settled) return;
      settled = true;
      cleanup();
      if (signal?.aborted) {
        reject(abortError(signal));
        return;
      }
      reject(connected ? error : new ProxyConnectError("HTTP proxy connection failed", { cause: error }));
    });

    req.end();
  });
}

function incomingMessageToResponse(
  res: http.IncomingMessage,
  req: http.ClientRequest,
  redirectMode: RequestRedirect,
  signal: AbortSignal | undefined,
): Response {
  const status = res.statusCode ?? 502;
  const headers = new Headers();
  for (let i = 0; i + 1 < res.rawHeaders.length; i += 2) {
    const name = res.rawHeaders[i];
    const value = res.rawHeaders[i + 1];
    if (name && value !== undefined) {
      headers.append(name, value);
    }
  }

  if (REDIRECT_STATUSES.has(status)) {
    res.resume();
    res.destroy();
    req.destroy();
    if (redirectMode === "error") {
      throw new TypeError("redirect rejected");
    }
    return new Response(null, { status, statusText: res.statusMessage ?? "", headers });
  }

  if (NULL_BODY_STATUSES.has(status)) {
    res.resume();
    res.destroy();
    req.destroy();
    return new Response(null, { status, statusText: res.statusMessage ?? "", headers });
  }

  if (signal) {
    const onAbort = () => {
      res.destroy(abortError(signal));
    };
    const cleanup = () => {
      signal.removeEventListener("abort", onAbort);
    };
    if (signal.aborted) {
      res.destroy(abortError(signal));
    } else {
      signal.addEventListener("abort", onAbort, { once: true });
      res.once("close", cleanup);
      res.once("end", cleanup);
      res.once("error", cleanup);
    }
  }

  const stream = Readable.toWeb(res) as ReadableStream<Uint8Array>;
  return new Response(stream, { status, statusText: res.statusMessage ?? "", headers });
}

function createSocketByteReader(socket: net.Socket): {
  readExact(length: number, signal: AbortSignal): Promise<Buffer>;
  detach(): void;
} {
  let buffered: Buffer = Buffer.alloc(0);
  let ended = false;
  let failure: unknown;
  let waiter: {
    readonly length: number;
    readonly resolve: (bytes: Buffer) => void;
    readonly reject: (error: unknown) => void;
    readonly cleanup: () => void;
  } | undefined;

  const flush = () => {
    if (!waiter) return;
    if (buffered.length >= waiter.length) {
      const current = waiter;
      waiter = undefined;
      current.cleanup();
      const out = buffered.subarray(0, current.length);
      buffered = buffered.subarray(current.length);
      current.resolve(out);
      return;
    }
    if (failure !== undefined) {
      const current = waiter;
      waiter = undefined;
      current.cleanup();
      current.reject(failure);
      return;
    }
    if (ended) {
      const current = waiter;
      waiter = undefined;
      current.cleanup();
      current.reject(new ProxyConnectError("proxy closed connection unexpectedly"));
    }
  };

  const onData = (chunk: Buffer) => {
    buffered = buffered.length === 0 ? chunk : Buffer.concat([buffered, chunk]);
    flush();
  };
  const onEnd = () => {
    ended = true;
    flush();
  };
  const onError = (error: Error) => {
    failure = error;
    flush();
  };

  socket.on("data", onData);
  socket.once("end", onEnd);
  socket.once("close", onEnd);
  socket.once("error", onError);

  return {
    readExact(length: number, signal: AbortSignal): Promise<Buffer> {
      if (length === 0) return Promise.resolve(Buffer.alloc(0));
      if (signal.aborted) return Promise.reject(abortError(signal));
      if (buffered.length >= length) {
        const out = buffered.subarray(0, length);
        buffered = buffered.subarray(length);
        return Promise.resolve(out);
      }
      if (failure !== undefined) return Promise.reject(failure);
      if (ended) return Promise.reject(new ProxyConnectError("proxy closed connection unexpectedly"));

      return new Promise((resolve, reject) => {
        const onAbort = () => {
          if (!waiter) return;
          const current = waiter;
          waiter = undefined;
          current.cleanup();
          current.reject(abortError(signal));
        };
        const cleanup = () => {
          signal.removeEventListener("abort", onAbort);
        };
        signal.addEventListener("abort", onAbort, { once: true });
        waiter = { length, resolve, reject, cleanup };
        flush();
      });
    },
    detach() {
      socket.pause();
      socket.removeListener("data", onData);
      socket.removeListener("end", onEnd);
      socket.removeListener("close", onEnd);
      socket.removeListener("error", onError);
      if (buffered.length > 0) {
        const leftover = buffered;
        buffered = Buffer.alloc(0);
        socket.unshift(leftover);
      }
    },
  };
}

function writeSocket(socket: net.Socket, bytes: Buffer, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) {
      reject(abortError(signal));
      return;
    }
    socket.write(bytes, error => {
      if (error) reject(error);
      else resolve();
    });
  });
}

function buildProxyAuthorizationHeader(proxy: URL): string | undefined {
  if (!proxy.username && !proxy.password) return undefined;
  let user: string;
  let pass: string;
  try {
    user = decodeURIComponent(proxy.username);
    pass = decodeURIComponent(proxy.password);
  } catch {
    throw new ProxyConnectError("invalid proxy credentials");
  }
  if (/[\r\n\0]/u.test(user) || /[\r\n\0]/u.test(pass)) {
    throw new ProxyConnectError("invalid proxy credentials");
  }
  return `Basic ${Buffer.from(`${user}:${pass}`, "utf8").toString("base64")}`;
}

function isLoopbackHost(hostname: string): boolean {
  const bare = stripIpv6Brackets(hostname.toLowerCase());
  return bare === "localhost" || bare.endsWith(".localhost") || bare === "::1" || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/u.test(bare);
}

function stripIpv6Brackets(hostname: string): string {
  return hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname;
}

function formatHostForAuthority(hostname: string): string {
  const bare = stripIpv6Brackets(hostname);
  return bare.includes(":") ? `[${bare}]` : bare;
}

function resolvePort(url: URL): number {
  if (url.port) return Number.parseInt(url.port, 10);
  if (url.protocol === "https:") return 443;
  if (url.protocol === "http:") return 80;
  return 1080;
}

function splitBypassHostPort(entry: string): { readonly hostPattern: string; readonly portPattern?: string } {
  if (entry.startsWith("[")) {
    const close = entry.indexOf("]");
    if (close > 0) {
      const hostPattern = entry.slice(1, close);
      const rest = entry.slice(close + 1);
      if (rest.startsWith(":")) return { hostPattern, portPattern: rest.slice(1) };
      return { hostPattern };
    }
  }
  const firstColon = entry.indexOf(":");
  const lastColon = entry.lastIndexOf(":");
  if (firstColon > 0 && firstColon === lastColon) {
    const portCandidate = entry.slice(lastColon + 1);
    if (/^\d+$/u.test(portCandidate)) {
      return { hostPattern: entry.slice(0, lastColon), portPattern: portCandidate };
    }
  }
  return { hostPattern: entry };
}

function escapeRegExpExceptWildcard(pattern: string): string {
  return pattern.replace(/[.+?^${}()|[\]\\]/gu, "\\$&").replace(/\*/gu, ".*");
}

function abortError(signal: AbortSignal): Error {
  return signal.reason instanceof Error ? signal.reason : new Error("request aborted");
}
