import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import * as http from "node:http";
import * as https from "node:https";
import * as net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AddressInfo } from "node:net";
import type { Duplex } from "node:stream";
import { afterEach, describe, expect, it, vi } from "vitest";
import { prepareEmbeddedCompanion } from "../src/bootstrap.js";
import {
  createProxyAwareFetch,
  parseWindowsProxyRegistryOutput,
  resolveProxyForUrl,
  shouldBypassProxy,
  type WindowsSystemProxy,
} from "../src/proxy-fetch.js";

const cleanups: Array<() => Promise<void>> = [];

afterEach(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop();
    if (fn) await fn();
  }
});

function sha256(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function peFixture(): Buffer {
  const bytes = Buffer.alloc(256);
  const offset = 64;
  bytes.writeUInt16LE(0x5a4d);
  bytes.writeUInt32LE(offset, 0x3c);
  bytes.writeUInt32LE(0x00004550, offset);
  bytes.writeUInt16LE(0x8664, offset + 4);
  bytes.writeUInt16LE(112, offset + 20);
  bytes.writeUInt16LE(0x20b, offset + 24);
  bytes.writeUInt16LE(2, offset + 24 + 68);
  return bytes;
}

// Pure-Node minimal X.509 v3 self-signed certificate builder with SAN DNS names
// so HTTPS proxy tunnel tests verify real TLS handshakes without external binaries.
function createSelfSignedCert(dnsNames: readonly string[]): { key: string; cert: string } {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const spki = publicKey.export({ type: "spki", format: "der" }) as Buffer;

  const derLen = (len: number): Buffer => {
    if (len < 0x80) return Buffer.from([len]);
    const bytes: number[] = [];
    let remaining = len;
    while (remaining > 0) {
      bytes.unshift(remaining & 0xff);
      remaining >>= 8;
    }
    return Buffer.from([0x80 | bytes.length, ...bytes]);
  };
  const tag = (t: number, body: Buffer): Buffer => Buffer.concat([Buffer.from([t]), derLen(body.length), body]);
  const seq = (...items: Buffer[]): Buffer => tag(0x30, Buffer.concat(items));
  const set = (...items: Buffer[]): Buffer => tag(0x31, Buffer.concat(items));
  const oid = (nums: readonly number[]): Buffer => {
    const out: number[] = [nums[0]! * 40 + nums[1]!];
    for (let i = 2; i < nums.length; i += 1) {
      const value = nums[i]!;
      const chunks: number[] = [value & 0x7f];
      let v = value >> 7;
      while (v > 0) {
        chunks.unshift((v & 0x7f) | 0x80);
        v >>= 7;
      }
      out.push(...chunks);
    }
    return tag(0x06, Buffer.from(out));
  };
  const int = (bytes: Buffer): Buffer => {
    const prefixed = (bytes[0]! & 0x80) !== 0 ? Buffer.concat([Buffer.from([0x00]), bytes]) : bytes;
    return tag(0x02, prefixed);
  };
  const bitString = (bytes: Buffer): Buffer => tag(0x03, Buffer.concat([Buffer.from([0x00]), bytes]));
  const utf8 = (text: string): Buffer => tag(0x0c, Buffer.from(text, "utf8"));
  const utcTime = (date: Date): Buffer => {
    const pad = (n: number) => String(n).padStart(2, "0");
    const s = `${pad(date.getUTCFullYear() % 100)}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
    return tag(0x17, Buffer.from(s, "ascii"));
  };

  const ecdsaWithSha256 = seq(oid([1, 2, 840, 10045, 4, 3, 2]));
  const subject = seq(set(seq(oid([2, 5, 4, 3]), utf8(dnsNames[0] ?? "localhost"))));
  const now = Date.now();
  const validity = seq(utcTime(new Date(now - 60_000)), utcTime(new Date(now + 24 * 60 * 60_000)));
  const sanValue = seq(...dnsNames.map(name => tag(0x82, Buffer.from(name, "ascii"))));
  const extensions = tag(
    0xa3,
    seq(
      seq(oid([2, 5, 29, 19]), tag(0x01, Buffer.from([0xff])), tag(0x04, seq(tag(0x01, Buffer.from([0xff]))))),
      seq(oid([2, 5, 29, 17]), tag(0x04, sanValue)),
    ),
  );
  const tbs = seq(
    tag(0xa0, int(Buffer.from([0x02]))), // v3
    int(Buffer.from([0x01, 0x02, 0x03, 0x04])),
    ecdsaWithSha256,
    subject,
    validity,
    subject,
    spki,
    extensions,
  );
  const signature = sign("sha256", tbs, privateKey);
  const der = seq(tbs, ecdsaWithSha256, bitString(signature));
  const b64 = der.toString("base64").replace(/.{1,64}/gu, "$&\n");
  return {
    key: privateKey.export({ type: "pkcs8", format: "pem" }) as string,
    cert: `-----BEGIN CERTIFICATE-----\n${b64}-----END CERTIFICATE-----\n`,
  };
}

async function listenServer<T extends net.Server>(server: T): Promise<{ server: T; port: number }> {
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const address = server.address() as AddressInfo;
  cleanups.push(async () => {
    await new Promise<void>(resolve => {
      server.close(() => resolve());
    });
  });
  return { server, port: address.port };
}

async function startHttpsOrigin(
  tlsMaterial: { key: string; cert: string },
  handler: (req: http.IncomingMessage, res: http.ServerResponse) => void,
): Promise<{ port: number }> {
  const server = https.createServer({ key: tlsMaterial.key, cert: tlsMaterial.cert }, handler);
  const { port } = await listenServer(server);
  return { port };
}

async function startHttpConnectProxy(
  routeToPort: (authority: string) => number,
  options: { requiredAuth?: string; rejectStatus?: number } = {},
): Promise<{ port: number; authorities: string[]; authHeaders: Array<string | undefined> }> {
  const authorities: string[] = [];
  const authHeaders: Array<string | undefined> = [];
  const sockets = new Set<Duplex>();
  const server = http.createServer((_req, res) => {
    res.writeHead(405).end();
  });
  server.on("connect", (req, clientSocket, head) => {
    sockets.add(clientSocket);
    clientSocket.once("close", () => sockets.delete(clientSocket));
    const authority = req.url ?? "";
    authorities.push(authority);
    authHeaders.push(req.headers["proxy-authorization"]);
    if (options.rejectStatus) {
      clientSocket.write(`HTTP/1.1 ${options.rejectStatus} Rejected\r\n\r\n`);
      clientSocket.destroy();
      return;
    }
    if (options.requiredAuth && req.headers["proxy-authorization"] !== options.requiredAuth) {
      clientSocket.write("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
      clientSocket.destroy();
      return;
    }
    const targetPort = routeToPort(authority);
    const upstream = net.connect(targetPort, "127.0.0.1", () => {
      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head.length > 0) upstream.write(head);
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
    });
    sockets.add(upstream);
    upstream.once("close", () => sockets.delete(upstream));
    upstream.on("error", () => clientSocket.destroy());
    clientSocket.on("error", () => upstream.destroy());
  });
  const { port } = await listenServer(server);
  cleanups.push(async () => {
    for (const sock of sockets) sock.destroy();
  });
  return { port, authorities, authHeaders };
}

async function startSocks5Proxy(
  routeToPort: (host: string, port: number) => number,
  options: { username?: string; password?: string } = {},
): Promise<{ port: number; targets: Array<{ host: string; port: number; atyp: number }> }> {
  const targets: Array<{ host: string; port: number; atyp: number }> = [];
  const sockets = new Set<Duplex>();
  const server = net.createServer(client => {
    sockets.add(client);
    client.once("close", () => sockets.delete(client));
    let stage: "greeting" | "auth" | "request" | "tunnel" = "greeting";
    let buf: Buffer = Buffer.alloc(0);
    let upstream: net.Socket | undefined;

    const processBuffer = () => {
      while (true) {
        if (stage === "greeting") {
          if (buf.length < 2) return;
          const nMethods = buf[1]!;
          if (buf.length < 2 + nMethods) return;
          const methods = buf.subarray(2, 2 + nMethods);
          buf = buf.subarray(2 + nMethods);
          if (options.username !== undefined) {
            if (methods.includes(0x02)) {
              client.write(Buffer.from([0x05, 0x02]));
              stage = "auth";
              continue;
            }
            client.end(Buffer.from([0x05, 0xff]));
            return;
          }
          client.write(Buffer.from([0x05, 0x00]));
          stage = "request";
          continue;
        }
        if (stage === "auth") {
          if (buf.length < 2) return;
          const uLen = buf[1]!;
          if (buf.length < 2 + uLen + 1) return;
          const pLen = buf[2 + uLen]!;
          if (buf.length < 2 + uLen + 1 + pLen) return;
          const user = buf.subarray(2, 2 + uLen).toString("utf8");
          const pass = buf.subarray(3 + uLen, 3 + uLen + pLen).toString("utf8");
          buf = buf.subarray(3 + uLen + pLen);
          if (user !== options.username || pass !== (options.password ?? "")) {
            client.end(Buffer.from([0x01, 0x01]));
            return;
          }
          client.write(Buffer.from([0x01, 0x00]));
          stage = "request";
          continue;
        }
        if (stage === "request") {
          if (buf.length < 4) return;
          const atyp = buf[3]!;
          let host = "";
          let offset = 4;
          if (atyp === 0x01) {
            if (buf.length < 10) return;
            host = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
            offset = 8;
          } else if (atyp === 0x03) {
            if (buf.length < 5) return;
            const len = buf[4]!;
            if (buf.length < 5 + len + 2) return;
            host = buf.subarray(5, 5 + len).toString("ascii");
            offset = 5 + len;
          } else {
            client.destroy();
            return;
          }
          const targetPort = buf.readUInt16BE(offset);
          const leftover = buf.subarray(offset + 2);
          buf = Buffer.alloc(0);
          targets.push({ host, port: targetPort, atyp });
          stage = "tunnel";

          const routedPort = routeToPort(host, targetPort);
          upstream = net.connect(routedPort, "127.0.0.1", () => {
            client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
            if (leftover.length > 0) upstream!.write(leftover);
            upstream!.pipe(client);
            client.pipe(upstream!);
          });
          sockets.add(upstream);
          upstream.once("close", () => sockets.delete(upstream!));
          upstream.on("error", () => client.destroy());
          return;
        }
        return;
      }
    };

    client.on("data", chunk => {
      if (stage === "tunnel") return;
      buf = buf.length === 0 ? chunk : Buffer.concat([buf, chunk]);
      processBuffer();
    });
    client.on("error", () => upstream?.destroy());
  });
  const { port } = await listenServer(server);
  cleanups.push(async () => {
    for (const sock of sockets) sock.destroy();
  });
  return { port, targets };
}

describe("proxy configuration resolution", () => {
  it("resolves HTTPS_PROXY, HTTP_PROXY, and ALL_PROXY in standard priority order", () => {
    const github = new URL("https://github.com/StarCried/starlite/releases/download/v1/Weiguang.vrm");
    expect(
      resolveProxyForUrl(github, {
        HTTPS_PROXY: "http://127.0.0.1:7890",
        HTTP_PROXY: "http://127.0.0.1:8080",
      })?.href,
    ).toBe("http://127.0.0.1:7890/");
    expect(resolveProxyForUrl(github, { HTTP_PROXY: "127.0.0.1:7890" })?.href).toBe("http://127.0.0.1:7890/");
    expect(resolveProxyForUrl(github, { all_proxy: "socks5://127.0.0.1:7891" })?.href).toBe("socks5://127.0.0.1:7891");
    expect(resolveProxyForUrl(github, { Https_Proxy: "http://127.0.0.1:7897" })?.href).toBe("http://127.0.0.1:7897/");
  });

  it("always bypasses proxy for loopback addresses and respects NO_PROXY", () => {
    const env = {
      HTTPS_PROXY: "http://127.0.0.1:7890",
      HTTP_PROXY: "http://127.0.0.1:7890",
    };
    expect(resolveProxyForUrl(new URL("http://127.0.0.1:9974/v1/health"), env)).toBeUndefined();
    expect(resolveProxyForUrl(new URL("http://localhost:8080/model.vrm"), env)).toBeUndefined();
    expect(resolveProxyForUrl(new URL("http://[::1]:8080/model.vrm"), env)).toBeUndefined();

    const github = new URL("https://github.com/StarCried/starlite/releases/download/v1/Weiguang.vrm");
    const winProxy: WindowsSystemProxy = { enabled: true, server: "127.0.0.1:7897" };
    expect(resolveProxyForUrl(github, { ...env, NO_PROXY: "github.com" }, winProxy)).toBeUndefined();
    expect(resolveProxyForUrl(github, { NO_PROXY: ".github.com" }, winProxy)).toBeUndefined();
    expect(resolveProxyForUrl(github, { NO_PROXY: "*" }, winProxy)).toBeUndefined();
    expect(shouldBypassProxy(new URL("https://sub.github.com:8443/a"), "github.com:443", ",")).toBe(false);
    expect(shouldBypassProxy(new URL("https://sub.github.com:8443/a"), "github.com:8443", ",")).toBe(true);
  });

  it("parses Windows Internet Settings registry output including unified, per-scheme, and override rules", () => {
    const unified = parseWindowsProxyRegistryOutput(`
HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings
    ProxyEnable    REG_DWORD    0x1
    ProxyServer    REG_SZ    127.0.0.1:7897
    ProxyOverride    REG_SZ    localhost;127.*;*.local;<local>;*.internal.test
`);
    expect(unified).toEqual({
      enabled: true,
      server: "127.0.0.1:7897",
      override: "localhost;127.*;*.local;<local>;*.internal.test",
    });

    const github = new URL("https://github.com/StarCried/starlite/releases/download/v1/Weiguang.vrm");
    expect(resolveProxyForUrl(github, {}, unified)?.href).toBe("http://127.0.0.1:7897/");
    expect(resolveProxyForUrl(new URL("https://host.internal.test/a.vrm"), {}, unified)).toBeUndefined();
    expect(resolveProxyForUrl(new URL("https://intranet/a.vrm"), {}, unified)).toBeUndefined();

    const disabled = parseWindowsProxyRegistryOutput(`
    ProxyEnable    REG_DWORD    0x0
    ProxyServer    REG_SZ    127.0.0.1:7897
`);
    expect(disabled).toBeUndefined();

    const perScheme: WindowsSystemProxy = {
      enabled: true,
      server: "http=127.0.0.1:7890;https=127.0.0.1:7891;socks=127.0.0.1:7892",
    };
    expect(resolveProxyForUrl(github, {}, perScheme)?.href).toBe("http://127.0.0.1:7891/");

    const socksOnly: WindowsSystemProxy = {
      enabled: true,
      server: "socks=127.0.0.1:10808",
    };
    expect(resolveProxyForUrl(github, {}, socksOnly)?.href).toBe("socks5h://127.0.0.1:10808");
  });

  it("rejects malformed or unsafe proxy URLs cleanly", () => {
    const github = new URL("https://github.com/StarCried/starlite/releases/download/v1/Weiguang.vrm");
    expect(resolveProxyForUrl(github, { HTTPS_PROXY: "http://127.0.0.1:7890\r\nX-Injected: 1" })).toBeUndefined();
    expect(resolveProxyForUrl(github, { HTTPS_PROXY: "ftp://127.0.0.1:21" })).toBeUndefined();
    expect(resolveProxyForUrl(github, { HTTPS_PROXY: "not a valid proxy" })).toBeUndefined();
  });
});

describe("proxy-aware HTTPS downloads", () => {
  it("downloads a pinned GitHub Release VRM across a redirect through an HTTP CONNECT proxy", async () => {
    const tlsMaterial = createSelfSignedCert(["github.com", "release-assets.githubusercontent.com"]);
    const archive = Buffer.from("generated proxy-downloaded VRM bytes, no artwork");
    const assetPath = "/github-production-release-asset/42/Weiguang.vrm?sig=test";
    const assetOrigin = await startHttpsOrigin(tlsMaterial, (req, res) => {
      expect(req.headers.cookie).toBeUndefined();
      expect(req.headers.authorization).toBeUndefined();
      expect(req.headers["proxy-authorization"]).toBeUndefined();
      if (req.url === assetPath) {
        res.writeHead(200, { "Content-Length": String(archive.length), "Content-Type": "application/octet-stream" });
        res.end(archive);
        return;
      }
      res.writeHead(404).end();
    });
    const githubOrigin = await startHttpsOrigin(tlsMaterial, (_req, res) => {
      res.writeHead(302, { Location: `https://release-assets.githubusercontent.com${assetPath}` }).end();
    });

    const expectedAuth = `Basic ${Buffer.from("alice:s3cret", "utf8").toString("base64")}`;
    const proxy = await startHttpConnectProxy(
      authority => (authority.startsWith("github.com:") ? githubOrigin.port : assetOrigin.port),
      { requiredAuth: expectedAuth },
    );

    const root = await mkdtemp(join(tmpdir(), "starlite-proxy-bootstrap-"));
    cleanups.push(() => rm(root, { recursive: true, force: true }));
    const assets = join(root, "assets");
    const cache = join(root, "cache");
    await mkdir(assets);
    const exe = peFixture();
    const manifest = {
      schemaVersion: 2,
      version: "0.5.1",
      platform: "windows-x64",
      executable: { file: "starlite-desktop.exe", sha256: sha256(exe), bytes: exe.length },
      defaultModel: {
        title: "微光 v3.0",
        url: "https://github.com/StarCried/starlite/releases/download/weiguang-v3.0/Weiguang.vrm",
        sha256: sha256(archive),
        bytes: archive.length,
      },
    };
    await Promise.all([
      writeFile(join(assets, "starlite-desktop.exe"), exe),
      writeFile(join(assets, "LICENSE"), "BSD test notice"),
      writeFile(join(assets, "THIRD_PARTY_LICENSES.txt"), "generated dependency notice"),
      writeFile(join(assets, "manifest.json"), JSON.stringify(manifest)),
    ]);

    const proxyFetch = createProxyAwareFetch({
      env: { HTTPS_PROXY: `http://alice:s3cret@127.0.0.1:${proxy.port}` },
      platform: "linux",
      tlsOptions: { ca: tlsMaterial.cert },
    });

    const prepared = await prepareEmbeddedCompanion({
      assetDirectory: assets,
      cacheDirectory: cache,
      expectedVersion: "0.5.1",
      fetch: proxyFetch,
    });

    expect(prepared.defaultModelReady).toBe(true);
    expect(await readFile(join(prepared.executable, "..", "default-model.vrm"))).toEqual(archive);
    expect(proxy.authorities).toEqual([
      "github.com:443",
      "release-assets.githubusercontent.com:443",
    ]);
    expect(proxy.authHeaders).toEqual([expectedAuth, expectedAuth]);
  });

  it("uses Windows System Proxy when env proxy vars are absent and caches registry lookup across hops", async () => {
    const tlsMaterial = createSelfSignedCert(["github.com", "release-assets.githubusercontent.com"]);
    const body = Buffer.from("windows system proxy payload");
    const assetOrigin = await startHttpsOrigin(tlsMaterial, (_req, res) => {
      res.writeHead(200, { "Content-Length": String(body.length) });
      res.end(body);
    });
    const githubOrigin = await startHttpsOrigin(tlsMaterial, (_req, res) => {
      res.writeHead(302, { Location: "https://release-assets.githubusercontent.com/file.vrm" }).end();
    });
    const proxy = await startHttpConnectProxy(authority =>
      authority.startsWith("github.com:") ? githubOrigin.port : assetOrigin.port,
    );

    const readWindowsProxy = vi.fn(async (): Promise<WindowsSystemProxy> => ({
      enabled: true,
      server: `127.0.0.1:${proxy.port}`,
      override: "localhost;127.*;<local>",
    }));

    const proxyFetch = createProxyAwareFetch({
      env: {},
      platform: "win32",
      readWindowsProxy,
      tlsOptions: { ca: tlsMaterial.cert },
    });

    const first = await proxyFetch("https://github.com/StarCried/starlite/releases/download/v1/a.vrm", {
      method: "GET",
      redirect: "manual",
    });
    expect(first.status).toBe(302);
    expect(first.headers.get("location")).toBe("https://release-assets.githubusercontent.com/file.vrm");

    const second = await proxyFetch(first.headers.get("location")!, {
      method: "GET",
      redirect: "manual",
    });
    expect(second.status).toBe(200);
    expect(Buffer.from(await second.arrayBuffer())).toEqual(body);
    expect(readWindowsProxy).toHaveBeenCalledOnce();
    expect(proxy.authorities).toEqual(["github.com:443", "release-assets.githubusercontent.com:443"]);
  });

  it("supports SOCKS5 domain-name CONNECT tunnels with optional username/password authentication", async () => {
    const tlsMaterial = createSelfSignedCert(["github.com"]);
    const body = Buffer.from("socks5 tunneled vrm payload");
    const origin = await startHttpsOrigin(tlsMaterial, (_req, res) => {
      res.writeHead(200, { "Content-Length": String(body.length) });
      res.end(body);
    });
    const socks = await startSocks5Proxy(() => origin.port, { username: "u", password: "p" });

    const proxyFetch = createProxyAwareFetch({
      env: { ALL_PROXY: `socks5h://u:p@127.0.0.1:${socks.port}` },
      platform: "linux",
      tlsOptions: { ca: tlsMaterial.cert },
    });

    const response = await proxyFetch("https://github.com/StarCried/starlite/releases/download/v1/a.vrm", {
      method: "GET",
      redirect: "error",
    });
    expect(response.status).toBe(200);
    expect(Buffer.from(await response.arrayBuffer())).toEqual(body);
    expect(socks.targets).toEqual([{ host: "github.com", port: 443, atyp: 0x03 }]);
  });

  it("fails closed on untrusted TLS certificates over proxy without falling back to direct", async () => {
    const tlsMaterial = createSelfSignedCert(["github.com"]);
    const origin = await startHttpsOrigin(tlsMaterial, (_req, res) => {
      res.writeHead(200).end("secret");
    });
    const proxy = await startHttpConnectProxy(() => origin.port);
    const directFetch = vi.fn<typeof fetch>(async () => new Response("must not be called"));

    const proxyFetch = createProxyAwareFetch({
      env: { HTTPS_PROXY: `http://127.0.0.1:${proxy.port}` },
      platform: "linux",
      directFetch,
      // Intentionally omit `ca` so the self-signed certificate fails strict TLS verification.
    });

    await expect(
      proxyFetch("https://github.com/StarCried/starlite/releases/download/v1/a.vrm", {
        method: "GET",
        redirect: "manual",
      }),
    ).rejects.toThrow();
    expect(directFetch).not.toHaveBeenCalled();
  });

  it("falls back once to direct fetch when the configured proxy cannot be reached", async () => {
    // Allocate and immediately close a port so connecting to it yields ECONNREFUSED.
    const probe = net.createServer();
    await new Promise<void>(resolve => probe.listen(0, "127.0.0.1", () => resolve()));
    const deadPort = (probe.address() as AddressInfo).port;
    await new Promise<void>(resolve => probe.close(() => resolve()));

    const directFetch = vi.fn<typeof fetch>(async () => new Response("direct fallback ok", { status: 200 }));
    const proxyFetch = createProxyAwareFetch({
      env: { HTTPS_PROXY: `http://127.0.0.1:${deadPort}` },
      platform: "linux",
      directFetch,
    });

    const response = await proxyFetch("https://github.com/StarCried/starlite/releases/download/v1/a.vrm", {
      method: "GET",
      redirect: "manual",
    });
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("direct fallback ok");
    expect(directFetch).toHaveBeenCalledOnce();
  });

  it("rejects redirects when redirect mode is error and honors AbortSignal", async () => {
    const tlsMaterial = createSelfSignedCert(["example.test"]);
    const origin = await startHttpsOrigin(tlsMaterial, (_req, res) => {
      res.writeHead(302, { Location: "https://other.test/model.vrm" }).end();
    });
    const proxy = await startHttpConnectProxy(() => origin.port);

    const proxyFetch = createProxyAwareFetch({
      env: { HTTPS_PROXY: `http://127.0.0.1:${proxy.port}` },
      platform: "linux",
      tlsOptions: { ca: tlsMaterial.cert },
    });

    await expect(
      proxyFetch("https://example.test/character.vrm", { method: "GET", redirect: "error" }),
    ).rejects.toThrow(/redirect/i);

    const aborted = new AbortController();
    aborted.abort(new Error("cancelled by test"));
    await expect(
      proxyFetch("https://example.test/character.vrm", { method: "GET", redirect: "manual", signal: aborted.signal }),
    ).rejects.toThrow(/cancelled by test/);
  });

  it("aborts cleanly mid-stream over proxy and keeps loopback URLs direct even when proxy env is set", async () => {
    const tlsMaterial = createSelfSignedCert(["github.com"]);
    const origin = await startHttpsOrigin(tlsMaterial, (_req, res) => {
      res.writeHead(200, { "Content-Type": "application/octet-stream" });
      res.write(Buffer.from("first-chunk"));
      // Keep stream open until client aborts.
    });
    const proxy = await startHttpConnectProxy(() => origin.port);
    const directFetch = vi.fn<typeof fetch>(async () => new Response("loopback ok", { status: 200 }));

    const proxyFetch = createProxyAwareFetch({
      env: { HTTP_PROXY: `http://127.0.0.1:${proxy.port}` },
      platform: "linux",
      directFetch,
      tlsOptions: { ca: tlsMaterial.cert },
    });

    const loopback = await proxyFetch("http://127.0.0.1:18080/local.vrm", { method: "GET" });
    expect(await loopback.text()).toBe("loopback ok");
    expect(directFetch).toHaveBeenCalledOnce();
    expect(proxy.authorities).toEqual([]);

    const controller = new AbortController();
    const response = await proxyFetch("https://github.com/StarCried/starlite/releases/download/v1/stream.vrm", {
      method: "GET",
      redirect: "manual",
      signal: controller.signal,
    });
    const reader = response.body!.getReader();
    const first = await reader.read();
    expect(Buffer.from(first.value!).toString("utf8")).toBe("first-chunk");
    controller.abort(new Error("mid-stream abort"));
    await expect(reader.read()).rejects.toThrow();
    expect(proxy.authorities).toEqual(["github.com:443"]);
  });
});
