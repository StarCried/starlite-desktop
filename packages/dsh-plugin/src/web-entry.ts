interface WebEntry {
  open: boolean;
  url: string;
}

export interface WebEntryContext {
  get?(name: string): unknown;
  emit?(server: object, event: "webserver/entry-url", base: string, entries: WebEntry[]): void;
}

/** Ask the active Host for a fresh browser handoff. Entry URLs can carry a login token. */
export function resolveWebEntry(context: WebEntryContext): URL {
  const server = context.get?.("webServer") as {host?: string; port?: number; protocol?: string} | undefined;
  const port = server?.port;
  if (server?.host !== "127.0.0.1" || typeof port !== "number" || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw Error("DSH Web UI unavailable");
  }
  const protocol = server.protocol ?? "http:";
  if (protocol !== "http:" && protocol !== "https:") throw Error("DSH Web UI unavailable");
  const base = new URL(`${protocol}//127.0.0.1:${port}/`);
  const connection = context.get?.("connection") as {authenticatedUrl?(base: string): string} | undefined;
  let entry: string | undefined;
  if (typeof connection?.authenticatedUrl === "function") {
    entry = connection.authenticatedUrl(base.href);
  } else {
    // DSH 0.3 isolates entry providers by WebServer instance.
    const entries: WebEntry[] = [];
    context.emit?.(server, "webserver/entry-url", base.href, entries);
    entry = entries.find(item => item?.open === true)?.url;
  }
  const target = typeof entry === "string" ? URL.parse(entry) : null;
  if (!target || target.origin !== base.origin || target.pathname !== "/" || target.username || target.password) {
    throw Error("DSH Web UI unavailable");
  }
  return target;
}
