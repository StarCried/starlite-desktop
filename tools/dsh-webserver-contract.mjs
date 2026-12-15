export function webEntryContract(webServer, connection) {
  if (/authenticatedUrl\(baseUrl: string\): string;/u.test(connection)) return [];
  const source = webServer.replace(/\/\*[\s\S]*?\*\//gu, "");
  const entry = /interface\s+WebEntryUrl\s*\{([^}]*)\}/u.exec(source)?.[1] ?? "";
  if (/'webserver\/entry-url'\(baseUrl:\s*string,\s*entries:\s*WebEntryUrl\[\]\):\s*void;/u.test(source)
    && /\burl:\s*string;/u.test(entry) && /\bopen:\s*boolean;/u.test(entry)) return [];
  return ["browser authentication URL"];
}

/** Public listener declarations used by authenticated loopback Web navigation. */
export function webServerContract(source) {
  const requirements = [
    // Since DSH 0.2.1-rc.2, a listener explicitly has no port before bind.
    // The adapter already rejects an absent/non-integer port at runtime.
    ["loopback web server port", /get\s+port\(\):\s*number(?:\s*\|\s*undefined)?;/u],
    ["loopback web server host", /get\s+host\(\):\s*Config\['host'\];/u],
  ];
  return requirements.filter(([, pattern]) => !pattern.test(source ?? "")).map(([label]) => label);
}
