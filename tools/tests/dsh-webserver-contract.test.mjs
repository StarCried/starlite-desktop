import {describe, expect, it} from "vitest";
import {webEntryContract, webServerContract} from "../dsh-webserver-contract.mjs";

const declaration = port => `get port(): ${port}; get host(): Config['host'];`;

describe("DSH loopback listener declaration contract", () => {
  it("requires a synchronous browser handoff with an explicit open flag or the legacy API", () => {
    const server = "interface WebEntryUrl {readonly url: string; readonly open: boolean;} 'webserver/entry-url'(baseUrl: string, entries: WebEntryUrl[]): void;";
    expect(webEntryContract(server, "")).toEqual([]);
    expect(webEntryContract("", "authenticatedUrl(baseUrl: string): string;")).toEqual([]);
    for (const drift of [server.replace("open:", "hidden:"), server.replace("void;", "Promise<void>;")]) {
      expect(webEntryContract(drift, "")).toEqual(["browser authentication URL"]);
    }
  });
  it.each(["number", "number | undefined"])("accepts the reviewed numeric port lifecycle (%s)", port => {
    expect(webServerContract(declaration(port))).toEqual([]);
  });
  it.each(["string", "number | null", "number | undefined | string", "Promise<number>", "any"])("rejects changed listener values (%s)", port => {
    expect(webServerContract(declaration(port))).toContain("loopback web server port");
  });
  it("requires both public getters, not similarly named methods or a missing source", () => {
    expect(webServerContract("port(): number; get host(): Config['host'];")).toContain("loopback web server port");
    expect(webServerContract("get port(): number;")).toEqual(["loopback web server host"]);
    expect(webServerContract(undefined)).toHaveLength(2);
  });
});
