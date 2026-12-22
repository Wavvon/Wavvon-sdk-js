import { describe, expect, it } from "vitest";
import { HubError } from "../src/index.js";

describe("HubError", () => {
  it("reads the refusal's code and values off the headers", () => {
    const headers = new Headers({
      "x-wavvon-error-code": "channel_already_exists",
      "x-wavvon-error-args": '["citt\\u00e0"]',
    });
    const e = new HubError(409, "Channel 'città' already exists", headers);
    expect(e.code).toBe("channel_already_exists");
    expect(e.args).toEqual(["città"]);
  });

  it("has no code from a hub that sends none", () => {
    const e = new HubError(404, "Channel not found", new Headers());
    expect(e.code).toBeUndefined();
    expect(e.args).toEqual([]);
    expect(new HubError(400, "bad", new Headers({ "x-wavvon-error-args": "{" })).args).toEqual([]);
  });
});
