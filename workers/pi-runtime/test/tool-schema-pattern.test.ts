import { describe, expect, it } from "vitest";

import { createPiAgentCoreFactory } from "../src/pi-agent-core-adapter.ts";
import {
  MAXIMUM_TOOL_SCHEMA_PATTERN_LENGTH,
  findUnsafeSchemaPattern,
  lintToolSchemaPattern,
} from "../src/tool-schema-pattern.ts";
import { CONFIGURATION } from "./genesis-fixtures.ts";

const rejected: ReadonlyArray<readonly [string, string]> = [
  ["^(a+)+$", "nests a repetition inside an unbounded repetition"],
  ["(a*)*", "nests a repetition inside an unbounded repetition"],
  ["(x+x+)+y", "nests a repetition inside an unbounded repetition"],
  ["^(\\w+\\s?)*$", "nests a repetition inside an unbounded repetition"],
  ["(.*a){20}", "nests a repetition inside an unbounded repetition"],
  ["(.+-)*", "nests a repetition inside an unbounded repetition"],
  ["^(-?[a-z]+)*$", "nests a repetition inside an unbounded repetition"],
  ["(a{1,30}){1,30}", "nests repetitions too deeply"],
  ["(a|a)*", "repeats an alternation whose branches may overlap"],
  ["(a|ab)*", "repeats an alternation whose branches may overlap"],
  ["(\\d|[0-9]){1,8}", "repeats an alternation whose branches may overlap"],
  ["(\\d+)\\1", "uses a backreference"],
  ["(?<x>a)\\k<x>", "uses a backreference"],
  ["(a", "is not a valid Unicode-mode regular expression"],
  ["a".repeat(MAXIMUM_TOOL_SCHEMA_PATTERN_LENGTH + 1), "is too long"],
];

const accepted = [
  "^[a-z0-9._%+-]+@[a-z0-9.-]+\\.[a-z]{2,}$",
  "^\\d{4}-\\d{2}-\\d{2}$",
  "^((\\d{1,3})\\.){3}\\d{1,3}$",
  "^([0-9a-f]{1,4}:){7}[0-9a-f]{1,4}$",
  "^[A-Za-z0-9_-]{1,64}$",
  "^(com|org|net)$",
  "^(?:a|b|c)+$",
  "^(?<year>\\d{4})$",
  "^\\p{L}+$",
  "^[^/]+(/[^/]+)*$",
  "^([a-z]+-)*[a-z]+$",
  "^(\\.[a-z]+)+$",
  "^(?!.*\\.\\.)[a-z.]+$",
  "^https?://[^\\s]+$",
  "^\u{1F600}+$",
];

describe("tool schema pattern lint", () => {
  it.each(rejected)("rejects %s", (pattern, reason) => {
    expect(() => lintToolSchemaPattern(pattern)).toThrow(reason);
  });

  it.each(accepted)("accepts %s", (pattern) => {
    expect(() => lintToolSchemaPattern(pattern)).not.toThrow();
  });

  it("finds patterns anywhere in a schema and skips data keywords", () => {
    expect(findUnsafeSchemaPattern({ type: "object", properties: { name: { type: "string", pattern: "^[a-z]+$" } } }))
      .toBeUndefined();
    expect(findUnsafeSchemaPattern({ type: "object", properties: { name: { type: "string", pattern: "^(a+)+$" } } }))
      .toBe("/properties/name/pattern");
    expect(findUnsafeSchemaPattern({ anyOf: [{ type: "null" }, { items: { pattern: "(a|a)*" } }] }))
      .toBe("/anyOf/1/items/pattern");
    expect(findUnsafeSchemaPattern({ type: "object", patternProperties: { "^(a+)+$": { type: "string" } } }))
      .toBe("/patternProperties");
    expect(findUnsafeSchemaPattern({ $defs: { "a/b": { pattern: "(a*)*" } } })).toBe("/$defs/a~1b/pattern");
    // Instance data is not a schema, even when it looks like one.
    expect(findUnsafeSchemaPattern({ const: { pattern: "(a*)*" }, default: { pattern: "(a*)*" },
      enum: [{ pattern: "(a*)*" }], examples: [{ pattern: "(a*)*" }] })).toBeUndefined();
    // A property named like a data keyword is still a schema.
    expect(findUnsafeSchemaPattern({ properties: { default: { type: "string", pattern: "(a*)*" } } }))
      .toBe("/properties/default/pattern");
  });

  it("refuses a tool whose schema pattern can backtrack exponentially when the configuration is built", () => {
    const tool = CONFIGURATION.tools[0]!;
    const configuration = (pattern: string) => ({ ...CONFIGURATION, tools: [{ ...tool,
      parameters: { type: "object", properties: { text: { type: "string", pattern } } } }] });
    expect(() => createPiAgentCoreFactory(configuration("^(a+)+$"))).toThrow(expect.objectContaining({
      code: "INVALID_CONFIGURATION",
      message: "piAgentCore.configuration.tools[0].parameters has a pattern that can backtrack excessively",
    }));
    expect(() => createPiAgentCoreFactory(configuration("^[a-z]+$"))).not.toThrow();
  });
});
