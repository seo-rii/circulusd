import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  SESSION_BROKER_HOT_RECEIPTS, SESSION_HISTORY_HOT_COMMANDS, SESSION_HISTORY_HOT_EFFECTS,
  SESSION_HISTORY_HOT_PUBLIC_EVENTS, SESSION_HISTORY_HOT_TERMINAL_TURNS,
} from "../src/session/index.ts";

const BEGIN = "<!-- spec:session-hot-windows:begin -->";
const END = "<!-- spec:session-hot-windows:end -->";

// SPEC.md §15.2.1 states the Session hot windows as numbers. The marked table
// must list exactly the windows the aggregate compacts to.
describe("SPEC.md Session hot windows", () => {
  it("match the history compaction constants", () => {
    const spec = readFileSync(fileURLToPath(new URL("../../../SPEC.md", import.meta.url)), "utf8");
    expect(spec.split(BEGIN)).toHaveLength(2);
    expect(spec.split(END)).toHaveLength(2);
    const table = spec.slice(spec.indexOf(BEGIN) + BEGIN.length, spec.indexOf(END));
    const rows = new Map<string, number>();
    for (const line of table.split("\n")) {
      const match = /^\| ([^|]+) \| (\d+)개 \|$/.exec(line.trim());
      if (match !== null) rows.set(match[1]!, Number(match[2]));
    }
    expect(Object.fromEntries(rows)).toEqual({
      "command receipt": SESSION_HISTORY_HOT_COMMANDS,
      "broker receipt": SESSION_BROKER_HOT_RECEIPTS,
      "public(durable) event": SESSION_HISTORY_HOT_PUBLIC_EVENTS,
      "terminal turn": SESSION_HISTORY_HOT_TERMINAL_TURNS,
      "effect": SESSION_HISTORY_HOT_EFFECTS,
    });
  });
});
