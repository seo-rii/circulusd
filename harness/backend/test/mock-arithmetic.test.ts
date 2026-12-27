import assert from "node:assert/strict";
import { test } from "node:test";

import { planToolCall } from "../src/providers/mock.ts";
import { evaluateArithmetic } from "../src/tools.ts";

test("mock calculator preserves unary signs, grouped operands and negative powers", () => {
  for (const [prompt, expression, expected] of [
    ["-2^2 계산해줘", "-2^2", -4],
    ["calculate -(1+2)*3.", "-(1+2)*3", -9],
    ["2^-1", "2^-1", 0.5],
    ["1.25 * -2", "1.25 * -2", -2.5],
    ["(-3) + (+4)", "(-3) + (+4)", 1],
    ["문제 1: 12*(3+4) 계산해줘", "12*(3+4)", 84],
    ["2. **-2^2**", "-2^2", -4],
    ["calculate 2+3 (please)", "2+3", 5],
    ["2+3 - explain", "2+3", 5],
    ["**-(2+3)** (풀이도 부탁해)", "-(2+3)", -5],
  ] as const) {
    const plan = planToolCall(prompt);
    assert.deepEqual(plan, { name: "calculator", arguments: { expression } }, prompt);
    assert.equal(evaluateArithmetic(expression), expected);
  }
});

test("numbers and unary signs alone do not select the calculator", () => {
  for (const prompt of ["-2", "temperature: -12.5", "3 dogs, 2 cats", "()", "(-1)"]) {
    assert.equal(planToolCall(prompt), null, prompt);
  }
  assert.equal(planToolCall("echo -2^2")?.name, "echo");
  assert.equal(planToolCall("python: print(2 ** -1)")?.name, "python");
});
