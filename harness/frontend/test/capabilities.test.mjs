import assert from "node:assert/strict";
import test from "node:test";
import { frontend } from "./support/frontend.mjs";

test("the header names the python runtime the backend reports", () => {
  const app = frontend();
  assert.equal(app.describePython(undefined), "python: disabled");
  assert.equal(app.describePython({ mode: "disabled" }), "python: disabled");
  assert.equal(
    app.describePython({ mode: "circulusd-sandbox", launcher: "nsjail", distro: "Ubuntu" }),
    "python: circulusd sandboxd (nsjail, Ubuntu, no network)",
  );
  assert.equal(
    app.describePython({ mode: "pyodide", pyodide: "314.0.8", python: "3.14.2" }),
    "python: pyodide 314.0.8 (Python 3.14.2, Node permission model, network NOT isolated)",
  );
  assert.equal(app.describePython({ mode: "host" }), "python: HOST, no isolation");
  // A mode this UI does not know is shown as reported, never as a host or sandbox label.
  assert.equal(app.describePython({ mode: "something-new" }), "python: something-new");
});
