import assert from "node:assert/strict";
import { test } from "node:test";

import plugin from "../index.ts";

test("plugin stub resolves and exposes the guardrails id", () => {
  assert.equal(plugin.id, "opencode-guardrails");
  assert.equal(typeof plugin.setup, "function");
});
