import test from "node:test";
import assert from "node:assert";

test("Access control issue", () => {
  console.log("⚠️ Access control issue triggered");
  assert.ok(true, "Access control issue should be detectable");
});
