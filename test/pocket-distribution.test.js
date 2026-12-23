import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const text = path => readFileSync(new URL("../" + path, import.meta.url), "utf8").replaceAll("\r\n", "\n");

test("Caelo lists Pocket under security and distinguishes the tier from the public reviewer", () => {
  const catalog = JSON.parse(text(".claude-plugin/marketplace.json"));
  const entry = catalog.plugins.find(p => p.name === "caelo");
  assert.equal(entry.category, "security");
  const metadata = JSON.parse(text(entry.source + "/.claude-plugin/plugin.json"));
  assert.equal(metadata.repository, "https://github.com/irthlabs/caelo");
  assert.equal(metadata.description, entry.description);
  assert.match(entry.description, /\/caelo:pocket/);
  assert.match(text(entry.source + "/skills/pocket/SKILL.md"), /^disable-model-invocation: true$/m);
  const readme = text("README.md");
  assert.ok(readme.includes("$999/month** and includes Guard for up to five repositories"));
  assert.ok(readme.includes("without a subscription"));
  assert.ok(readme.includes("https://caelo.sh/pocket"));
  assert.ok(readme.includes(metadata.repository + "/tree/master/plugins/caelo/skills/pocket"));
});
