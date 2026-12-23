import {mkdir, readdir, readFile, writeFile} from "node:fs/promises";
import {createHash} from "node:crypto";
import {dirname, join, resolve} from "node:path";
import {fileURLToPath} from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const args = process.argv.slice(2);
if (args.length !== 1 || !args[0] || args[0].startsWith("-")) {
  console.error("Usage: node scripts/build-pocket-preview.mjs <new-output-path>");
  process.exitCode = 64;
} else {
  try {
    const files = new Map();
    for (const [directory, pattern] of [["lib", /^pocket-.*\.js$/], ["docs", /^pocket-.*\.md$/]]) {
      for (const entry of await readdir(join(root, directory), {withFileTypes:true})) {
        if (entry.isFile() && pattern.test(entry.name)) {
          const path = `${directory}/${entry.name}`;
          files.set(path, await readFile(join(root, path)));
        }
      }
    }
    for (const path of ["docs/pocket-github.mjs", "plugins/caelo/skills/pocket/SKILL.md", "LICENSE"]) {
      files.set(path, await readFile(join(root, path)));
    }
    const metadata = {
      name:"caelo", version:"0.1.0",
      description:"Review a sanitized Caelo Pocket summary and distinguish failed controls from missing evidence."
    };
    const json = value => Buffer.from(JSON.stringify(value, null, 2) + "\n");
    files.set(".claude-plugin/marketplace.json", json({
      name:"irthlabs-local", owner:{name:"Irth Labs"},
      metadata:{description:"Local Irth Labs tools for reviewing defensive security evidence."},
      plugins:[{...metadata,source:"./plugins/caelo",category:"security"}]
    }));
    files.set("plugins/caelo/.claude-plugin/plugin.json", json({
      ...metadata, displayName:"Caelo", icon:"./.claude-plugin/icon.png", author:{name:"Irth Labs"},
      homepage:"https://caelo.sh", license:"MIT", keywords:["security","defensive-review"]
    }));
    files.set("plugins/caelo/.claude-plugin/icon.png", await readFile(join(root,"scripts/pocket-assets/icon.png")));
    files.set("plugins/caelo/LICENSE",files.get("LICENSE"));
    files.set("plugins/caelo/README.md",Buffer.from(
      "# Caelo\n\nUse /caelo:pocket with a sanitized review summary only. This manual skill interprets the output of the separate offline reviewer. It runs no scanners, commands or file reads. Review any information before sharing it with a model. Never paste original evidence or credentials.\n"));
    files.set("bin/caelo.js", Buffer.from(`#!/usr/bin/env node
import {runPocketReview} from "../lib/pocket-review.js";
const [command, ...args] = process.argv.slice(2);
if (command !== "pocket") {
  console.error("Usage: node bin/caelo.js pocket --help");
  process.exitCode = 64;
} else {
  process.exitCode = await runPocketReview(args);
}
`));
    files.set("package.json", Buffer.from(JSON.stringify({
      name:"caelo-pocket", version:metadata.version, private:true,
      description:"Offline security evidence reviewer by Irth Labs", type:"module",
      engines:{node:">=18"}, bin:{caelo:"bin/caelo.js"}, license:"MIT"
    }, null, 2) + "\n"));
    files.set("README.md", Buffer.from(`# Caelo Pocket 0.1.0

Review existing security reports and test records locally with Node.js 18 or newer. No packages to install.

From the extracted folder, run node check-install.mjs to check the files and exercise the reviewer with synthetic data. Run the help command for a list of review modes. To render a private report, set REVISION to the full trusted commit ID and provide the evidence packet as bundle.json.

\`\`\`sh
node bin/caelo.js pocket --help
node bin/caelo.js pocket bundle --revision "$REVISION" --html < bundle.json > review.html
\`\`\`

The reviewer reads supplied JSON from standard input. It makes no network requests, runs no scanners or tests, and does not inspect a target or authenticate evidence. A passing result describes supplied evidence only, not verified security or release approval. Review original reports and coverage independently. Keep reports and generated output private.

See docs/pocket-review.md for evidence formats and docs/pocket-controls.md for control attestations. The converter in docs/pocket-github.mjs reads supplied GitHub exports offline. The optional Claude Code plugin is in plugins/caelo. Its manual command is /caelo:pocket. The bundled catalog is local. Use one Caelo plugin at a time to avoid conflicting command names. For a session-only setup from this folder, run claude --plugin-dir ./plugins/caelo and invoke /caelo:pocket with the sanitized summary. Model use may transmit the summary to your chosen provider. Keep sensitive records out of chat.

The exit codes are 0 for supplied evidence passed, 1 for review required, 2 for incomplete evidence and 64 for invalid usage. SHA256SUMS lists SHA-256 hashes of every other included file using sorted relative paths. This package is private and has no lifecycle scripts.
`));
    files.set("check-install.mjs", await readFile(join(root,"scripts/pocket-assets/check-install.mjs")));
    const paths = [...files.keys()].sort();
    const sums = paths.map(path => `${createHash("sha256").update(files.get(path)).digest("hex")}  ${path}\n`).join("");
    files.set("SHA256SUMS", Buffer.from(sums));
    const output = resolve(args[0]);
    // A non-recursive mkdir is the exclusive creation gate, including for empty directories.
    await mkdir(output);
    for (const [path, content] of files) {
      await mkdir(dirname(join(output, path)), {recursive:true});
      await writeFile(join(output, path), content, {flag:"wx"});
    }
    console.log(`Created Caelo Pocket: ${output}`);
  } catch (error) {
    console.error(`Pocket build failed: ${error.code || error.message}`);
    process.exitCode = 1;
  }
}
