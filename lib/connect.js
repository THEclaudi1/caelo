// Emit a local, pinned launch command. No installer, shell wrapper or permission grants.
import { fileURLToPath } from "node:url";

const standard = ["amazon-q", "cline", "continue", "devin", "gemini", "jetbrains", "junie", "kiro", "windsurf"];
const choices = ["claude", "codex", "copilot", "cursor", ...standard, "opencode", "vscode", "zed", "generic"];
const usage = "usage: caelo connect <client>\nClients: " + choices.join(", ");

export function connect(client) {
  if (client === "--help" || client === "-h") {
    console.log(usage + "\nPrint settings from a persistent installation. Merge only the Caelo entry. No files are changed.");
    return 0;
  }
  if (!choices.includes(client)) {
    console.error(usage);
    return 64;
  }
  const command = process.execPath;
  const args = [fileURLToPath(new URL("../bin/caelo.js", import.meta.url)), "--mcp"];
  if (client === "codex") {
    console.log("[mcp_servers.caelo]\ncommand = " + JSON.stringify(command) + "\nargs = " + JSON.stringify(args));
    return 0;
  }
  const local = { command, args };
  let settings;
  if (client === "opencode") {
    settings = { mcp: { servers: { caelo: { type: "local", command: [command, ...args] } } } };
  } else if (client === "zed") {
    settings = { context_servers: { caelo: local } };
  } else if (client === "copilot") {
    settings = { mcpServers: { caelo: { type: "local", ...local } } };
  } else if (standard.includes(client)) {
    settings = { mcpServers: { caelo: local } };
  } else {
    settings = { [client === "vscode" ? "servers" : "mcpServers"]: { caelo: { type: "stdio", ...local } } };
  }
  console.log(JSON.stringify(settings, null, 2));
  return 0;
}
