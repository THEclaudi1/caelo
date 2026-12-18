// Loads the fixers. Each list lives in its own file; a list that is not part of this build is empty.
import { existsSync } from "node:fs";

export async function loadFixers() {
  const all = [];
  for (const name of ["fixers-config.js", "fixers-code.js"]) {
    const url = new URL(name, import.meta.url);
    if (existsSync(url)) all.push(...(await import(url.href)).fixers);
  }
  return all;
}
