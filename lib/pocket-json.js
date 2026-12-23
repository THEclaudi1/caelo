// Validate the JSON grammar with the platform parser. Then inspect member
// names before trusting the parsed object, since JSON.parse keeps only the last.
export function parseDocument(bytes) {
  const text = new TextDecoder("utf-8", {fatal:true}).decode(bytes);
  const data = JSON.parse(text);
  const stack = [];
  for (let i=0; i<text.length; i++) {
    const ch = text[i];
    if (ch === "{" || ch === "[") {
      if (stack.length >= 128) throw new Error("Document too deep");
      stack.push(ch === "{" ? new Set() : null);
    } else if (ch === "}" || ch === "]") {
      stack.pop();
    } else if (ch === '"') {
      const start=i;
      while (++i<text.length && text[i] !== '"') if (text[i] === "\\") i++;
      let after=i+1;
      while (after<text.length && " \r\n\t".includes(text[after])) after++;
      if (text[after] !== ":") continue;
      const keys = stack.at(-1);
      const key = JSON.parse(text.slice(start,i+1));
      if (keys.has(key)) throw new Error("Duplicate member");
      keys.add(key);
    }
  }
  return data;
}
