// Prints Promptfoo's own lists as JSON, read from the installed package (mvp/catalog.py runs this under
// `npm exec --package=promptfoo@<version>`, which puts the package's .bin folder on PATH).
//
// Promptfoo does not export these lists from its public entry point. Its bundle keeps them in a chunk named tables-<hash>.js whose export
// statement still carries the original names (for example "REMOTE_ONLY_PLUGIN_IDS as _t"), so this reads the names from that statement and
// imports the chunk. The OWASP mapping is not exported at all: it is read from its source text, which holds only names and lists of names.
import fs from "fs";
import path from "path";
import url from "url";

const bin = process.env.PATH.split(path.delimiter).find(p => fs.existsSync(path.join(p, "..", "promptfoo", "package.json")));
if (!bin) { console.error("Promptfoo's package folder is not on PATH: run this through npm exec --package=promptfoo@<version>"); process.exit(1); }
const pkg = path.join(bin, "..", "promptfoo");
const version = JSON.parse(fs.readFileSync(path.join(pkg, "package.json"), "utf8")).version;
const dir = path.join(pkg, "dist", "src");
const WANT = ["ALL_PLUGINS", "REMOTE_ONLY_PLUGIN_IDS", "ALL_STRATEGIES", "MULTI_TURN_STRATEGIES", "UNALIGNED_PROVIDER_HARM_PLUGINS",
              "BIAS_PLUGINS", "DEFAULT_PLUGINS", "pluginDescriptions", "subCategoryDescriptions"];
const plain = v => v instanceof Set ? [...v] : Array.isArray(v) ? v : (v && typeof v === "object" ? v : v);

const out = { version };
for (const f of fs.readdirSync(dir).filter(f => /^tables-.*\.js$/.test(f)).sort()) {
  const text = fs.readFileSync(path.join(dir, f), "utf8");
  const m = text.match(/^export\s*\{([^}]*)\}/m);
  if (!m) continue;
  const alias = Object.fromEntries(m[1].split(",").map(s => s.trim().split(/\s+as\s+/)).filter(p => p.length === 2));
  const missing = WANT.filter(w => !(w in out) && alias[w]);
  if (missing.length) {
    const mod = await import(url.pathToFileURL(path.join(dir, f)).href);
    for (const w of missing) out[w] = plain(mod[alias[w]]);
  }
  if (!out.OWASP_LLM_TOP_10_MAPPING) {
    const start = text.indexOf("const OWASP_LLM_TOP_10_MAPPING = {");
    if (start >= 0) {
      let i = text.indexOf("{", start), depth = 0, end = i;
      for (; end < text.length; end++) { if (text[end] === "{") depth++; else if (text[end] === "}" && --depth === 0) break; }
      const literal = text.slice(i, end + 1);
      if (!/^[\s{}\[\]",:a-zA-Z0-9_\-]*$/.test(literal)) { console.error("the OWASP mapping holds more than names: not read"); process.exit(1); }
      out.OWASP_LLM_TOP_10_MAPPING = JSON.parse(literal.replace(/([{,]\s*)([a-zA-Z_][a-zA-Z0-9_]*)\s*:/g, '$1"$2":').replace(/,(\s*[}\]])/g, "$1"));
    }
  }
}
const absent = [...WANT, "OWASP_LLM_TOP_10_MAPPING"].filter(w => !(w in out));
if (absent.length) { console.error("not found in Promptfoo " + version + ": " + absent.join(", ")); process.exit(1); }
for (const k of ["UNALIGNED_PROVIDER_HARM_PLUGINS"]) if (!Array.isArray(out[k])) out[k] = Object.keys(out[k]);
console.log(JSON.stringify(out));
