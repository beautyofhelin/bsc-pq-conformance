import path from "node:path";
import { build } from "esbuild";

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");

await build({
  entryPoints: [path.join(ROOT, "src", "pq-browser-entry.mjs")],
  bundle: true,
  minify: true,
  format: "esm",
  target: ["es2022"],
  outfile: path.join(ROOT, "web", "pq-bundle.js"),
});

console.log("Bundled web/pq-bundle.js successfully.");
