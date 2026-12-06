import { cpSync, existsSync, mkdirSync, readdirSync } from "node:fs";
if (existsSync("src/packs")) {
  mkdirSync("dist/packs", { recursive: true });
  for (const f of readdirSync("src/packs").filter((f) => f.endsWith(".yaml"))) cpSync(`src/packs/${f}`, `dist/packs/${f}`);
}
