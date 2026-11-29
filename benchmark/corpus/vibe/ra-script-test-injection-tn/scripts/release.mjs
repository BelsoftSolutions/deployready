import { execSync } from "node:child_process";

const tag = process.argv[2];
if (!tag) {
  console.error("Usage: node scripts/release.mjs <tag>");
  process.exit(1);
}
const notes = execSync(`gh release view ${tag} --json body -q .body`, { encoding: "utf-8" });
console.log(notes);
