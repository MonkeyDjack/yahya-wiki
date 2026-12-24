// Сборка vendor/lucide-icons.js — только те иконки Lucide, что реально есть в коде «Склада ХОЗ».
// Запуск (Node.js), из папки warehouse-training:
//   curl -sSfL -o lucide.min.js https://unpkg.com/lucide@1.52.0/dist/umd/lucide.min.js
//   node vendor/make-icons.js lucide.min.js > vendor/lucide-icons.js
//   (lucide.min.js потом удалить; sha384 этого файла:
//    SSRIJfpvnhji4rCcULgpNXRJjQ9P/odU9OaWxSumsZiokvJ7zAu4PGQVWyWxTG3u)
// Список иконок ищется сам: все строки вида "kebab-case" в *.jsx, data.js и count-data.js,
// у которых в Lucide есть иконка с таким именем. Лишние слова (ghost, scroll, grid…) отсеяны ниже.
const fs = require("fs"), vm = require("vm"), path = require("path");
const lucidePath = process.argv[2];
if (!lucidePath) { console.error("usage: node vendor/make-icons.js lucide.min.js > vendor/lucide-icons.js"); process.exit(1); }
const root = path.join(__dirname, "..");
const SRC = ["ui.jsx", "Home.jsx", "Guide.jsx", "Catalog.jsx", "ProductSheet.jsx", "Search.jsx", "Count.jsx", "app.jsx", "data.js", "count-data.js"];
// слова из стилей и ключей, которые совпали с именами иконок, но иконками не являются
const NOT_ICONS = new Set(["ghost", "scroll", "grid", "pointer", "ellipsis", "move", "zoom-in"]);

const ctx = {}; ctx.globalThis = ctx; ctx.self = ctx;
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(lucidePath, "utf8"), ctx);
const L = ctx.lucide;
const version = (fs.readFileSync(lucidePath, "utf8").match(/lucide v([\d.]+)/) || [])[1] || "?";

const words = new Set();
for (const f of SRC) {
  const s = fs.readFileSync(path.join(root, f), "utf8");
  for (const m of s.matchAll(/["']([a-z][a-z0-9]*(?:-[a-z0-9]+)*)["']/g)) words.add(m[1]);
}
const pascal = (n) => n.split("-").map((s) => s.charAt(0).toUpperCase() + s.slice(1)).join("");
const nodes = new Map();   // node -> каноническое имя (первое по алфавиту среди совпавших)
const names = [];          // [PascalName, node]
for (const w of [...words].sort()) {
  if (NOT_ICONS.has(w)) continue;
  const p = pascal(w);
  const node = L.icons && L.icons[p];
  if (!Array.isArray(node)) continue;
  names.push([p, node]);
  if (!nodes.has(node)) nodes.set(node, p);
}

let out = "";
out += "/* Lucide v" + version + " (ISC license, https://lucide.dev) — только иконки «Склада ХОЗ».\n";
out += "   СОБРАНО vendor/make-icons.js — руками не править. Тот же API, что у полной библиотеки:\n";
out += "   window.lucide.icons[PascalName] и window.lucide.createElement(iconNode). */\n";
out += "(function () {\n";
out += "  var defaultAttributes = " + JSON.stringify({ xmlns: "http://www.w3.org/2000/svg", width: 24, height: 24, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": 2, "stroke-linecap": "round", "stroke-linejoin": "round" }) + ";\n";
out += "  function createSVGElement(n) {\n";
out += "    var el = document.createElementNS(\"http://www.w3.org/2000/svg\", n[0]);\n";
out += "    Object.keys(n[1]).forEach(function (k) { el.setAttribute(k, String(n[1][k])); });\n";
out += "    (n[2] || []).forEach(function (c) { el.appendChild(createSVGElement(c)); });\n";
out += "    return el;\n";
out += "  }\n";
out += "  function createElement(iconNode, customAttrs) {\n";
out += "    return createSVGElement([\"svg\", Object.assign({}, defaultAttributes, customAttrs || {}), iconNode]);\n";
out += "  }\n";
out += "  var icons = {};\n";
for (const [node, p] of nodes) out += "  icons." + p + " = " + JSON.stringify(node) + ";\n";
for (const [p, node] of names) if (nodes.get(node) !== p) out += "  icons." + p + " = icons." + nodes.get(node) + ";\n";
out += "  window.lucide = { icons: icons, createElement: createElement };\n";
out += "})();\n";
process.stdout.write(out);
console.error("icons: " + names.map((x) => x[0]).join(", "));
