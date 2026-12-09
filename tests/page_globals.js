// Runs main.js and then one page script in a sandbox with a stub window and document, and prints, as JSON, the
// global names each one added: properties of the global object and top-level let/const/class bindings.
// node page_globals.js main.js page.js   (used by tests/test_page_scripts.py)
const vm = require('vm');
const fs = require('fs');

function element() {
  const el = {
    style: {}, dataset: {}, classList: {add() {}, remove() {}, toggle() {}, contains: () => false},
    addEventListener() {}, removeEventListener() {}, appendChild: x => x, append() {}, replaceChildren() {},
    setAttribute() {}, getAttribute: () => null, querySelector: () => null, querySelectorAll: () => [],
    closest: () => null, remove() {}, textContent: '', value: '', children: [],
  };
  return el;
}

function context() {
  const ctx = {
    console: {log() {}, error() {}, warn() {}, info() {}, debug() {}},
    setTimeout: () => 0, clearTimeout() {}, setInterval: () => 0, clearInterval() {},
    fetch: () => new Promise(() => {}), location: {href: '', search: '', pathname: '/', reload() {}},
    navigator: {clipboard: {}}, localStorage: {getItem: () => null, setItem() {}}, URLSearchParams, URL,
    history: {replaceState() {}, pushState() {}}, alert() {}, confirm: () => false,
    getComputedStyle: () => ({}), requestAnimationFrame: () => 0, matchMedia: () => ({matches: false}),
    addEventListener() {}, removeEventListener() {}, Event: class {}, CustomEvent: class {},
  };
  ctx.document = {
    addEventListener() {}, removeEventListener() {}, getElementById: () => null, querySelector: () => null,
    querySelectorAll: () => [], createElement: element, createTextNode: () => element(),
    createDocumentFragment: element, head: element(), body: element(), hidden: false, cookie: '',
  };
  ctx.window = ctx;
  return vm.createContext(ctx);
}

function run(ctx, file) {
  const src = fs.readFileSync(file, 'utf8');
  const before = new Set(Object.getOwnPropertyNames(ctx));
  // a top-level let/const/class is no property of the global object: it shows as a name that resolves after the
  // script and did not before (typeof never throws on an unknown name)
  const names = [...new Set([...src.matchAll(/\b(?:const|let|class)\s+([A-Za-z_$][\w$]*)/g)].map(m => m[1]))];
  const typeOf = n => { try { return vm.runInContext(`typeof ${n}`, ctx); } catch (e) { return 'tdz'; } };
  const known = new Set(names.filter(n => typeOf(n) !== 'undefined'));
  let error = null;
  try { vm.runInContext(src, ctx, {filename: file}); } catch (e) { error = String(e); }
  const added = Object.getOwnPropertyNames(ctx).filter(n => !before.has(n));
  for (const n of names) {
    if (!known.has(n) && !added.includes(n) && typeOf(n) !== 'undefined') added.push(n);
  }
  return {added: added.sort(), error};
}

const [mainFile, page] = process.argv.slice(2);
const ctx = context();
const out = {main: run(ctx, mainFile)};
if (page) out.page = run(ctx, page);
process.stdout.write(JSON.stringify(out));
