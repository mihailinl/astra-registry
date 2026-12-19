// The transitive closure of local imports from a set of entry files.
//
// One walker for the questions `bot/tests/code-paths.test.mjs` asks: which
// modules a bot workflow can reach (TRUST-31's set, test (b)), and which files
// the trust root has to name (contract 6.43.0: the signer's key-holding job
// and the verifier of the owner's acts, with everything they load). The root
// is a fixed list in the contract; this walk is what turns a new import into
// the signer red until the file is rooted.
//
// A local import is a relative specifier (`./`, `../`) in a static import, a
// bare side-effect import, a re-export, or a dynamic `import("…")` with a
// literal argument. Package and `node:` specifiers are not files of this
// repository and are not followed. A non-module entry (a JSON pin) is part
// of the closure and has no imports.
//
// Reading is passed in, so the same walk runs over the working tree or over a
// commit (`git show <ref>:<path>`).
//
// THREE READINGS, AND THE UNION OF WHAT THEY FIND
//
// Where a load is depends on what is code, and telling code from comments,
// strings and regular expressions is a tokeniser's guess that an author can
// steer. Two guesses this walk used to make, each a way to load a module the
// closure never saw, invisibly in a diff (minice #1301, the plugins service's
// review of its own copy):
//
//   * a `//` comment ended only at `\n`, and JavaScript ends a line at `\r`,
//     U+2028 and U+2029 too: `// note\rawait import(p)` loads p;
//   * a quote inside a regular expression literal opened a string that blanked
//     the real code up to the next quote: `/'/; await import(p); /'/`.
//
// So the source is read three ways: as code with regular expression literals
// tokenised (after `(`, `=`, `return` and the like), as code without them, and
// raw, every character code. Each reading scans the same grammar — `import`,
// `export … from`, `require`, `createRequire` — and the walk takes the union:
// a load hidden from one reading is found by another. The raw reading is the
// one nothing hides from: a keyword cannot be escaped, and after `import` or
// `require` and whitespace it accepts only a name, `{`, `*`, a quote, `.meta`
// or exactly `(` one plain literal `)` — the plugins service's rule, so the two
// agree. A comment right after the keyword is a finding, because that is how
// `if (c) /'/.test(s); await import/**/(p); /'/` beats the other two readings.
// Its cost is that a comment or string MENTIONING `import(name)`, `require(`
// or "no import." is reported too: reword the text ("imports nothing"). A
// raw-text hit is a finding even when both other readings drop it.
//
// WHAT A LEXICAL SCAN CANNOT SEE
//
// This walk reads spelling. It names `eval`, `Function`, `Worker`, `require`,
// `createRequire`, `getBuiltinModule`, an escape in code, any of those names
// written with escapes (decoded, `\u{…}` at any length), a builtin outside
// BUILTINS, a file type it does not read, and the computed access it can
// spell: the global object indexed (`globalThis[…]`, `global[…]`, `self[…]`),
// any `.constructor` or `["constructor"]` access, `Reflect.apply/construct/
// get`, `process.binding/dlopen`, `module.require` and `import.meta.resolve`.
//
// Still beyond a lexical scan: access through an alias (`const g = globalThis;
// g[k]`, `const R = Reflect; R.apply(…)`), a constructor reached without the
// word (`Object.getPrototypeOf(f)` then a property read by a computed key), a
// builtin's method picked by a string from an allowed module (`fs[k]`), and a
// child process started with a computed command. Since contract 6.54.0 a root
// diff without key files can be acknowledged on an agent stamp, so these rest
// on that review; the walk narrows what it must catch, it does not replace it.

import path from "node:path";

const CODE = 0;
const COMMENT = 1;
const STRING = 2;
const REGEX = 3;

/** JavaScript's line terminators: a `//` comment ends at the first of them. */
const isLineEnd = (c) => c === "\n" || c === "\r" || c === "\u2028" || c === "\u2029";

/** The index of the first line terminator at or after `from`, or `src.length`. */
function lineEnd(src, from) {
  for (let k = from; k < src.length; k++) if (isLineEnd(src[k])) return k;
  return src.length;
}

const isWordChar = (c) => c !== undefined && (/[\w$]/.test(c) || (c > "\x7f" && !/\s/.test(c)));

/** Punctuators and keywords after which a `/` starts a regular expression literal, not a division. */
const REGEX_AFTER_PUNCT = new Set("(,=:[!&|?{};+-*%<>~^".split(""));
const REGEX_AFTER_WORD = new Set(["return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw",
  "case", "do", "else", "yield", "await"]);

/** The index just past the regular expression literal starting at `i` (flags included), or -1 when none closes on its line. */
function regexEnd(src, i) {
  let cls = false;
  for (let j = i + 1; j < src.length; j++) {
    const c = src[j];
    if (isLineEnd(c)) return -1;
    if (c === "\\") { j += 1; continue; }
    if (c === "[") cls = true;
    else if (c === "]") cls = false;
    else if (c === "/" && !cls) {
      let k = j + 1;
      while (isWordChar(src[k])) k += 1;
      return k;
    }
  }
  return -1;
}

/**
 * What each character of `src` is — CODE, COMMENT, STRING (a literal with its
 * quotes, a template's text) or REGEX — read with or without regular
 * expression literals. A template's `${…}` is code. A quoted string ends at a
 * line break as well as at its quote: a string cannot span one, so a
 * misread quote blanks one line at most.
 */
function kindsOf(src, regexLiterals) {
  const n = src.length;
  const kinds = new Uint8Array(n);
  let i = 0;
  let regexMayStart = true;

  function template() {
    let seg = i;
    i += 1;
    while (i < n && src[i] !== "`") {
      if (src[i] === "\\") { i += 2; continue; }
      if (src[i] === "$" && src[i + 1] === "{") {
        kinds.fill(STRING, seg, i + 2);
        i += 2;
        regexMayStart = true;
        code(true);
        seg = i;
      }
      i += 1;
    }
    kinds.fill(STRING, seg, Math.min(i + 1, n));
    i += 1;
  }

  // Returns at the `}` that closes a template substitution when `untilBrace`.
  function code(untilBrace) {
    let depth = 0;
    while (i < n) {
      const c = src[i];
      const d = src[i + 1];
      if (c === "/" && d === "/") { const e = lineEnd(src, i + 2); kinds.fill(COMMENT, i, e); i = e; continue; }
      if (c === "/" && d === "*") {
        const e = src.indexOf("*/", i + 2);
        const end = e < 0 ? n : e + 2;
        kinds.fill(COMMENT, i, end);
        i = end;
        continue;
      }
      if (c === "'" || c === '"') {
        let j = i + 1;
        while (j < n && src[j] !== c && src[j] !== "\n" && src[j] !== "\r") {
          if (src[j] === "\\") j += src[j + 1] === "\r" && src[j + 2] === "\n" ? 3 : 2;
          else j += 1;
        }
        kinds.fill(STRING, i, Math.min(j + 1, n));
        i = j + 1;
        regexMayStart = false;
        continue;
      }
      if (c === "`") { template(); regexMayStart = false; continue; }
      if (c === "/" && regexLiterals && regexMayStart) {
        const end = regexEnd(src, i);
        if (end > 0) { kinds.fill(REGEX, i, end); i = end; regexMayStart = false; continue; }
      }
      if (c === "{") depth += 1;
      else if (c === "}") {
        if (untilBrace && depth === 0) return;
        depth -= 1;
      }
      if (isWordChar(c)) {
        let j = i;
        while (isWordChar(src[j])) j += 1;
        regexMayStart = REGEX_AFTER_WORD.has(src.slice(i, j));
        i = j;
        continue;
      }
      if (!/\s/.test(c)) regexMayStart = REGEX_AFTER_PUNCT.has(c);
      i += 1;
    }
  }

  code(false);
  return kinds;
}

// A name, identifier escapes included (`\u0061`, `\u{61}`): a name the walk
// cannot spell is still a name, so a clause never ends early at one.
const WORD = /(?:[\p{ID_Start}$_]|\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]+\})(?:[\p{ID_Continue}$\u200c\u200d]|\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]+\})*/uy;
const QUOTES = new Set(["'", '"', "`"]);
const WORD_ANYWHERE = new RegExp(WORD.source, "gu");

/**
 * A name with its escapes decoded: `\uXXXX`, and `\u{…}` with ANY number of
 * hex digits, since JavaScript allows leading zeros without limit
 * (`ev\u{0000000061}l` is `eval`). A code point past U+10FFFF is not a name
 * and decodes to U+FFFD.
 */
export function decodeName(word) {
  return word.replace(/\\u\{([0-9a-fA-F]+)\}|\\u([0-9a-fA-F]{4})/g, (_, braced, four) => {
    const hex = (braced ?? four).replace(/^0+(?=[0-9a-fA-F])/, "");
    return hex.length > 6 || parseInt(hex, 16) > 0x10ffff ? "\uFFFD" : String.fromCodePoint(parseInt(hex, 16));
  });
}

/** Names the walk refuses to see written with an escape, in any reading, raw text included. */
const WATCHED = new Set(["import", "export", "require", "createRequire", "getBuiltinModule", "eval", "Function", "Worker",
  "globalThis", "global", "self", "constructor", "Reflect", "process", "module"]);

// Computed access a lexical scan can still name, in the raw reading, with
// whitespace and comments allowed between the tokens (`_` below is that gap).
const GAP = String.raw`(?:\s|\/\*[\s\S]*?\*\/|\/\/[^\n\r\u2028\u2029]*)*`;
const DOT = String.raw`(?:\?\.|\.)`;
const computed = (source) => new RegExp(source.replaceAll("_", GAP), "g");
const COMPUTED = [
  [computed(String.raw`\b(?:globalThis|global|self)\b_(?:\?\._)?\[`), "the global object indexed by a computed name"],
  // Any `.constructor` or `["constructor"]` access, read or called: from a
  // function it is Function (`(() => {}).constructor(s)`, `C = f.constructor`),
  // and root code uses none. A class body's `constructor(` has no `.` or `[`.
  [computed(String.raw`(?:${DOT}_constructor\b|\[_["'\x60]constructor["'\x60]_\])`), "a constructor read by name, which for a function is Function"],
  [computed(String.raw`\bReflect\b_${DOT}_(?:apply|construct|get)\b`), "Reflect calling, constructing or reading by a value"],
  [computed(String.raw`\bprocess\b_${DOT}_(?:binding|dlopen)\b`), "a native binding or addon"],
  [computed(String.raw`\bmodule\b_${DOT}_require\b`), "module.require"],
  [computed(String.raw`\bimport\b_\._meta\b_${DOT}_resolve\b`), "import.meta.resolve, a specifier made at run time"],
];

/**
 * The loads one reading of `src` finds. `kinds` is null for the raw reading,
 * where every character is code and comments are skipped only between the
 * tokens of a load.
 *
 * @returns {{specs: {spec: string, at: number}[], cannot: {what: string, at: number}[]}}
 */
function loadsIn(src, kinds) {
  const n = src.length;
  const specs = [];
  const cannot = [];

  const skip = (j) => {
    while (j < n) {
      if (kinds && kinds[j] === COMMENT) { j += 1; continue; }
      if (/\s/.test(src[j])) { j += 1; continue; }
      if (!kinds && src[j] === "/" && src[j + 1] === "*") { const e = src.indexOf("*/", j + 2); j = e < 0 ? n : e + 2; continue; }
      if (!kinds && src[j] === "/" && src[j + 1] === "/") { j = lineEnd(src, j + 2); continue; }
      break;
    }
    return j;
  };
  const wordAt = (j) => { WORD.lastIndex = j; const m = WORD.exec(src); return m ? m[0] : null; };
  // A quoted literal at `j`, read from the text itself: `plain` when Node reads
  // exactly the characters between the quotes (no escape, no substitution).
  const literalAt = (j) => {
    const q = src[j];
    if (!QUOTES.has(q)) return null;
    let k = j + 1;
    while (k < n && src[k] !== q && (q === "`" || !isLineEnd(src[k]))) k += src[k] === "\\" ? 2 : 1;
    if (src[k] !== q) return null;
    const value = src.slice(j + 1, k);
    return { value, end: k + 1, plain: !value.includes("\\") && !(q === "`" && value.includes("${")) };
  };
  // A specifier literal at `s`: a spec when Node reads it as written, else a finding.
  const record = (lit, s, at) => {
    if (lit.plain) specs.push({ spec: lit.value, at });
    else cannot.push({ what: `import ${src.slice(s, lit.end)}, an escaped specifier`, at });
  };
  // The clause of an import or export statement from `j`: names, `{ } , *`
  // and string names, in any number and any layout, up to `from` and its
  // literal. True when it recorded the specifier; false when the tokens stop
  // being a clause first (prose, or `export const …`). Bounded by the input.
  const clause = (j, at) => {
    for (j = skip(j); j < n; j = skip(j)) {
      const c = src[j];
      if (c === "{" || c === "}" || c === "," || c === "*") { j += 1; continue; }
      if (QUOTES.has(c)) {
        const lit = literalAt(j);
        if (!lit) return false;
        j = lit.end;
        continue;
      }
      const w = wordAt(j);
      if (!w) return false;
      j += w.length;
      if (w === "from") {
        const s = skip(j);
        const lit = literalAt(s);
        if (lit) { record(lit, s, at); return true; }
      }
    }
    return false;
  };
  const snippet = (from, len) => src.slice(from).match(new RegExp(`^[^\\n\\r\\u2028\\u2029]{0,${len}}`))[0].trimEnd();

  for (const m of src.matchAll(/\b(?:import|export|require|createRequire|getBuiltinModule|eval|Function|Worker)\b/g)) {
    const at = m.index;
    if (kinds && kinds[at] !== CODE) continue;
    const word = m[0];
    let j = skip(at + word.length);
    if (word === "createRequire" || word === "getBuiltinModule") { cannot.push({ what: word, at }); continue; }
    if (word === "eval" || word === "Function" || word === "Worker") {
      // Code built at run time (`eval(s)`, `new Function(s)`, `Function(s)`) or
      // run in a thread (`new Worker(path)`) loads whatever it names, and the
      // walk cannot read it. A name after the word, on the same line, is
      // prose; anything else is code — `(`, `.call`, `;`, and a line break,
      // where automatic semicolon insertion makes `Function\nawait F(s)` two
      // statements and the word a value.
      let w = at + word.length;
      while (w < n && (src[w] === " " || src[w] === "\t")) w += 1;
      if (w < n && !/[\p{ID_Start}$_]/u.test(src[w])) cannot.push({ what: `${word}${snippet(at + word.length, 20)}…`, at });
      continue;
    }
    if (!kinds && (word === "import" || word === "require")) {
      // The raw reading's gate, the plugins service's own: after the keyword and
      // its whitespace comes a name, `{`, `*`, a quote or `.meta` (a statement,
      // or prose), or exactly `(` one plain literal `)`. Anything else is a
      // finding: a comment there is how a load hides from the other readings
      // (`if (c) /'/.test(s); await import/**/(p); /'/`), and `require` that is
      // not prose is a value or a call this walk does not follow.
      let w = at + word.length;
      while (w < n && /\s/.test(src[w]) && (word === "import" || !isLineEnd(src[w]))) w += 1;
      const c = src[w];
      if (word === "import" && c === "(") {
        let a = w + 1;
        while (a < n && /\s/.test(src[a])) a += 1;
        const lit = literalAt(a);
        let e = lit ? lit.end : n;
        while (e < n && /\s/.test(src[e])) e += 1;
        if (lit?.plain && src[e] === ")") specs.push({ spec: lit.value, at });
        else cannot.push({ what: `import(${src.slice(a).match(/^[^)\n\r\u2028\u2029]{0,30}/)[0].trim()}…)`, at });
        continue;
      }
      const statementOrProse = c === undefined || c === "{" || c === "*" || QUOTES.has(c) || /[\p{ID_Start}$_]/u.test(c) ||
        (word === "import" && /^\.\s*meta\b/.test(src.slice(w, w + 12)));
      if (!statementOrProse) {
        cannot.push({ what: `${word}${snippet(at + word.length, 30)}…`, at });
        continue;
      }
      if (word === "require") continue;
    }
    if (word === "require") {
      // `require(`, `require?.(`, `(require)`, `r = require;` — anything but prose ("require that …").
      if (j < n && !isWordChar(src[j]) && !QUOTES.has(src[j])) cannot.push({ what: "require", at });
      continue;
    }
    if (word === "import" && src[j] === "(") {
      const a = skip(j + 1);
      const lit = literalAt(a);
      if (lit && lit.plain && (src[skip(lit.end)] === ")" || src[skip(lit.end)] === ",")) {
        specs.push({ spec: lit.value, at });
      } else {
        cannot.push({ what: `import(${src.slice(a).match(/^[^)\n\r\u2028\u2029]{0,30}/)[0].trim()}…)`, at });
      }
      continue;
    }
    if (word === "import" && QUOTES.has(src[j])) {
      const lit = literalAt(j);
      if (lit) record(lit, j, at);
      else if (kinds) cannot.push({ what: `import${snippet(at + 6, 30)}…, a statement this walk cannot read`, at });
      continue;
    }
    if (word === "import" && src[j] === "." && wordAt(skip(j + 1)) === "meta") continue;
    if (word === "import") {
      // Every other `import` in code is a statement, and every statement ends
      // in a specifier: one this walk cannot read is a finding, never a skip.
      // In the raw reading the word may be prose, and a clause that stops is.
      if (!clause(j, at) && kinds) cannot.push({ what: `import${snippet(at + 6, 30)}…, a statement this walk cannot read`, at });
      continue;
    }
    // `export * from`, `export * as n from`, `export {…} from`; `export {…}`
    // alone and `export const …` load nothing.
    if (src[j] === "*") {
      if (!clause(j, at) && kinds) cannot.push({ what: `export${snippet(at + 6, 30)}…, a statement this walk cannot read`, at });
    } else if (src[j] === "{") {
      clause(j, at);
    }
  }
  if (!kinds) {
    // Escaped names: the raw text decoded, so `ev\u{0000000061}l(c)` on a line
    // whose `/'/` blanks it for both code readings is still `eval`.
    for (const m of src.matchAll(WORD_ANYWHERE)) {
      if (!m[0].includes("\\")) continue;
      const name = decodeName(m[0]);
      if (WATCHED.has(name)) cannot.push({ what: `${name}, written ${m[0].slice(0, 40)}`, at: m.index });
    }
    for (const [re, what] of COMPUTED) {
      for (const m of src.matchAll(re)) cannot.push({ what: `${what}: ${snippet(m.index, 30)}…`, at: m.index });
    }
  }
  return { specs, cannot };
}

/**
 * The `node:` builtins root code imports, and so the walk accepts: what the
 * root's closure imported on 2026-12-18. Any other builtin is a finding — some
 * load modules by name (`node:test`'s `run({ files })`, `node:module`), and a
 * new one is a reviewed edit here rather than a silent pass.
 */
export const BUILTINS = Object.freeze(["node:child_process", "node:crypto", "node:fs", "node:os", "node:path", "node:url",
  "node:util", "node:zlib"]);

/** The three readings, by name: what each takes for code. */
const READINGS = {
  tokenised: (src) => kindsOf(src, true),
  untokenised: (src) => kindsOf(src, false),
  raw: () => null,
};

/**
 * Each reading's own unfollowable loads, as `unfollowableLoads` words them, and
 * the local specifiers it found: what the union is made of, for the tests that
 * hold each reading to its job.
 */
export function loadsByReading(src) {
  const out = {};
  for (const [name, kindsFor] of Object.entries(READINGS)) {
    const { specs, cannot } = loadsIn(src, kindsFor(src));
    out[name] = { specs: specs.map((s) => s.spec), unfollowable: described(src, cannot) };
  }
  return out;
}

/** The union of the three readings' loads, each once, in source order. */
function readings(src) {
  const specs = new Map();
  const cannot = new Map();
  for (const [name, kindsFor] of Object.entries(READINGS)) {
    const kinds = kindsFor(src);
    const found = loadsIn(src, kinds);
    // A backslash in code is an identifier escape (`\u0065val`): a name this
    // scan would have to decode to recognise. None is needed; each is named.
    if (name === "tokenised") {
      for (let k = src.indexOf("\\"); k >= 0; k = src.indexOf("\\", k + 1)) {
        if (kinds[k] === CODE) found.cannot.push({ what: `an escape in code: ${src.slice(k, k + 12).trimEnd()}…`, at: k });
      }
    }
    for (const s of found.specs) if (!specs.has(`${s.at} ${s.spec}`)) specs.set(`${s.at} ${s.spec}`, s);
    // One finding per place: the first reading to describe it names it.
    for (const c of found.cannot) if (!cannot.has(c.at)) cannot.set(c.at, c);
  }
  // A specifier that is neither relative nor a `node:` builtin names a file this
  // walk does not read: a package resolved from whatever node_modules the run
  // finds, an absolute or `file:` path, a `data:` module. `node:module` hands
  // out `createRequire` and loader hooks (`register`), which load by name;
  // `node:vm` compiles source text, and `node:worker_threads` runs a module by
  // path or from a string.
  for (const s of specs.values()) {
    if (cannot.has(s.at)) continue;
    if (s.spec === "node:module" || s.spec === "module") {
      cannot.set(s.at, { what: `import "${s.spec}", whose createRequire and register load what this walk cannot see`, at: s.at });
    } else if (/^(?:node:)?(?:vm|worker_threads)$/.test(s.spec)) {
      cannot.set(s.at, { what: `import "${s.spec}", which runs code this walk cannot see`, at: s.at });
    } else if (s.spec.startsWith("node:") && !BUILTINS.includes(s.spec)) {
      cannot.set(s.at, { what: `import "${s.spec}", a builtin root code does not use (BUILTINS)`, at: s.at });
    } else if (!/^(?:\.\.?\/|node:)/.test(s.spec)) {
      cannot.set(s.at, { what: `import "${s.spec}", not a file of this repository or a node: builtin`, at: s.at });
    }
  }
  const byAt = (a, b) => a.at - b.at;
  return { specs: [...specs.values()].sort(byAt), cannot: [...cannot.values()].sort(byAt) };
}

const lineOf = (src, at) => src.slice(0, at).split(/\r\n|[\n\r\u2028\u2029]/).length;

/** The repository-relative files `rel`'s source imports locally, in source order. */
export function localImports(rel, src) {
  return localFiles(rel, readings(src).specs);
}

function localFiles(rel, specs) {
  const out = [];
  for (const { spec } of specs) {
    if (!spec.startsWith("./") && !spec.startsWith("../")) continue;
    const file = path.posix.normalize(path.posix.join(path.posix.dirname(rel), spec));
    if (!out.includes(file)) out.push(file);
  }
  return out;
}

/**
 * The loads in `src` this walk cannot follow, each as `line N: <what>`: an
 * `import(` whose argument is not one literal string, an `import` statement
 * it cannot read, a specifier written with an escape, `require` used as code,
 * `createRequire`, `getBuiltinModule`, a specifier that is not relative or one
 * of BUILTINS (so `node:module`, `node:vm`, `node:worker_threads` and
 * `node:test` among them), `eval`, `Function` and `Worker` used as code, and
 * an identifier escape in code. A closure that passed over one of them would
 * call a module outside the root rooted, so a caller that holds a closure to
 * a list fails on any (contract 6.48.0's
 * review, F3). Found in any of the three readings, raw text included.
 */
export function unfollowableLoads(src) {
  return described(src, readings(src).cannot);
}

const described = (src, cannot) => cannot.map(({ what, at }) => `line ${lineOf(src, at)}: ${what}`);

// ── what root code alone may not do (contract 6.53.0's canary) ──────────────
//
// The walk above holds every closure it is asked about to BUILTINS and to the
// loads it can follow. Root code is held to less (registry #552): relative
// specifiers and five builtins, and no child process but `git`. Two more
// questions, asked over the same readings and reported apart, so that a
// caller walking a set entry's closure is not held to root's rule.

/** The Node builtins a root module may import: what root code uses, and nothing that loads or runs other code. */
export const ROOT_BUILTINS = Object.freeze(["child_process", "crypto", "fs", "path", "url"]);

/**
 * Every import specifier in `src` that is not a file of this repository or one
 * of ROOT_BUILTINS as `node:<name>`: a bare package name, a bare builtin (`fs`
 * for `node:fs`), a `#` imports-map name, a `file:` URL, or a builtin outside
 * the list (`node:os`, `node:module`, `node:vm`, `node:worker_threads`). Found
 * in any of the three readings, as the walk's own specifiers are.
 */
export function foreignSpecifiers(src) {
  return readings(src).specs.map((s) => s.spec)
    .filter((spec) => !/^\.{1,2}\//.test(spec) && !ROOT_BUILTINS.some((b) => spec === `node:${b}`))
    .map((spec) => spec.slice(0, 60));
}

/** The child_process functions, each of which starts a process. */
const LAUNCHERS = "execFileSync|execFile|spawnSync|spawn|execSync|exec|fork";

/**
 * `src` as one code reading takes it: comments blanked, and with `keepStrings`
 * false, string and regular expression literals blanked too. Line breaks stay.
 */
function codeText(src, kinds, { keepStrings }) {
  let out = "";
  for (let i = 0; i < src.length; i++) {
    const k = kinds[i];
    const blank = k === COMMENT || (!keepStrings && (k === STRING || k === REGEX));
    out += blank && !isLineEnd(src[i]) ? " " : src[i];
  }
  return out;
}

/**
 * The ways `src` can run code the walk never reads, each as a short
 * description, beyond what `unfollowableLoads` names. A root module may start
 * `git` and nothing else: every mention of a launcher name (LAUNCHERS) must be
 * a direct call with the literal `"git"` first, or a name in a `{ … } from
 * "node:child_process"` import; any other mention is flagged, so an alias
 * (`const g = execFileSync`), a `.call`/`.apply`, a variable command or
 * `fork` cannot pass. Also flagged: a child_process import that is a
 * namespace, a default or a rename, any reference to
 * `process.execPath`/`process.argv0`, `process.getBuiltinModule`,
 * `process.dlopen`, `process.binding` or `process._linkedBinding`, a `Worker`,
 * a module loader hook (`_load`, `.register(`), and `Function(` and `eval(`.
 * Read in both code readings (with and without regular expression literals)
 * and reported once each; comments are not code, and a string's text is read
 * only where it is the command or the module name.
 */
export function hiddenRuns(src) {
  const out = new Set();
  for (const regexLiterals of [true, false]) {
    const kinds = kindsOf(src, regexLiterals);
    const code = codeText(src, kinds, { keepStrings: true });
    const bare = codeText(src, kinds, { keepStrings: false });
    const importClause = /import\s*\{([^}]*)\}\s*from\s*(['"`])(?:node:)?child_process\2/g;
    for (const m of code.matchAll(/import\s*([^'"`;]*?)\s*from\s*(['"`])(?:node:)?child_process\2/g)) {
      if (!/^\{[^}]*\}$/.test(m[1].trim()) || /\bas\b/.test(m[1])) out.add(`child_process imported as ${m[1].trim().slice(0, 40)}`);
    }
    if (/import\s*\(\s*(['"`])(?:node:)?child_process\1/.test(code)) out.add("child_process imported dynamically");
    const calls = code.replace(importClause, (m) => " ".repeat(m.length));
    for (const m of calls.matchAll(new RegExp(`(?<![.\\w$])(${LAUNCHERS})(?![\\w$])`, "g"))) {
      const after = calls.slice(m.index + m[1].length, m.index + m[1].length + 40);
      if (!/^\s*\(\s*(['"`])git\1\s*[,)]/.test(after)) out.add(`${m[1]} ${after.trim().slice(0, 24)}…`);
    }
    if (/\bprocess\s*\.\s*(?:execPath|argv0)\b/.test(bare)) out.add("process.execPath");
    // A builtin, a native addon or an internal binding reached without an import.
    for (const m of bare.matchAll(/\bprocess\s*\.\s*(getBuiltinModule|dlopen|binding|_linkedBinding)\b/g)) out.add(`process.${m[1]}`);
    if (/\bWorker\b/.test(bare)) out.add("Worker");
    if (/\b_load\b/.test(bare)) out.add("_load");
    if (/\.\s*register\s*\(/.test(bare)) out.add(".register(");
    if (/\bFunction\s*\(/.test(bare)) out.add("Function(");
    if (/\beval\s*\(/.test(bare)) out.add("eval(");
  }
  return [...out];
}

/**
 * @param {string[]} entries  repository-relative paths
 * @param {(rel: string) => string|null} read  a file's text, or null when it does not exist
 * @returns {{modules: string[], missing: string[], unfollowable: string[], foreign: string[], runs: string[]}}
 *   every file reached, entries included, sorted; those that could not be
 *   read; every load in a reached module the walk cannot follow
 *   (`unfollowableLoads`); and, for a caller holding the closure to root's
 *   rule, every specifier outside ROOT_BUILTINS (`foreignSpecifiers`) and
 *   every way a reached module runs code the walk does not read (`hiddenRuns`)
 */
export function importClosure(entries, read) {
  const seen = new Set();
  const missing = [];
  const unfollowable = [];
  const foreign = [];
  const runs = [];
  const queue = [...entries];
  while (queue.length) {
    const rel = queue.shift();
    if (seen.has(rel)) continue;
    seen.add(rel);
    const src = read(rel);
    if (src === null || src === undefined) { missing.push(rel); continue; }
    if (/\.json$/.test(rel)) continue;
    if (!/\.(?:mjs|js|cjs)$/.test(rel)) {
      // Node runs `.ts`, `.mts`, `.cts` and `.wasm` too, and this walk reads none of them.
      unfollowable.push(`${rel}: a file Node may run as code and this walk does not read`);
      continue;
    }
    const { specs, cannot } = readings(src);
    queue.push(...localFiles(rel, specs));
    for (const what of described(src, cannot)) unfollowable.push(`${rel} ${what}`);
    for (const what of foreignSpecifiers(src)) foreign.push(`${rel}: ${what}`);
    for (const what of hiddenRuns(src)) runs.push(`${rel}: ${what}`);
  }
  return {
    modules: [...seen].sort(), missing: missing.sort(), unfollowable: unfollowable.sort(), foreign: foreign.sort(), runs: runs.sort(),
  };
}
