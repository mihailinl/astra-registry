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

const WORD = /[\p{ID_Start}$_][\p{ID_Continue}$\u200c\u200d]*/uy;
const QUOTES = new Set(["'", '"', "`"]);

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
  // The `{…}` of an import or export list at `j`: the index after its `}`, or -1 when it is not one.
  const listEnd = (j) => {
    for (let k = skip(j + 1); k < n && k < j + 4000; k = skip(k)) {
      const c = src[k];
      if (c === "}") return k + 1;
      if (QUOTES.has(c)) { const lit = literalAt(k); if (!lit) return -1; k = lit.end; continue; }
      if (c === ",") { k += 1; continue; }
      const w = wordAt(k);
      if (!w) return -1;
      k += w.length;
    }
    return -1;
  };
  // After `from` at `j`: record its specifier.
  const fromClause = (j, at) => {
    if (wordAt(j) !== "from") return;
    const lit = literalAt(skip(j + 4));
    if (!lit) return;
    if (lit.plain) specs.push({ spec: lit.value, at });
    else cannot.push({ what: `import ${src.slice(skip(j + 4), lit.end)}, an escaped specifier`, at });
  };

  for (const m of src.matchAll(/\b(?:import|export|require|createRequire|getBuiltinModule|eval|Function|Worker)\b/g)) {
    const at = m.index;
    if (kinds && kinds[at] !== CODE) continue;
    const word = m[0];
    let j = skip(at + word.length);
    if (word === "createRequire" || word === "getBuiltinModule") { cannot.push({ what: word, at }); continue; }
    if (word === "eval" || word === "Function" || word === "Worker") {
      // Code built at run time (`eval(s)`, `new Function(s)`, `Function(s)`) or
      // run in a thread (`new Worker(path)`) loads whatever it names, and the
      // walk cannot read it. The gate is the raw reading's: a name or the end
      // after the word is prose; anything else (`(`, `.call`, `;`) is code.
      let w = at + word.length;
      while (w < n && /\s/.test(src[w])) w += 1;
      if (w < n && !/[\p{ID_Start}$_]/u.test(src[w])) {
        cannot.push({ what: `${word}${src.slice(at + word.length).match(/^[^\n\r\u2028\u2029]{0,20}/)[0].trimEnd()}…`, at });
      }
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
      while (w < n && /\s/.test(src[w])) w += 1;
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
        cannot.push({ what: `${word}${src.slice(at + word.length).match(/^[^\n\r\u2028\u2029]{0,30}/)[0].trimEnd()}…`, at });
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
      if (lit?.plain) specs.push({ spec: lit.value, at });
      else if (lit) cannot.push({ what: `import ${src.slice(j, lit.end)}, an escaped specifier`, at });
      continue;
    }
    if (src[j] === "*") {
      // `import * as ns from` / `export * from` / `export * as ns from` / `export * as "name" from`
      j = skip(j + 1);
      if (wordAt(j) === "as") {
        j = skip(j + 2);
        const lit = literalAt(j);
        const w = lit ? null : wordAt(j);
        if (!lit && !w) continue;
        j = skip(lit ? lit.end : j + w.length);
      }
      fromClause(j, at);
      continue;
    }
    if (word === "import") {
      // `import x from`, `import x, {…} from`, `import x, * as ns from`
      const w = wordAt(j);
      if (w) {
        j = skip(j + w.length);
        if (src[j] !== ",") { fromClause(j, at); continue; }
        j = skip(j + 1);
        if (src[j] === "*") {
          j = skip(j + 1);
          if (wordAt(j) !== "as") continue;
          j = skip(j + 2);
          const ns = wordAt(j);
          if (!ns) continue;
          fromClause(skip(j + ns.length), at);
          continue;
        }
      }
    }
    if (src[j] === "{") {
      const end = listEnd(j);
      if (end > 0) fromClause(skip(end), at);
    }
  }
  return { specs, cannot };
}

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
  for (const kindsFor of Object.values(READINGS)) {
    const found = loadsIn(src, kindsFor(src));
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
 * `import(` whose argument is not one literal string, a specifier written with
 * an escape, `require` used as code, `createRequire`, `getBuiltinModule`
 * (which hands out `node:module` by a string), and a specifier that is not
 * relative or a `node:` builtin, or is `node:module`, `node:vm` or
 * `node:worker_threads`; and `eval`, `Function` and `Worker` used as code.
 * A closure that
 * passed over one of them would call a module outside the root rooted, so a
 * caller that holds a closure to a list fails on any (contract 6.48.0's
 * review, F3). Found in any of the three readings, raw text included.
 */
export function unfollowableLoads(src) {
  return described(src, readings(src).cannot);
}

const described = (src, cannot) => cannot.map(({ what, at }) => `line ${lineOf(src, at)}: ${what}`);

/**
 * @param {string[]} entries  repository-relative paths
 * @param {(rel: string) => string|null} read  a file's text, or null when it does not exist
 * @returns {{modules: string[], missing: string[], unfollowable: string[]}}  every
 *   file reached, entries included, sorted; those that could not be read; and
 *   every load in a reached module the walk cannot follow (`unfollowableLoads`)
 */
export function importClosure(entries, read) {
  const seen = new Set();
  const missing = [];
  const unfollowable = [];
  const queue = [...entries];
  while (queue.length) {
    const rel = queue.shift();
    if (seen.has(rel)) continue;
    seen.add(rel);
    const src = read(rel);
    if (src === null || src === undefined) { missing.push(rel); continue; }
    if (!/\.(?:mjs|js|cjs)$/.test(rel)) continue;
    const { specs, cannot } = readings(src);
    queue.push(...localFiles(rel, specs));
    for (const what of described(src, cannot)) unfollowable.push(`${rel} ${what}`);
  }
  return { modules: [...seen].sort(), missing: missing.sort(), unfollowable: unfollowable.sort() };
}
