/**
 * Configuration-time lint for regular expressions in Pi tool schemas.
 *
 * Tool-call arguments come from model output and are validated in the
 * execution isolate with JavaScript regular expressions, which backtrack. The
 * engine's step budget is a wall-clock timer and cannot interrupt a regular
 * expression that is running, so a schema such as `"pattern": "^(a+)+$"` lets
 * model output pin the isolate for seconds or minutes. This lint rejects the
 * constructs that cause exponential backtracking before such a schema is
 * accepted: repetition nested inside unbounded repetition (or bounded nesting
 * whose combined repeat count is large), repeated alternation unless every
 * branch starts with a distinct literal character, and backreferences.
 *
 * It is deliberately conservative and syntactic. It does not detect polynomial
 * backtracking between adjacent overlapping quantifiers (`\d+\d+x`); the
 * Worker definition's CPU limit and the cell's CPU controls bound that.
 */

/** Longest accepted pattern, in UTF-16 code units. */
export const MAXIMUM_TOOL_SCHEMA_PATTERN_LENGTH = 1_024;
/**
 * Largest accepted number of ways a bounded repetition nested in another
 * bounded repetition can split its input (inner maximum to the power of the
 * outer maximum). `(\d{1,3}\.){3}` is 27; `(a{1,30}){1,30}` is 30^30.
 */
export const MAXIMUM_NESTED_REPEAT_WAYS = 100_000;

const dataKeywords = new Set(["const", "enum", "default", "examples"]);

interface Element {
  /** Largest number of characters-matching steps, including nested repeats. */
  readonly repeat: number;
  /** Source of a single-character atom (literal, escape, class or dot). */
  readonly atom?: string;
  /** The literal character this element always matches, if any. */
  readonly literal?: string;
  /** The group this element is, when it is one. */
  readonly group?: Frame;
}

interface Frame {
  readonly elements: Element[];
  /** Branches closed so far by `|`, each as its element list. */
  readonly branches: Element[][];
}

function unsafe(reason: string): never {
  throw new Error(reason);
}

function parseQuantifier(pattern: string, index: number): { readonly max: number; readonly end: number } | undefined {
  const character = pattern[index];
  let max: number;
  let end: number;
  if (character === "*" || character === "+") {
    max = Number.POSITIVE_INFINITY;
    end = index + 1;
  } else if (character === "?") {
    max = 1;
    end = index + 1;
  } else if (character === "{") {
    const match = /^\{(\d+)(,(\d*))?\}/.exec(pattern.slice(index));
    if (match === null) return undefined;
    const minimum = Number(match[1]);
    max = match[2] === undefined ? minimum : match[3] === "" ? Number.POSITIVE_INFINITY : Number(match[3]);
    end = index + match[0].length;
  } else {
    return undefined;
  }
  if (pattern[end] === "?") end += 1;
  return { max, end };
}

function groupRepeat(frame: Frame): number {
  let repeat = 1;
  for (const branch of [...frame.branches, frame.elements]) {
    for (const element of branch) repeat = Math.max(repeat, element.repeat);
  }
  return repeat;
}

/** True when each branch starts with a single literal character and no two
 * branches start with the same one, so one repetition can enter one branch
 * only. Repetition inside a branch is checked separately. */
function hasDistinctLiteralHeads(frame: Frame): boolean {
  const first = new Set<string>();
  for (const branch of [...frame.branches, frame.elements]) {
    const head = branch[0];
    if (head === undefined || head.literal === undefined || head.repeat !== 1) return false;
    if (first.has(head.literal)) return false;
    first.add(head.literal);
  }
  return true;
}

/**
 * True when the group starts or ends with a literal delimiter that none of its
 * repeated parts can match, as in `(/[^/]+)*` or `([a-z]+-)*`. Each repetition
 * of such a group must consume exactly one delimiter, so the input splits into
 * repetitions in one way only.
 */
function isDelimited(frame: Frame): boolean {
  if (frame.branches.length > 0 || frame.elements.length === 0) return false;
  const first = frame.elements[0]!;
  const last = frame.elements[frame.elements.length - 1]!;
  const delimiter = first.repeat === 1 && first.literal !== undefined ? first.literal :
    last.repeat === 1 && last.literal !== undefined ? last.literal : undefined;
  if (delimiter === undefined) return false;
  return frame.elements.every((element) => element.repeat === 1 ||
    (element.atom !== undefined && !new RegExp(`^(?:${element.atom})$`, "u").test(delimiter)));
}

/** Throws an Error naming the problem when the pattern is unsafe or invalid. */
export function lintToolSchemaPattern(pattern: string): void {
  if (pattern.length > MAXIMUM_TOOL_SCHEMA_PATTERN_LENGTH) unsafe("pattern is too long");
  try {
    // TypeBox compiles schema patterns in Unicode mode.
    new RegExp(pattern, "u");
  } catch {
    unsafe("pattern is not a valid Unicode-mode regular expression");
  }
  const stack: Frame[] = [{ elements: [], branches: [] }];
  const top = (): Frame => stack[stack.length - 1]!;
  let index = 0;
  while (index < pattern.length) {
    const start = index;
    const character = pattern[index]!;
    let element: Element;
    if (character === "\\") {
      const next = pattern[index + 1] ?? "";
      if (/[1-9]/.test(next) || (next === "k" && pattern[index + 2] === "<")) unsafe("pattern uses a backreference");
      if ((next === "p" || next === "P" || next === "u") && pattern[index + 2] === "{") {
        index = pattern.indexOf("}", index) + 1;
      } else if (next === "u") {
        index += 6;
      } else if (next === "x") {
        index += 4;
      } else if (next === "c") {
        index += 3;
      } else {
        index += 2;
      }
      // In Unicode mode only syntax characters and "/" have identity escapes.
      const literal = index === start + 2 && !/[0-9A-Za-z]/.test(next) ? next : undefined;
      element = { repeat: 1, atom: pattern.slice(start, index), ...(literal === undefined ? {} : { literal }) };
    } else if (character === "[") {
      index += 1;
      while (index < pattern.length && pattern[index] !== "]") index += pattern[index] === "\\" ? 2 : 1;
      index += 1;
      element = { repeat: 1, atom: pattern.slice(start, index) };
    } else if (character === "(") {
      if (pattern.startsWith("(?<", index) && pattern[index + 3] !== "=" && pattern[index + 3] !== "!") {
        index = pattern.indexOf(">", index) + 1;
      } else if (pattern[index + 1] === "?") {
        index += pattern[index + 2] === "<" ? 4 : 3;
      } else {
        index += 1;
      }
      stack.push({ elements: [], branches: [] });
      continue;
    } else if (character === ")") {
      const group = stack.pop()!;
      index += 1;
      element = { repeat: groupRepeat(group), group };
    } else if (character === "|") {
      const frame = top();
      frame.branches.push(frame.elements.splice(0));
      index += 1;
      continue;
    } else if (character === "^" || character === "$") {
      index += 1;
      continue;
    } else {
      const codePoint = pattern.codePointAt(index)!;
      index += codePoint > 0xffff ? 2 : 1;
      const atom = pattern.slice(start, index);
      element = character === "." ? { repeat: 1, atom } : { repeat: 1, atom, literal: atom };
    }
    const quantifier = parseQuantifier(pattern, index);
    if (quantifier !== undefined) {
      index = quantifier.end;
      const inner = element.repeat;
      if (quantifier.max > 1) {
        const group = element.group;
        if (inner > 1 && !(group !== undefined && isDelimited(group))) {
          if (!Number.isFinite(inner) || !Number.isFinite(quantifier.max)) {
            unsafe("pattern nests a repetition inside an unbounded repetition");
          }
          if (inner ** quantifier.max > MAXIMUM_NESTED_REPEAT_WAYS) unsafe("pattern nests repetitions too deeply");
        }
        if (group !== undefined && group.branches.length > 0 && !hasDistinctLiteralHeads(group)) {
          unsafe("pattern repeats an alternation whose branches may overlap");
        }
      }
      // A repeated atom keeps its source so an enclosing group can check it
      // against its delimiter; it is no longer a single literal.
      element = { repeat: inner * Math.max(quantifier.max, 1), ...(element.atom === undefined ? {} : { atom: element.atom }) };
    }
    top().elements.push(element);
  }
}

const schemaMapKeywords = new Set(["properties", "patternProperties", "$defs", "definitions", "dependentSchemas"]);

/**
 * Lints every `pattern` keyword and `patternProperties` key in a JSON Schema.
 * Values of data keywords (`const`, `enum`, `default`, `examples`) are not
 * schemas and are skipped; members of schema maps such as `properties` are
 * schemas whatever their names. Returns the JSON Pointer of the first unsafe
 * pattern, or undefined when all are acceptable.
 */
export function findUnsafeSchemaPattern(schema: unknown): string | undefined {
  const pending: Array<{ readonly value: unknown; readonly path: string; readonly map: boolean }> = [
    { value: schema, path: "", map: false },
  ];
  while (pending.length > 0) {
    const { value, path, map } = pending.pop()!;
    if (value === null || typeof value !== "object") continue;
    if (Array.isArray(value)) {
      value.forEach((item, index) => pending.push({ value: item, path: `${path}/${index}`, map: false }));
      continue;
    }
    for (const [key, child] of Object.entries(value)) {
      const childPath = `${path}/${key.replaceAll("~", "~0").replaceAll("/", "~1")}`;
      if (map) {
        pending.push({ value: child, path: childPath, map: false });
        continue;
      }
      if (dataKeywords.has(key)) continue;
      if (key === "pattern" && typeof child === "string") {
        try {
          lintToolSchemaPattern(child);
        } catch {
          return childPath;
        }
        continue;
      }
      if (key === "patternProperties" && child !== null && typeof child === "object" && !Array.isArray(child)) {
        for (const property of Object.keys(child)) {
          try {
            lintToolSchemaPattern(property);
          } catch {
            return childPath;
          }
        }
      }
      pending.push({ value: child, path: childPath, map: schemaMapKeywords.has(key) });
    }
  }
  return undefined;
}
