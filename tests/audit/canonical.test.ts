import { describe, expect, it } from "vitest";
import { CanonicalizationError, MAX_CANONICAL_DEPTH, assertNoLoneSurrogates, canonicalHash, canonicalJson, escapeLoneSurrogates, sha256Hex } from "../../src/utils/canonical.js";

function expectCanonError(value: unknown, code: CanonicalizationError["code"], path?: string): void {
  let caught: unknown;
  try {
    canonicalJson(value);
  } catch (err: unknown) {
    caught = err;
  }
  expect(caught).toBeInstanceOf(CanonicalizationError);
  expect((caught as CanonicalizationError).code).toBe(code);
  if (path !== undefined) expect((caught as CanonicalizationError).path).toBe(path);
}

describe("canonicalJson", () => {
  it("sorts keys recursively and is key-order independent", () => {
    const a = { b: 1, a: { d: [3, { z: 1, y: 2 }], c: "x" } };
    const b = { a: { c: "x", d: [3, { y: 2, z: 1 }] }, b: 1 };
    expect(canonicalJson(a)).toBe('{"a":{"c":"x","d":[3,{"y":2,"z":1}]},"b":1}');
    expect(canonicalJson(a)).toBe(canonicalJson(b));
    expect(canonicalHash(a)).toBe(canonicalHash(b));
  });

  it("preserves array order", () => {
    expect(canonicalJson([3, 1, 2])).not.toBe(canonicalJson([1, 2, 3]));
    expect(canonicalJson([[], {}, [{}]])).toBe("[[],{},[{}]]");
  });

  it("sorts by UTF-16 code units (RFC 8785 order)", () => {
    expect(canonicalJson({ b: 1, B: 2, a: 3, "10": 4, "9": 5, é: 6 })).toBe('{"10":4,"9":5,"B":2,"a":3,"b":1,"é":6}');
  });

  it("serializes scalars exactly like JSON.stringify", () => {
    for (const v of ["", "quote\"\\n\t", "😀", " ", 0, -0, 1.5, 1e21, 1e-7, -42, true, false, null]) {
      expect(canonicalJson(v)).toBe(JSON.stringify(v));
    }
  });

  it("has no insignificant whitespace", () => {
    expect(canonicalJson({ a: [1, 2], b: { c: null } })).toBe('{"a":[1,2],"b":{"c":null}}');
  });

  it("omits undefined properties and nulls undefined array slots, like JSON.stringify", () => {
    expect(canonicalJson({ a: undefined, b: 1 })).toBe('{"b":1}');
    expect(canonicalJson({ a: undefined })).toBe("{}");
    // eslint-disable-next-line no-sparse-arrays
    expect(canonicalJson([1, undefined, , 3])).toBe("[1,null,null,3]");
  });

  it("matches JSON.stringify for plain JSON data with sorted keys", () => {
    const value = JSON.parse('{"z":[1,{"b":true,"a":null}],"a":"x"}') as unknown;
    expect(canonicalJson(value)).toBe('{"a":"x","z":[1,{"a":null,"b":true}]}');
    expect(JSON.parse(canonicalJson(value))).toEqual(value);
  });

  it("supports null-prototype objects and a literal __proto__ key", () => {
    const nullProto = Object.assign(Object.create(null) as Record<string, unknown>, { b: 1, a: 2 });
    expect(canonicalJson(nullProto)).toBe('{"a":2,"b":1}');
    expect(canonicalJson(JSON.parse('{"__proto__":{"x":1}}'))).toBe('{"__proto__":{"x":1}}');
  });

  it("allows shared (non-circular) references", () => {
    const shared = { x: 1 };
    expect(canonicalJson({ a: shared, b: [shared, shared] })).toBe('{"a":{"x":1},"b":[{"x":1},{"x":1}]}');
  });

  it("rejects circular references with a typed error and path", () => {
    const obj: Record<string, unknown> = { a: { b: {} } };
    (obj["a"] as { b: Record<string, unknown> }).b["back"] = obj;
    expectCanonError(obj, "CIRCULAR", "$.a.b.back");
    const arr: unknown[] = [1];
    arr.push(arr);
    expectCanonError(arr, "CIRCULAR", "$[1]");
  });

  it.each<[string, unknown]>([
    ["NaN", { n: Number.NaN }],
    ["Infinity", [Number.POSITIVE_INFINITY]],
    ["-Infinity", Number.NEGATIVE_INFINITY],
  ])("rejects %s", (_label, value) => {
    expectCanonError(value, "NON_FINITE_NUMBER");
  });

  it.each<[string, unknown]>([
    ["bigint", { n: 1n }],
    ["function", { f: () => 1 }],
    ["symbol", [Symbol("s")]],
    ["top-level undefined", undefined],
    ["Date", { d: new Date(0) }],
    ["Map", new Map()],
    ["Buffer", Buffer.from("x")],
    ["class instance", new (class Foo {})()],
  ])("rejects unsupported type: %s", (_label, value) => {
    expectCanonError(value, "UNSUPPORTED_TYPE");
  });

  it("rejects excessive nesting instead of overflowing the stack", () => {
    let deep: unknown = 1;
    for (let i = 0; i < MAX_CANONICAL_DEPTH + 1; i++) deep = [deep];
    expectCanonError(deep, "MAX_DEPTH");
  });
});

describe("lone surrogates (RFC 8785: must be an error)", () => {
  it.each<[string, unknown, string]>([
    ["lone high", "a\ud83d", "$"],
    ["lone low", "\ude00a", "$"],
    ["range edges", ["\ud7ff\ue000", "\udfff"], "$[1]"],
    ["reversed pair (low + high)", { s: "\ude00\ud83d" }, "$.s"],
    ["high + high + low", "\ud83d\ud83d\ude00", "$"],
    ["after a valid pair", "\ud83d\ude00\ud83d", "$"],
    ["object key", { a: { "k\ud800": 1 } }, "$.a.k\\ud800"],
    ["nested in arrays and objects", { a: [1, [{ b: ["ok", "\udc00"] }]] }, "$.a[1][0].b[1]"],
  ])("rejects: %s", (_label, value, path) => {
    expectCanonError(value, "LONE_SURROGATE", path);
    expect(() => canonicalHash(value)).toThrow(CanonicalizationError);
    expect(() => assertNoLoneSurrogates(value)).toThrow(CanonicalizationError);
  });

  it("preserves valid pairs in values and keys", () => {
    expect(canonicalJson("\ud83d\ude00")).toBe('"😀"');
    expect(canonicalJson({ "😀": ["👩‍💻", "\u{10000}", "\u{10ffff}", "\ufffd"] })).toBe('{"😀":["👩‍💻","\u{10000}","\u{10ffff}","\ufffd"]}');
    expect(() => assertNoLoneSurrogates({ "😀": "😀" })).not.toThrow();
  });

  it("the error is deterministic and itself well-formed", () => {
    const messages = [1, 2].map(() => {
      try {
        return canonicalJson({ "x\ud800": 1 });
      } catch (err: unknown) {
        return (err as Error).message;
      }
    });
    expect(messages[0]).toBe("Lone UTF-16 surrogate in object key at $.x\\ud800");
    expect(messages[1]).toBe(messages[0]);
  });

  it("escapeLoneSurrogates makes them visible and leaves everything else alone", () => {
    expect(escapeLoneSurrogates("a\ud83d😀\ude00")).toBe("a\\ud83d😀\\ude00");
    expect(escapeLoneSurrogates("plain 😀")).toBe("plain 😀");
  });
});

describe("sha256Hex", () => {
  it("hashes strings as UTF-8 and bytes as-is", () => {
    expect(sha256Hex("")).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    expect(sha256Hex("abc")).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    expect(sha256Hex(new TextEncoder().encode("é"))).toBe(sha256Hex("é"));
  });
});
