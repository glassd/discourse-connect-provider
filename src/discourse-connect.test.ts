import { describe, expect, it } from "vitest"

import {
  buildResponse,
  createDiscourseConnect,
  decodeFields,
  deriveUsername,
  parsePayload,
  signPayload,
  verifySignature,
} from "./discourse-connect"

const SECRET = "test-secret-with-enough-length"

describe("createDiscourseConnect", () => {
  it("builds the correct loginUrl", () => {
    const dc = createDiscourseConnect({
      secret: SECRET,
      discourseUrl: "https://community.example.com",
    })
    expect(dc.loginUrl).toBe("https://community.example.com/session/sso")
  })

  it("normalizes a single trailing slash on discourseUrl", () => {
    const dc = createDiscourseConnect({
      secret: SECRET,
      discourseUrl: "https://community.example.com/",
    })
    expect(dc.loginUrl).toBe("https://community.example.com/session/sso")
  })

  it("normalizes multiple trailing slashes", () => {
    const dc = createDiscourseConnect({
      secret: SECRET,
      discourseUrl: "https://community.example.com///",
    })
    expect(dc.loginUrl).toBe("https://community.example.com/session/sso")
  })

  it("throws if secret is shorter than 10 chars", () => {
    expect(() =>
      createDiscourseConnect({
        secret: "short",
        discourseUrl: "https://community.example.com",
      }),
    ).toThrow(/at least 10 characters/)
  })

  it("throws if secret is empty", () => {
    expect(() =>
      createDiscourseConnect({
        secret: "",
        discourseUrl: "https://community.example.com",
      }),
    ).toThrow(/at least 10 characters/)
  })

  it("throws if discourseUrl is empty", () => {
    expect(() =>
      createDiscourseConnect({ secret: SECRET, discourseUrl: "" }),
    ).toThrow(/discourseUrl is required/)
  })

  it("bound methods carry the configured secret", () => {
    const dc = createDiscourseConnect({
      secret: SECRET,
      discourseUrl: "https://community.example.com",
    })
    const built = dc.buildResponse({
      nonce: "n1",
      external_id: "u1",
      email: "a@b.c",
      username: "abc",
    })
    expect(dc.verifySignature(built.sso, built.sig)).toBe(true)
  })
})

describe("signPayload + verifySignature", () => {
  it("signPayload returns 64-char hex (SHA-256)", () => {
    const sig = signPayload(SECRET, "hello")
    expect(sig).toMatch(/^[0-9a-f]{64}$/)
  })

  it("verifies a known good signature", () => {
    const sig = signPayload(SECRET, "hello")
    expect(verifySignature(SECRET, "hello", sig)).toBe(true)
  })

  it("rejects a wrong signature", () => {
    expect(verifySignature(SECRET, "hello", "deadbeef")).toBe(false)
  })

  it("rejects a tampered payload", () => {
    const sig = signPayload(SECRET, "hello")
    expect(verifySignature(SECRET, "world", sig)).toBe(false)
  })

  it("rejects a signature made with a different secret", () => {
    const sig = signPayload("different-secret-here", "hello")
    expect(verifySignature(SECRET, "hello", sig)).toBe(false)
  })

  it("returns false (not throw) on length mismatch", () => {
    expect(verifySignature(SECRET, "hello", "abc")).toBe(false)
  })
})

describe("parsePayload", () => {
  it("decodes a base64-encoded URL query string", () => {
    const raw =
      "nonce=abc123&return_sso_url=https%3A%2F%2Fcommunity.example.com%2Fsession%2Fsso_login"
    const b64 = Buffer.from(raw).toString("base64")
    const p = parsePayload(b64)
    expect(p.nonce).toBe("abc123")
    expect(p.return_sso_url).toBe(
      "https://community.example.com/session/sso_login",
    )
  })

  it("preserves arbitrary extra fields", () => {
    const raw = "nonce=abc&return_sso_url=https://x&custom=hello"
    const b64 = Buffer.from(raw).toString("base64")
    const p = parsePayload(b64)
    expect(p["custom"]).toBe("hello")
  })

  it("throws if nonce is missing", () => {
    const b64 = Buffer.from("return_sso_url=https://x").toString("base64")
    expect(() => parsePayload(b64)).toThrow(/nonce/)
  })

  it("throws if return_sso_url is missing", () => {
    const b64 = Buffer.from("nonce=abc").toString("base64")
    expect(() => parsePayload(b64)).toThrow(/return_sso_url/)
  })
})

describe("buildResponse", () => {
  // We use `decodeFields` (not `parsePayload`) for inspecting outgoing
  // response payloads — they have no `return_sso_url`, which `parsePayload`
  // requires for incoming Discourse callbacks.

  it("round-trips through decodeFields", () => {
    const built = buildResponse(SECRET, {
      nonce: "n123",
      external_id: "uuid-here",
      email: "jane@example.com",
      username: "jane",
      name: "Jane Smith",
      suppress_welcome_message: true,
    })
    const decoded = decodeFields(built.sso)
    expect(decoded["nonce"]).toBe("n123")
    expect(decoded["external_id"]).toBe("uuid-here")
    expect(decoded["email"]).toBe("jane@example.com")
    expect(decoded["username"]).toBe("jane")
    expect(decoded["name"]).toBe("Jane Smith")
    expect(decoded["suppress_welcome_message"]).toBe("true")
  })

  it("the signature verifies with the same secret", () => {
    const built = buildResponse(SECRET, {
      nonce: "n",
      external_id: "x",
      email: "a@b.c",
      username: "abc",
    })
    expect(verifySignature(SECRET, built.sso, built.sig)).toBe(true)
  })

  it("skips fields whose value is undefined", () => {
    const built = buildResponse(SECRET, {
      nonce: "n",
      external_id: "x",
      email: "a@b.c",
      username: "abc",
      avatar_url: undefined,
    })
    const decoded = decodeFields(built.sso)
    expect("avatar_url" in decoded).toBe(false)
  })

  it("serializes false as the string 'false'", () => {
    const built = buildResponse(SECRET, {
      nonce: "n",
      external_id: "x",
      email: "a@b.c",
      username: "abc",
      suppress_welcome_message: false,
    })
    const decoded = decodeFields(built.sso)
    expect(decoded["suppress_welcome_message"]).toBe("false")
  })

  it("preserves special characters in values through encoding", () => {
    const built = buildResponse(SECRET, {
      nonce: "n",
      external_id: "x",
      email: "a+test@b.c",
      username: "abc",
      name: "A & B",
    })
    const decoded = decodeFields(built.sso)
    expect(decoded["email"]).toBe("a+test@b.c")
    expect(decoded["name"]).toBe("A & B")
  })

  it("calling parsePayload on a response throws (response has no return_sso_url)", () => {
    const built = buildResponse(SECRET, {
      nonce: "n",
      external_id: "x",
      email: "a@b.c",
      username: "abc",
    })
    expect(() => parsePayload(built.sso)).toThrow(/return_sso_url/)
  })
})

describe("decodeFields", () => {
  it("decodes without enforcing required fields", () => {
    const b64 = Buffer.from("foo=bar&baz=qux").toString("base64")
    expect(decodeFields(b64)).toEqual({ foo: "bar", baz: "qux" })
  })

  it("returns empty object for empty payload", () => {
    expect(decodeFields(Buffer.from("").toString("base64"))).toEqual({})
  })
})

describe("deriveUsername", () => {
  it("strips disallowed characters", () => {
    expect(deriveUsername("Jane.Doe+spam@example.com")).toBe("jane.doe")
  })

  it("lowercases", () => {
    expect(deriveUsername("Jane@example.com")).toBe("jane")
  })

  it("pads short usernames to 3 chars", () => {
    expect(deriveUsername("a@b.c")).toBe("auser")
  })

  it("truncates to 20 chars", () => {
    expect(
      deriveUsername("aaaaaaaaaaaaaaaaaaaaaaaaaaaa@example.com").length,
    ).toBe(20)
  })

  it("strips leading non-alphanumeric characters", () => {
    expect(deriveUsername("_hidden@b.c")).toBe("hidden")
  })

  it("preserves underscores, dots, and dashes in the body", () => {
    expect(deriveUsername("first_last.name-x@b.c")).toBe("first_last.name-x")
  })

  it("returns 'user' base for entirely invalid local-parts", () => {
    expect(deriveUsername("____@b.c")).toBe("user")
  })
})
