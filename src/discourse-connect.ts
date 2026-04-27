/**
 * Discourse Connect (SSO) — provider-side helpers.
 *
 * Discourse Connect is the protocol Discourse uses for delegated auth: an
 * external identity provider (you) handles login, and Discourse redirects
 * the user through a signed handshake to your provider endpoint. This
 * module gives you the four primitives you need to be that provider:
 *
 *   1. Verify the signature on an incoming `?sso=&sig=` callback.
 *   2. Decode the base64 payload.
 *   3. Build a signed response payload.
 *   4. (Optionally) derive a Discourse-safe username.
 *
 * The protocol uses HMAC-SHA256 in hex over the base64-encoded payload
 * string. Both the request from Discourse and the response back are signed
 * with the same shared secret (`discourse connect secret` in Discourse's
 * site_settings).
 *
 * @see https://meta.discourse.org/t/discourseconnect-official-single-sign-on-for-discourse-sso/13045
 */
import { createHmac, timingSafeEqual } from "node:crypto"

// ─── Types ──────────────────────────────────────────────────────────────────

export type DiscourseConnectConfig = {
  /**
   * Shared secret from Discourse's `discourse connect secret` site setting.
   * Discourse requires 10+ characters; we enforce the same minimum.
   */
  secret: string

  /**
   * Base URL of your Discourse instance, e.g. `https://community.example.com`.
   * Trailing slash is normalized away. Used to build `loginUrl`.
   */
  discourseUrl: string
}

/**
 * The decoded payload from Discourse's incoming callback.
 *
 * Discourse always sends at least `nonce` and `return_sso_url`. The shape
 * is open-ended — Discourse may add fields in future versions; consumers
 * see them via the index signature.
 */
export type SsoPayload = {
  /** Opaque nonce that you MUST echo back in your response. */
  nonce: string
  /** URL on the Discourse side that you MUST redirect the user to. */
  return_sso_url: string
} & Record<string, string>

/**
 * Fields you send back to Discourse after authenticating the user.
 *
 * Required on every response: `nonce`, `external_id`, `email`, `username`.
 * Everything else is optional. See Discourse's docs for the full list of
 * supported fields — extra keys are passed through verbatim.
 */
export type SsoResponseFields = {
  /** Echo of the `nonce` from the incoming payload. Required. */
  nonce: string

  /**
   * Stable, opaque identifier for this user in YOUR system. Required.
   *
   * **Critical:** once Discourse has seen a user with a given `external_id`,
   * you must keep using the same value forever. Changing it creates a new
   * Discourse account with a `-1` username suffix and orphans the old one.
   * Use a UUID or other immutable identifier — never email or username.
   */
  external_id: string

  /** User's email address. Required. */
  email: string

  /**
   * Discourse-safe username. Required. 3–20 chars, must start with an
   * alphanumeric, body may contain `[a-z0-9_.-]`. Use `deriveUsername()`
   * to generate one from an email if you don't already have one.
   */
  username: string

  /** Display name. Optional. */
  name?: string

  /** Avatar image URL. Optional. */
  avatar_url?: string

  /** Skip the welcome PM Discourse normally sends to first-login users. */
  suppress_welcome_message?: boolean

  /** Make this user a moderator. */
  moderator?: boolean

  /** Make this user an admin. */
  admin?: boolean

  /** Comma-separated group names to add to this user. */
  add_groups?: string

  /** Comma-separated group names to remove from this user. */
  remove_groups?: string

  /** Allow forward-compatible passthrough for fields Discourse adds later. */
  [key: string]: string | boolean | undefined
}

export type SsoSignedResponse = {
  /** Base64-encoded payload — set as the `sso` query param on the redirect. */
  sso: string
  /** Hex HMAC-SHA256 signature of `sso` — set as the `sig` query param. */
  sig: string
}

export type DiscourseConnect = {
  /**
   * URL the user should be sent to in order to start the SSO handshake.
   * Equivalent to `${discourseUrl}/session/sso`.
   */
  loginUrl: string

  /**
   * Verify the `sig` query param against the `sso` query param using the
   * configured secret. Constant-time comparison.
   */
  verifySignature(base64Payload: string, hexSignature: string): boolean

  /**
   * Decode a base64-encoded payload from Discourse into key=value pairs.
   * Throws if `nonce` or `return_sso_url` is missing.
   */
  parsePayload(base64Payload: string): SsoPayload

  /** Build + sign a response payload to send back to Discourse. */
  buildResponse(fields: SsoResponseFields): SsoSignedResponse
}

// ─── Factory ────────────────────────────────────────────────────────────────

/**
 * Create a Discourse Connect provider bound to your secret + Discourse URL.
 *
 * @example
 * ```ts
 * const dc = createDiscourseConnect({
 *   secret: process.env.DISCOURSE_SSO_SECRET!,
 *   discourseUrl: "https://community.example.com",
 * })
 *
 * // In your callback handler at e.g. /api/auth/discourse/sso
 * if (!dc.verifySignature(sso, sig)) return new Response("bad sig", { status: 400 })
 * const payload = dc.parsePayload(sso)
 * // ...look up the user from your session...
 * const { sso: ssoOut, sig: sigOut } = dc.buildResponse({
 *   nonce: payload.nonce,
 *   external_id: user.id,
 *   email: user.email,
 *   username: deriveUsername(user.email),
 * })
 * const dest = new URL(payload.return_sso_url)
 * dest.searchParams.set("sso", ssoOut)
 * dest.searchParams.set("sig", sigOut)
 * return Response.redirect(dest, 302)
 * ```
 */
export function createDiscourseConnect(
  config: DiscourseConnectConfig,
): DiscourseConnect {
  if (!config.secret || config.secret.length < 10) {
    throw new Error(
      "discourse-connect-provider: secret must be at least 10 characters " +
        "(must match Discourse's `discourse connect secret` site setting)",
    )
  }
  if (!config.discourseUrl) {
    throw new Error("discourse-connect-provider: discourseUrl is required")
  }

  const baseUrl = config.discourseUrl.replace(/\/+$/, "")

  return {
    loginUrl: `${baseUrl}/session/sso`,
    verifySignature: (base64, sig) =>
      verifySignature(config.secret, base64, sig),
    parsePayload,
    buildResponse: (fields) => buildResponse(config.secret, fields),
  }
}

// ─── Pure functions (also exported for direct use) ──────────────────────────

/** HMAC-SHA256 hex of `input` using `secret`. */
export function signPayload(secret: string, input: string): string {
  return createHmac("sha256", secret).update(input).digest("hex")
}

/**
 * Constant-time signature check. Returns `false` (rather than throwing) on
 * length mismatch, since `timingSafeEqual` is strict about that.
 */
export function verifySignature(
  secret: string,
  base64Payload: string,
  hexSignature: string,
): boolean {
  const expected = signPayload(secret, base64Payload)
  if (expected.length !== hexSignature.length) return false
  return timingSafeEqual(Buffer.from(expected), Buffer.from(hexSignature))
}

/**
 * Low-level: decode a base64-encoded payload into raw key=value pairs.
 * No validation — useful for inspecting outgoing response payloads (which
 * have no `return_sso_url`) or for cases where you want to handle missing
 * fields yourself.  Most consumers want `parsePayload` instead.
 */
export function decodeFields(base64Payload: string): Record<string, string> {
  const decoded = Buffer.from(base64Payload, "base64").toString("utf8")
  const params = new URLSearchParams(decoded)
  const out: Record<string, string> = {}
  for (const [k, v] of params) out[k] = v
  return out
}

/**
 * Decode an INCOMING SSO payload from Discourse into typed key=value pairs.
 *
 * Throws if `nonce` or `return_sso_url` is missing — those two are
 * mandatory in every payload Discourse sends, so a missing one means
 * something is wrong with the request.
 *
 * For inspecting your own outgoing response payloads (which have no
 * `return_sso_url`), use `decodeFields` instead.
 */
export function parsePayload(base64Payload: string): SsoPayload {
  const out = decodeFields(base64Payload)
  if (!out.nonce) {
    throw new Error(
      "discourse-connect-provider: SSO payload missing required 'nonce' field",
    )
  }
  if (!out.return_sso_url) {
    throw new Error(
      "discourse-connect-provider: SSO payload missing required 'return_sso_url' field",
    )
  }
  return out as SsoPayload
}

/**
 * Build + sign a response payload for Discourse.
 *
 * Encodes the fields as a URL query string, base64-encodes that, and
 * HMAC-signs the base64 string. Booleans are serialized as `"true"`/`"false"`.
 * `undefined` values are skipped (lets you spread optional fields cleanly).
 */
export function buildResponse(
  secret: string,
  fields: SsoResponseFields,
): SsoSignedResponse {
  const params = new URLSearchParams()
  for (const [k, v] of Object.entries(fields)) {
    if (v === undefined) continue
    params.set(k, typeof v === "boolean" ? (v ? "true" : "false") : v)
  }
  const sso = Buffer.from(params.toString(), "utf8").toString("base64")
  const sig = signPayload(secret, sso)
  return { sso, sig }
}

// ─── Username derivation ────────────────────────────────────────────────────

/**
 * Derive a Discourse-safe username from an email address.
 *
 * Discourse's username rules: 3–20 chars, must start with an alphanumeric,
 * body may contain `[a-z0-9_.-]`. This takes the email's local-part,
 * lowercases it, strips disallowed characters, strips leading non-alphanumeric
 * characters, and pads to the 3-char minimum if needed.
 *
 * Username collisions are Discourse's problem: it appends a numeric suffix
 * automatically (`jane` → `jane1` → `jane2` …). This helper just produces
 * a valid candidate.
 *
 * @example
 * deriveUsername("Jane.Doe+spam@example.com") // "jane.doe"
 * deriveUsername("a@b.c")                     // "auser"
 */
export function deriveUsername(email: string): string {
  // Treat plus-addressing as a tag, not part of the identity:
  // `jane+spam@example.com` → `jane`, not `janespam`.
  const local = email.split("@")[0]?.split("+")[0] ?? ""
  let u = local
    .toLowerCase()
    .replace(/[^a-z0-9_.-]/g, "")
    .replace(/^[^a-z0-9]+/, "")
    .slice(0, 20)
  if (u.length < 3) u = (u + "user").slice(0, 20)
  return u
}
