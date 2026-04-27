# discourse-connect-provider

Tiny TypeScript helpers for acting as the **Discourse Connect (SSO)** identity
provider for your Discourse community. ~200 lines of code, zero runtime
dependencies, framework-neutral.

If you run a Discourse forum and you already have your own user database
elsewhere (a SaaS app, a course platform, a membership site), you don't want
users to sign up twice. Discourse Connect is the protocol that lets your app
hand-sign a "this user is who they claim to be" token to Discourse. This
library gives you the four primitives needed to be that signing party.

```ts
import { createDiscourseConnect, deriveUsername } from "discourse-connect-provider"

const dc = createDiscourseConnect({
  secret: process.env.DISCOURSE_SSO_SECRET!,
  discourseUrl: "https://community.example.com",
})

// In your callback handler at e.g. /api/auth/discourse/sso?sso=...&sig=...
if (!dc.verifySignature(sso, sig)) return new Response("bad sig", { status: 400 })

const payload = dc.parsePayload(sso)
const user = await getCurrentUser()  // however you do it

const { sso: ssoOut, sig: sigOut } = dc.buildResponse({
  nonce: payload.nonce,
  external_id: user.id,           // STABLE forever — see "external_id" below
  email: user.email,
  username: deriveUsername(user.email),
  name: user.name,
})

const dest = new URL(payload.return_sso_url)
dest.searchParams.set("sso", ssoOut)
dest.searchParams.set("sig", sigOut)
return Response.redirect(dest, 302)
```

## Install

This is a public source repo — there's no npm package (yet). Pick whichever
works for your setup:

```bash
# Option 1 — copy the source files into your project
curl -O https://raw.githubusercontent.com/glassd/discourse-connect-provider/main/src/discourse-connect.ts

# Option 2 — install directly from GitHub
bun add github:glassd/discourse-connect-provider
# or
npm install github:glassd/discourse-connect-provider
```

The library has zero runtime dependencies — just `node:crypto` from Node's
stdlib. Works on Node 18+, Bun, and Deno (via `node:` shim).

## What it does

Discourse Connect (formerly "Discourse SSO") is a redirect-based SSO protocol.
Your app is the identity provider; Discourse is the consumer. The full
handshake:

```
1. User clicks "Open community" in your app.
2. Browser → https://community.example.com/session/sso
3. Discourse builds payload `nonce=...&return_sso_url=...`
   → base64-encodes
   → HMAC-SHA256 signs (hex, with the shared secret)
   → 302 redirects to YOUR endpoint with ?sso=&sig=
4. Your endpoint verifies sig, decodes payload, checks your own session,
   builds a response payload (nonce, email, external_id, username, name),
   base64-encodes, HMAC-signs, 302 redirects to return_sso_url with ?sso=&sig=
5. Discourse verifies, creates/reuses an account keyed on external_id,
   user lands in the forum logged in.
```

The signature is always over the **base64 string** (not the decoded
key=value form). This catches everyone the first time — easy to get wrong.

## API

### `createDiscourseConnect(config)`

Bind your secret + Discourse URL once, get back an object with methods that
already know about both. Recommended for most uses.

```ts
const dc = createDiscourseConnect({
  secret: string,         // 10+ chars; matches Discourse's `discourse connect secret`
  discourseUrl: string,   // e.g. "https://community.example.com"
})

dc.loginUrl                         // "https://community.example.com/session/sso"
dc.verifySignature(base64, hex)     // boolean (constant-time)
dc.parsePayload(base64)             // SsoPayload (throws on missing nonce/return_sso_url)
dc.buildResponse(fields)            // { sso, sig }
```

### Pure functions

If you'd rather pass the secret per-call (e.g. multi-tenant), use these:

```ts
signPayload(secret, input)                  // returns hex HMAC-SHA256
verifySignature(secret, base64, hex)        // boolean (constant-time)
parsePayload(base64)                        // SsoPayload (validates nonce + return_sso_url)
decodeFields(base64)                        // Record<string, string> (no validation — for inspecting outgoing payloads)
buildResponse(secret, fields)               // { sso, sig }
deriveUsername(email)                       // Discourse-safe username from email local-part
```

### Response fields

`buildResponse` accepts everything Discourse documents, plus arbitrary
forward-compatible fields:

| Field                       | Required | Notes                                                          |
| --------------------------- | -------- | -------------------------------------------------------------- |
| `nonce`                     | yes      | Echo from the incoming payload                                 |
| `external_id`               | yes      | Stable, immutable identifier in YOUR system — see below        |
| `email`                     | yes      |                                                                |
| `username`                  | yes      | 3–20 chars, `[a-z0-9_.-]`, alphanumeric start                  |
| `name`                      | no       | Display name                                                   |
| `avatar_url`                | no       |                                                                |
| `suppress_welcome_message`  | no       | Skip the "Welcome to the community" PM                         |
| `moderator` / `admin`       | no       | Grant role                                                     |
| `add_groups` / `remove_groups` | no    | Comma-separated group names                                    |

Any other key Discourse accepts (current or future) is passed through
verbatim — the type signature has an open `[key: string]: …` index.

## Things that bite

### `external_id` is forever

Once Discourse has seen a user with a given `external_id`, you **must** keep
sending the same value for that user. Changing it creates a new Discourse
account with a `-1` username suffix and orphans the old one — including
their post history, badges, and DMs.

Use a stable, opaque identifier. Good: a UUID from your database, your
auth provider's `sub` claim. Bad: email, username, anything the user can
edit.

### `force_https` when Discourse is behind a TLS-terminating proxy

If your Discourse runs behind Traefik / nginx / Cloudflare with TLS
terminated at the proxy, Discourse sees the inbound request as `http://`
and generates `http://`-scheme `return_sso_url` values in the SSO
handshake. Your callback then redirects users back to an `http://` URL,
which fails or downgrades.

Fix: in Discourse `/admin/site_settings`, search for `force https` and
turn it on. The `DISCOURSE_ENABLE_HTTPS` env var is supposed to flip
this on first boot but doesn't always stick — check the actual setting
in the admin UI.

### Username collisions

`deriveUsername` produces a valid candidate, not a unique one. Discourse
handles collisions automatically by appending a numeric suffix
(`jane` → `jane1` → `jane2` …). If you have admins or bots whose names
might collide with real users' derived usernames, give them a clear
prefix (e.g. `om-admin`) and add it to Discourse's `reserved_usernames`
site setting (which supports glob patterns like `om-*`).

### Validate `return_sso_url` before redirecting

The signature check above proves Discourse signed the payload — but if
your secret leaks, an attacker could craft a payload with a `return_sso_url`
pointing at a phishing site. Belt-and-braces: verify the URL's hostname
matches your configured Discourse host before redirecting. Compare on
hostname, not full origin — TLS-terminating proxies can produce scheme
or port mismatches even when the host is correct.

```ts
const dest = new URL(payload.return_sso_url)
const expected = new URL(config.discourseUrl).hostname
if (dest.hostname !== expected) {
  return new Response(`return_sso_url host (${dest.hostname}) does not match`, { status: 400 })
}
```

### Bounce unauthenticated users through your login flow

If a user clicks "Open community" without being logged into your app yet,
you need to send them through your signup/login flow and resume the SSO
round-trip after. The clean pattern is to encode the original SSO query
into a `?next=` parameter on your login route, then redirect to it after
auth succeeds:

```ts
if (!user) {
  const next = `/api/auth/discourse/sso?sso=${encodeURIComponent(sso)}&sig=${encodeURIComponent(sig)}`
  return Response.redirect(`/login?next=${encodeURIComponent(next)}`, 302)
}
```

Validate `next` server-side (must start with `/`, must not start with
`//`) to prevent open-redirect issues.

## Why this exists

Built while wiring up a Discourse community for a course platform. The
existing community packages for this protocol are mostly Ruby (Discourse
itself) or stale JavaScript. There wasn't a small, modern, typed,
zero-dependency thing to drop into a TanStack Start / Next.js / Hono
backend, so this is that.

If you're integrating Discourse with a TypeScript app, the goal is that
this gets you from zero to working SSO in about 30 minutes, including
the gotchas I learned the hard way.

## Tests

```bash
bun install
bun test
```

32 unit tests covering signing, verification, payload encode/decode,
edge cases on the username derivation, and round-trip integrity.

## License

MIT — see [LICENSE](./LICENSE).
