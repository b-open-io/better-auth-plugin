# @sigma-auth/better-auth-plugin

![Sigma Auth — Bitcoin-Native Authentication for Better Auth](assets/banner.png)

Bitcoin-native authentication for Better Auth. Users sign in with their Bitcoin wallet. Identity is a cryptographic keypair — persistent across apps, controlled only by the user.

Maintained by [Sigma Identity](https://sigmaidentity.com). For support, open an issue on [GitHub](https://github.com/b-open-io/better-auth-plugin/issues).

## AI plugin

The repository also publishes the `sigma-auth` plugin for Claude Code and
Codex. Both runtimes receive the portable authentication skills. Claude Code
discovers the canonical Siggy agent directly; Codex users can explicitly run
the bundled `codex-agent-setup` skill to install Siggy as a regular custom-agent
file into the current project (the safe default), user scope with `--user`, or
an explicit directory with `--target`.

The installer never edits global Codex configuration, never symlinks into a
plugin cache, and preserves unrelated custom agents. Start a **new Codex
session** after installation, then invoke Siggy with the runtime name
`sigma_auth_guide`.

## Features

- **Passwordless from day one** — Bitcoin wallet signatures replace passwords and magic links
- **BAP identity support** — Bitcoin Attestation Protocol provides persistent, portable user profiles
- **PKCE OAuth flow** — Fully spec-compliant authorization code flow with PKCE for public clients
- **Iframe signer** — Client-side signing without exposing private keys to your app domain
- **Local signer fallback** — Optional local TokenPass server for offline or privacy-first deployments
- **NFT-based role gating** — Assign roles based on NFT collection ownership across connected wallets
- **Token balance gating** — Grant roles when users hold minimum BSV-21 token balances
- **BAP admin whitelist** — Designate admins by Bitcoin identity key, checked at every session creation
- **Multi-identity wallets** — Users can select among multiple BAP identities at sign-in
- **Subscription tiers** — Verified subscription status flows through to your session
- **Next.js App Router** — Ready-to-use route handlers with a single import
- **Payload CMS** — Drop-in callback handler with customizable user creation
- **Convex** — Works inside `@convex-dev/better-auth` with no local auth instance required
- **Full TypeScript** — All types exported, including `SigmaUserInfo`, `BAPProfile`, and JWT claims

## Installation

```bash
bun add @sigma-auth/better-auth-plugin
# or
npm install @sigma-auth/better-auth-plugin
```

### Requirements

**Better Auth 1.7.3 or newer within v1.** This package reads and writes Sigma
accounts by `(providerId, accountId)`, with `providerId: "sigma"`. It does not
write or query the obsolete `issuer` column, and it does not require an
`account.identityStrategy` setting. Better Auth 1.7.0–1.7.2 is unsupported.

If your database applied the 1.7.0–1.7.2 issuer schema, follow the
[official upgrade cleanup](https://better-auth.com/docs/guides/1-7-upgrade-guide)
through your application's migration tooling before deploying this version:
remove the issuer NOT NULL requirement and the issuer/accountId unique index.
Retain the issuer column and its values for a reversible rollout. This plugin
performs no DDL or data backfill. Do not deploy while a required issuer column
still lacks a default, because Better Auth no longer writes that field.

Retain a unique constraint on `(providerId, accountId)` for concurrent callback
safety. Better Auth 1.7.3's core schema does not generate that compound index;
verify it in your application's schema workflow, resolve any collisions through
an owner-reviewed migration, and rehearse against fresh and existing databases.
The tests cover the real Better Auth memory adapter's field transformations and
identity filters, plus simulated driver conflicts; they do not certify a live
SQL or MongoDB migration.

### Peer dependencies

`better-auth` and `zod` are **required** peers. Everything else below is an
*optional* peer, so your package manager will not pull in anything you do not
ask for — install only what the entry points you import actually need.
(`bitcoin-auth` is a real dependency of this package and is installed for you.)

```bash
# Required for every entry point (better-auth 1.7 or newer)
bun add better-auth zod
```

`zod` is a runtime import of `/server`, `/next`, `/payload` and `/provider`, not
just the provider. It arrives transitively with `better-auth` on a flat install,
but that is not something to rely on: under pnpm's strict layout or Yarn PnP an
undeclared transitive package is not resolvable, so it is declared here.

Then, per entry point:

```bash
# ./client — typecheck only
bun add @better-fetch/fetch

# ./client/sync — typecheck only
bun add bsv-bap

# ./provider (running your own auth server)
bun add @bsv/sdk @neondatabase/serverless
bun add @better-auth/oauth-provider

# ./payload (Payload CMS integration)
bun add payload-auth

# ./agent (accept Sigma agents at your service; @bsv/sdk 4.3 or newer)
bun add @bsv/sdk
```

Tested ranges (see the changelog for 0.0.104): `better-auth` and
`@better-auth/oauth-provider` 1.7.3 through 1.7.31; `@bsv/sdk` 2.5.0 and 4.3.0
(signatures, addresses and key derivation are byte-identical across them);
`bsv-bap` 0.1.23 and 0.3.7 (the member key `/client/sync` signs with is the
same in both; `bsv-bap` 0.3 reports a different `rootAddress`/`bapId` for the
same path, which this package does not use); `payload-auth` 1.9.4 and 3.x.
`bitcoin-auth` 0.0.8 declares `@bsv/sdk ^2.0.6` as a peer and works with
SDK 4.3.0, but a strict npm install may warn until it lists 4.

`@better-auth/oauth-provider` is **not** a dependency of this package — install
it yourself, at a version matching your `better-auth` (1.7.x). Running your own
auth server needs *both* plugins configured: `sigmaProvider()` adds Bitcoin/BAP
authentication, and `oauthProvider()` is what actually issues OAuth tokens.
Without the latter your server authenticates users but cannot issue tokens to
clients.

```ts
import { oauthProvider } from "@better-auth/oauth-provider";
import { sigmaProvider } from "@sigma-auth/better-auth-plugin/provider";

betterAuth({
  plugins: [sigmaProvider(), oauthProvider({ /* ... */ })],
});
```

## Quick Start

This is the standard setup for an app that authenticates users via Sigma Identity. The whole flow takes under five minutes.

### 1. Set environment variables

```bash
# .env.local
NEXT_PUBLIC_SIGMA_CLIENT_ID=your-app-id
NEXT_PUBLIC_SIGMA_AUTH_URL=https://auth.sigmaidentity.com
SIGMA_ACCOUNT_PRIVATE_KEY=your-wif-private-key   # server-side only
```

Sign in at [auth.sigmaidentity.com](https://auth.sigmaidentity.com), open **OAuth Clients**, and register your app with its exact callback address and the public key that matches `SIGMA_ACCOUNT_PRIVATE_KEY`.

The callback helpers in this package always sign with that key. An app with no server to keep a key on can use Sigma without this package: register it as a public client and use any OAuth library with PKCE.

### 2. Configure the auth client

```typescript
// lib/auth.ts
import { createAuthClient } from "better-auth/client";
import { sigmaClient } from "@sigma-auth/better-auth-plugin/client";

export const authClient = createAuthClient({
  // No baseURL: this client talks to your own app. The plugin finds Sigma
  // through NEXT_PUBLIC_SIGMA_AUTH_URL.
  plugins: [sigmaClient()],
});
```

### 3. Add the token exchange route

```typescript
// app/api/auth/sigma/callback/route.ts
import { createCallbackHandler } from "@sigma-auth/better-auth-plugin/next";

export const runtime = "nodejs";
export const POST = createCallbackHandler();
```

### 4. Add the OAuth callback page

```typescript
// app/auth/sigma/callback/page.tsx
"use client";

import { Suspense, useEffect } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { authClient } from "@/lib/auth";

function CallbackContent() {
  const router = useRouter();
  const searchParams = useSearchParams();

  useEffect(() => {
    authClient.sigma.handleCallback(searchParams)
      .then(() => {
        // Do not keep tokens in localStorage. For a signed-in session, use
        // createBetterAuthCallbackHandler in step 3: it sets an HttpOnly cookie.
        router.push("/");
      })
      .catch((err) => {
        authClient.sigma.redirectToError(err);
      });
  }, [searchParams, router]);

  return <p>Completing sign in...</p>;
}

export default function CallbackPage() {
  return (
    <Suspense fallback={<p>Loading...</p>}>
      <CallbackContent />
    </Suspense>
  );
}
```

### 5. Add a sign-in button

```typescript
import { authClient } from "@/lib/auth";

export function SignInButton() {
  return (
    <button
      onClick={() =>
        authClient.signIn.sigma({
          clientId: process.env.NEXT_PUBLIC_SIGMA_CLIENT_ID!,
        })
      }
    >
      Sign in with Bitcoin
    </button>
  );
}
```

The user clicks the button, authenticates with their Bitcoin wallet on the Sigma Identity server, and lands back in your app with a `SigmaUserInfo` object containing their pubkey, display name, and BAP identity.

---

## Architecture

### How Bitcoin authentication works

Bitcoin auth relies on a cryptographic signature the user produces with a private key that remains in their wallet — the signature is request-specific, timestamped, and covers the request body, so replaying it against a different endpoint or a modified payload fails verification.

The flow:

1. Your app redirects to `auth.sigmaidentity.com/oauth2/authorize` with a PKCE challenge
2. Sigma's wallet gate checks whether the user has an accessible Bitcoin identity (local backup, cloud backup, or creates one)
3. The user signs a challenge with their Bitcoin private key
4. Sigma's Better Auth server validates the signature and issues an authorization code
5. Your backend exchanges the code for tokens using a Bitcoin-signed request (`X-Auth-Token` header)
6. You receive an OIDC `id_token`, an `access_token`, and the user's `SigmaUserInfo` including their `pubkey` and BAP identity

The user's identity is their Bitcoin key — stored in their wallet, verifiable cryptographically, and independent of your app's database.

### Signer architecture

The plugin supports two signing backends. Both implement the same `SigmaSigner` interface.

**Iframe signer (default)** — A hidden iframe loads `auth.sigmaidentity.com/signer`. Your app communicates with it via `postMessage`. Private keys stay on the Sigma domain and are never accessible to your JavaScript context. The iframe surfaces a password prompt when the wallet is locked.

**Local signer** — An optional [TokenPass](https://tokenpas.app) desktop application running at `http://localhost:21000`. When `preferLocal: true` is set, the client probes for the local server first and falls back to the iframe if unavailable. This enables fully offline signing.

```typescript
// Prefer local signer with iframe fallback
const authClient = createAuthClient({
  plugins: [
    sigmaClient({
      preferLocal: true,
      localServerUrl: "http://localhost:21000",
      onServerDetected: (url, isLocal) => {
        console.log(`Using ${isLocal ? "local" : "cloud"} signer: ${url}`);
      },
    }),
  ],
});
```

### Integration modes

| Mode | When to use | Session management |
|------|-------------|-------------------|
| **Mode A — OAuth client** | Your app is separate from the auth server (most apps) | Your own server session. Keep tokens on the server |
| **Mode B — Same-domain** | You run Better Auth on the same domain as your app | Session cookies + `useSession` hook |

---

## Server configuration (Mode B)

When you run Better Auth on the same domain as your app, use `sigmaCallbackPlugin` to handle the OAuth callback inside Better Auth itself. No separate API route is needed.

```typescript
// lib/auth.ts
import { betterAuth } from "better-auth";
import { sigmaCallbackPlugin } from "@sigma-auth/better-auth-plugin/server";

export const auth = betterAuth({
  plugins: [sigmaCallbackPlugin()],
});
```

```typescript
// app/api/auth/[...all]/route.ts
import { toNextJsHandler } from "better-auth/next-js";
import { auth } from "@/lib/auth";

export const { GET, POST } = toNextJsHandler(auth);
```

The client stays identical — `sigmaClient()` detects whether the auth server is on the same domain and routes the callback accordingly.

### Options

```typescript
sigmaCallbackPlugin({
  accountPrivateKey?: string;  // Default: SIGMA_ACCOUNT_PRIVATE_KEY env
  clientId?: string;           // Default: NEXT_PUBLIC_SIGMA_CLIENT_ID env
  issuerUrl?: string;          // Default: NEXT_PUBLIC_SIGMA_AUTH_URL env
  callbackPath?: string;       // Default: "/auth/sigma/callback"
  emailDomain?: string;        // Default: "sigma.local"
})
```

---

## Client API reference

All methods are available on the object returned by `createAuthClient({ plugins: [sigmaClient()] })`.

### Authentication

```typescript
// Redirect to Sigma Identity for sign-in
authClient.signIn.sigma({
  clientId: "your-app",
  callbackURL: "/auth/sigma/callback",    // default
  errorCallbackURL: "/auth/sigma/error",
  bapId: "specific-identity-id",          // for multi-identity wallets
  prompt: "select_account",               // force account selection
  forceLogin: false,                      // bypass existing session check
  scope: "openid profile email",          // default; override to add e.g. offline_access
});

// Handle the OAuth redirect in your callback page
const result = await authClient.sigma.handleCallback(searchParams);
// result: { user: SigmaUserInfo, access_token, id_token, refresh_token? }

// Redirect to error page with structured error params
authClient.sigma.redirectToError(caughtError);
```

### Identity management

```typescript
// Get the current BAP identity (set automatically after handleCallback)
const bapId = authClient.sigma.getIdentity(); // string | null

// Manually set identity (for multi-identity scenarios)
authClient.sigma.setIdentity("bap-identity-id");

// Clear stored identity on logout
authClient.sigma.clearIdentity();

// Check whether signer is ready
const ready = authClient.sigma.isReady(); // boolean
```

### Signing

The signing keys remain on `auth.sigmaidentity.com` — only the resulting signature string is returned to your JavaScript context.

```typescript
// Sign an API request (returns X-Auth-Token string)
const authToken = await authClient.sigma.sign("/api/posts", { title: "Hello" });
fetch("/api/posts", {
  method: "POST",
  headers: { "X-Auth-Token": authToken },
  body: JSON.stringify({ title: "Hello" }),
});

// Sign OP_RETURN data for Bitcoin transactions (AIP format)
const signedOps = await authClient.sigma.signAIP(["6a", "..."]);

// Encrypt a message for a specific friend (Type42 key derivation)
const ciphertext = await authClient.sigma.encrypt(
  "Hello!",
  "friend-bap-id",
  friend.pubkey,         // optional
);

// Decrypt a message from a friend
const plaintext = await authClient.sigma.decrypt(
  ciphertext,
  "friend-bap-id",
  sender.pubkey,
);

// Get your derived public key for a friend (for friend requests)
const myPubKey = await authClient.sigma.getFriendPublicKey("friend-bap-id");
```

### Signer detection

```typescript
const { url, isLocal } = await authClient.sigma.detectServer();
const signerType = authClient.sigma.getSignerType(); // "local" | "iframe" | null
```

### Wallets, NFTs and subscription tiers

`authClient.wallet`, `authClient.nft` and `authClient.subscription.getStatus()` call `/wallet/*` and `/subscription/status` under your own app's `/api/auth`. Sigma does not serve those addresses, so these methods work only if your server does. `authClient.subscription.hasTier(current, required)` compares two tiers locally.

---

## Database schema

The plugin extends your Better Auth schema. **Do not hand-write these tables** — run the CLI to generate them:

```bash
npx auth@latest generate
```

This produces the complete Drizzle schema with all plugin fields. Run your migration tool (`drizzle-kit push`, etc.) after generating.

### `user` table additions

| Column | Type | Description |
|--------|------|-------------|
| `pubkey` | `string` (unique, optional) | Bitcoin public key. Written by `/sign-in/sigma` and consumer callbacks when available. |
| `bapId` | `string` (unique, optional) | BAP identity ID. Written by consumer callbacks from the OAuth response `bap_id` claim. |
| `subscriptionTier` | `string` | Subscription tier (`free`, `plus`, `pro`, `premium`, `enterprise`). Added when `enableSubscription: true` on the provider. |
| `roles` | `string` | Comma-separated role list. Added by `sigmaAdminPlugin`. |

### `session` table additions

| Column | Type | Description |
|--------|------|-------------|
| `subscriptionTier` | `string` | Mirrors subscription tier for fast session reads |
| `roles` | `string` | Mirrors roles for fast session reads |

### `oauthClient` table additions (provider only)

These fields are additive on top of the `oauth-provider` base table. Only needed if your app acts as an OAuth provider (identity server).

| Column | Type | Description |
|--------|------|-------------|
| `ownerBapId` | `string` (optional) | BAP ID of the client owner |
| `accountPubkey` | `string` (optional) | Public key used to verify `X-Auth-Token` on token exchange |

---

## Next.js integration

### Simple callback (tokens only)

Use `createCallbackHandler` when you manage authentication state yourself (Mode A).

```typescript
// app/api/auth/sigma/callback/route.ts
import { createCallbackHandler } from "@sigma-auth/better-auth-plugin/next";

export const runtime = "nodejs";
export const POST = createCallbackHandler({
  issuerUrl: process.env.NEXT_PUBLIC_SIGMA_AUTH_URL,
  clientId: process.env.NEXT_PUBLIC_SIGMA_CLIENT_ID,
  callbackPath: "/auth/sigma/callback",
});
```

### Better Auth callback (tokens + session cookie)

Use `createBetterAuthCallbackHandler` to get a session cookie set alongside the tokens. This integrates with your local Better Auth instance.

```typescript
// app/api/auth/sigma/callback/route.ts
import { createBetterAuthCallbackHandler } from "@sigma-auth/better-auth-plugin/next";
import { auth } from "@/lib/auth-server";

export const runtime = "nodejs";
export const POST = createBetterAuthCallbackHandler({ auth });
```

With a custom user creation handler:

```typescript
export const POST = createBetterAuthCallbackHandler({
  auth,
  createUser: async (adapter, sigmaUser) => {
    return adapter.create({
      model: "user",
      data: {
        // `email` is always a string: the verified address, or this person's
        // placeholder address when `email_verified` is false (the raw value is
        // then in `unverified_email`). Never store an unverified address as
        // verified.
        email: sigmaUser.email,
        name: sigmaUser.name,
        emailVerified: sigmaUser.email_verified,
        role: "subscriber",
        createdAt: new Date(),
        updatedAt: new Date(),
      },
    });
  },
});
```

### How the callbacks find the person

`sigmaCallbackPlugin`, `createBetterAuthCallbackHandler` and
`createPayloadCallbackHandler` find the user by the linked Sigma account first
(`providerId: "sigma"`, `accountId` = Sigma's `sub`). An email is used only when
Sigma returns `email_verified: true`, and a match by email is linked only when
Better Auth's own account-linking settings allow it (`accountLinking.enabled`,
`disableImplicitLinking`, and `requireLocalEmailVerified`, which defaults to
true). Otherwise the callback answers 403 `ACCOUNT_NOT_LINKED`. An existing
user's email is never changed, and an address Sigma did not verify is never
stored as verified: a new person without a verified address gets a synthetic
`<id>@sigma.local` address with `emailVerified: false`.

Host callbacks (`findUser`, `createUser`, `updateUser`) receive a copy of the
Sigma claims (`SigmaHostUser`) where `email` is ALWAYS a string and
`email_verified` says whether it is Sigma's verified address. For a person
without a verified address `email` is their placeholder address (it matches no
real user) and a raw unverified address is only in `unverified_email`.
`email` is never undefined, so `where: { email }` in Prisma, Drizzle or Payload
can never turn into "no filter" and return the first user in the table. Look
people up by `sub` (the linked Sigma account) first; use `email` only when
`email_verified` is true.

A match by address is refused with 403 `ACCOUNT_NOT_LINKED` when that user
already has a different Sigma account, so two people never share one account.
If an earlier release (0.0.103 or before) attached an address to the wrong
person, check those users before upgrading.

The Next.js and Payload callback routes accept only `application/json` posts
whose `Origin`, when sent, is the app's own origin, so another site cannot sign
a visitor into its own account. Verified addresses are lower-cased once, for
lookup and for storing.

### Error page utility

```typescript
// app/auth/sigma/error/page.tsx
"use client";

import { parseErrorParams } from "@sigma-auth/better-auth-plugin/next";
import { useSearchParams } from "next/navigation";

export default function ErrorPage() {
  const searchParams = useSearchParams();
  const error = parseErrorParams(searchParams);

  return (
    <div>
      <h1>{error?.error ?? "Authentication failed"}</h1>
      <p>{error?.errorDescription}</p>
    </div>
  );
}
```

---

## Convex integration

For apps using `@convex-dev/better-auth`, use `sigmaCallbackPlugin` inside your Convex auth configuration. No separate callback route is needed — the plugin registers `POST /sigma/callback` inside Better Auth, and the existing catch-all proxy forwards it to Convex.

```typescript
// convex/betterAuth.ts
import { betterAuth } from "better-auth/minimal";
import { createClient, type GenericCtx } from "@convex-dev/better-auth";
import { convex } from "@convex-dev/better-auth/plugins";
import { sigmaCallbackPlugin } from "@sigma-auth/better-auth-plugin/server";
import { components } from "./_generated/api";
import type { DataModel } from "./_generated/dataModel";
import authConfig from "./auth.config";

export const authComponent = createClient<DataModel>(components.betterAuth);

export const createAuth = (ctx: GenericCtx<DataModel>) =>
  betterAuth({
    baseURL: process.env.SITE_URL,
    secret: process.env.BETTER_AUTH_SECRET,
    database: authComponent.adapter(ctx),
    plugins: [
      convex({ authConfig }),
      sigmaCallbackPlugin(),
    ],
  });
```

Set environment variables in your Convex deployment:

```bash
bunx convex env set SIGMA_ACCOUNT_PRIVATE_KEY "<your-wif-key>"
bunx convex env set NEXT_PUBLIC_SIGMA_CLIENT_ID "your-app-id"
```

Delete `app/api/auth/sigma/callback/route.ts` if you previously had one — the catch-all proxy handles it.

---

## Payload CMS integration

```typescript
// app/api/auth/sigma/callback/route.ts
import configPromise from "@payload-config";
import { createPayloadCallbackHandler } from "@sigma-auth/better-auth-plugin/payload";

export const runtime = "nodejs";
export const POST = createPayloadCallbackHandler({ configPromise });
```

With custom user creation:

```typescript
export const POST = createPayloadCallbackHandler({
  configPromise,
  createUser: async (payload, sigmaUser) => {
    return payload.create({
      collection: "users",
      data: {
        // Always a string: the verified address, or a placeholder.
        email: sigmaUser.email,
        name: sigmaUser.name,
        emailVerified: sigmaUser.email_verified,
        bapId: sigmaUser.bap_id,
        role: ["subscriber"],
      },
    });
  },
});
```

### Payload callback options

```typescript
interface PayloadCallbackConfig {
  configPromise: Promise<unknown>;   // required
  issuerUrl?: string;                // Default: NEXT_PUBLIC_SIGMA_AUTH_URL
  clientId?: string;                 // Default: NEXT_PUBLIC_SIGMA_CLIENT_ID
  accountPrivateKey?: string;         // Default: SIGMA_ACCOUNT_PRIVATE_KEY
  callbackPath?: string;             // Default: "/auth/sigma/callback"
  usersCollection?: string;          // Default: "users"
  sessionsCollection?: string;       // Default: "sessions"
  sessionCookieName?: string;        // Default: "better-auth.session_token"
  sessionDuration?: number;          // Default: 30 days (ms)
  createUser?: (payload, sigmaUser) => Promise<{ id: string | number }>;
  findUser?: (payload, sigmaUser) => Promise<{ id: string | number } | null>;
}
```

---

## Admin plugin

`sigmaAdminPlugin` resolves roles dynamically at session creation based on on-chain state. It works alongside Better Auth's built-in `admin` plugin — static roles set via `admin.setRole()` are preserved alongside dynamic ones.

```typescript
import { betterAuth } from "better-auth";
import { admin } from "better-auth/plugins";
import { sigmaAdminPlugin } from "@sigma-auth/better-auth-plugin/server";

export const auth = betterAuth({
  plugins: [
    sigmaAdminPlugin({
      // Grant a role to holders of a specific NFT collection
      nftCollections: [
        { id: "abc123_0", role: "pixel-fox-holder" },
        { id: "def456_0", role: "premium" },
      ],

      // Grant a role based on minimum token balance
      tokenGates: [
        { ticker: "GM", threshold: 75000, role: "premium" },
        { ticker: "GM", threshold: 1000000, role: "whale" },
      ],

      // Grant admin role to specific BAP identities
      adminBAPIds: [process.env.SUPERADMIN_BAP_ID!],

      // Fetch connected wallets for NFT/token checking
      getWalletAddresses: async (userId) => {
        return db.query("SELECT address FROM wallets WHERE user_id = $1", [userId]);
      },

      // NFT ownership check (implement with your indexer)
      checkNFTOwnership: async (address, collectionId) => {
        const nfts = await fetchNftUtxos(address, collectionId);
        return nfts.length > 0;
      },

      // Token balance check (implement with your indexer)
      getTokenBalance: async (address, ticker) => {
        return fetchTokenBalance(address, ticker);
      },

      // BAP profile resolver
      getBAPProfile: async (userId) => {
        return db.profiles.findByUserId(userId);
      },

      // Custom role resolution logic
      extendRoles: async (user, bap, address) => {
        const roles: string[] = [];
        if (await isVerifiedCreator(bap?.idKey)) {
          roles.push("creator");
        }
        return roles;
      },
    }),

    admin({ defaultRole: "user" }),
  ],
});
```

Roles are attached to both `session.user.roles` and `user.roles` as a comma-separated string, updated on every session creation and session fetch.

---

## Agents at your service (`/agent`)

An AI agent can act for its owner at your service with nobody present. The
agent keeps its own key. Its authority is the permission its owner's wallet
signed in Sigma's Add agent: a BRC-169 delegation certificate naming the
agent's key. The agent calls you over BRC-103 mutual authentication (BRC-104
over HTTP) with its own key and sends that certificate with a keyring for your
key. There is no bearer token.

### Which key is yours

Your service's agent key is its **BRC-103 identity key**: the key your BRC-104
server signs the handshake at `POST /.well-known/auth` with. BRC-103 carries a
certificate's fields to exactly that key (a verifiable certificate's keyring
is made for the session peer), so an agent learns it from the handshake and
nothing else is published. Use a key kept for this, not your OAuth client key.

### The service

Run a BRC-104 server with that key (for Express,
`@bsv/auth-express-middleware`), and check each agent request inside it:

```ts
import { createAgentCheck } from "@sigma-auth/better-auth-plugin/agent";

const agents = createAgentCheck({
  sigmaUrl: "https://auth.sigmaidentity.com",
  serviceKey: process.env.SERVICE_AGENT_KEY, // 64 hex; the BRC-104 server's key
  // Needed only if agents spend. Each is one atomic statement on your database.
  reserve: async ({ principalIdentityKey, serialNumber, satoshis, totalCap }) => {
    await sql`INSERT INTO agent_spend (principal, serial, spent)
              VALUES (${principalIdentityKey}, ${serialNumber}, 0)
              ON CONFLICT DO NOTHING`;
    const held = await sql`UPDATE agent_spend SET spent = spent + ${satoshis}
              WHERE principal = ${principalIdentityKey} AND serial = ${serialNumber}
                AND spent + ${satoshis} <= ${totalCap}`;
    return held.count === 1;
  },
  release: async ({ principalIdentityKey, serialNumber, satoshis }) => {
    await sql`UPDATE agent_spend SET spent = spent - ${satoshis}
              WHERE principal = ${principalIdentityKey} AND serial = ${serialNumber}`;
  },
});

// Inside the BRC-104 authenticated route:
const verdict = await agents.verify({
  identityKey: req.auth.identityKey, // from the BRC-104 layer, never the body
  delegation: req.body.delegation,
  scope: "mint",
  satoshis: 1200, // give it for every action that spends
});
if (!verdict.ok) {
  return res.status(403).json({ error: verdict.code, message: verdict.message });
}
try {
  // Act for verdict.principalIdentityKey (the owner, verdict.delegator), via verdict.agentIdentityKey.
} catch (error) {
  await verdict.release?.(); // the action failed: give the reserved amount back
  throw error;
}
```

`verify` refuses, and never throws, unless every check passes, in this order:
the request was signed by the certificate's subject; the owner's signature
holds; the keyring opens every field with your key; the permission has not
expired and covers `scope`; when `satoshis` is given, it is within the
per-action cap (`perActionCap`, or `totalCap` when that is unset) and within
`totalCap`. Then, all at once, Sigma says the permission is on
(`GET {sigmaUrl}/api/brc169/delegations/status?serialNumber=...`, never
cached), the owner's `@handle@domain`
resolves to the signer (BRC-169 section 5.7), and the certificate's revocation
output is unspent on WhatsOnChain. A lookup that does not answer is a refusal.

Last, for an action that spends under a permission with a `totalCap`, `verify`
calls your `reserve` once. The running total is yours to keep, per
`principalIdentityKey` and `serialNumber`, and `reserve` must add `satoshis` to
it in one atomic conditional step, as the `UPDATE ... WHERE spent + amount <=
totalCap` above does, so that two requests at once cannot both pass a total
only one fits. `false`, or an error, refuses with `CAP_EXCEEDED`. A passing
verdict then carries `release()`: call it if the action fails, and it calls
your `release` with the same amount, once. Give `reserve` and `release`
together; without them, a spend under a `totalCap` is refused.

Every outbound request reaches public HTTPS addresses only, pinned to the
address that was checked, without redirects, 5 seconds and 64 KiB at most.
Pass `fetch` only for tests or a local Sigma.

| Code | Meaning |
| --- | --- |
| `INVALID_REQUEST` | No BRC-103 key, a scope that is not one BRC-169 token, a bad amount, or a spend under a `totalCap` with no `reserve`. |
| `INVALID_PRESENTATION` | No delegation certificate, or no keyring. |
| `SUBJECT_MISMATCH` | The key that signed the request is not the certificate's subject. |
| `BAD_SIGNATURE` | The owner's signature does not verify. |
| `FIELDS_UNREVEALED` | The keyring does not open every field for your key. |
| `INVALID_FIELDS` | The opened fields do not follow BRC-169. |
| `EXPIRED` | The permission has expired. |
| `EXPIRY_HEIGHT_UNVERIFIABLE` | The permission ends at a block height, which is not checked. |
| `ACTION_OUT_OF_SCOPE` | The owner's grant does not cover `scope`. |
| `CAP_REQUIRED` / `CAP_EXCEEDED` | The action spends and there is no cap, or it is over a cap, or `reserve` did not hold it. |
| `REVOKED` / `REVOCATION_UNKNOWN` | The owner switched the permission off or removed the agent (Sigma says so at once; the on-chain off switch is spent later), or its state could not be read. |
| `ROOT_DELEGATOR_UNRESOLVED` / `ROOT_CERTIFIER_MISMATCH` | The owner's handle did not resolve, or belongs to another key. |

### The agent

```ts
import { presentAgentPermission } from "@sigma-auth/better-auth-plugin/agent";

const response = await presentAgentPermission({
  url: "https://service.example/api/mint",
  agentKey, // the agent's own private key, 64 hex
  permission, // the certificate the owner signed
  subjectKeyring, // the field keys that came with it
  body: { collectionId: "..." },
});
```

It learns the service's key from the handshake (`serviceIdentityKey(url, wallet)`
does only that), builds the keyring for it, sends the request pinned to that
key, and never pays. `sigma agent present` in `@sigma-auth/cli` does the same.

## Provider plugin (running your own auth server)

If you are building a Sigma-compatible auth server (like `auth.sigmaidentity.com` itself), use `sigmaProvider` to add Bitcoin signature verification to the OIDC token endpoint and BAP identity support.

```typescript
import { betterAuth } from "better-auth";
import { sigmaProvider, createBapOrganization } from "@sigma-auth/better-auth-plugin/provider";

export const auth = betterAuth({
  plugins: [
    sigmaProvider({
      // Resolve Bitcoin pubkey to BAP identity
      resolveBAPId: async (pool, userId, pubkey, register) => {
        const result = await pool.query(
          "SELECT bap_id FROM profile WHERE account_pubkey = $1",
          [pubkey],
        );
        return result.rows[0]?.bap_id ?? null;
      },

      getPool: () => databasePool,

      cache: redisClient,

      enableSubscription: true,

      debug: process.env.NODE_ENV === "development",

      // Let the application create the organization itself
      organizations: { ensureOnEnrollment: false },
    }),

    // BAP identities map to organizations (one org per identity)
    createBapOrganization(),
  ],
});
```

### `organizations.ensureOnEnrollment`

By default the provider writes the `organization` and `member` rows for a BAP identity itself while enrolling a user, during sign-up and sign-in. That default is `true`, so setting nothing keeps the existing behaviour. Set it to `false` when the application creates the organization after its own profile row, e.g. sigma-auth, where `organization.id` carries a foreign key onto a profile the application writes later in the flow — with the option off the plugin performs no organization or member write at all and logs one debug line instead.

### What a signature covers

For the `authorization_code` and `refresh_token` grants the hook verifies the
`X-Auth-Token` over the exact bytes of the urlencoded form it received, which is
what Better Auth reads (repeated `resource` values included). A request that
names two services is therefore signed as `...&resource=a&resource=b`. The text
rebuilt from the parsed body is still accepted when it carries exactly the same
field/value pairs as the form, so apps that sign `new URLSearchParams(body)` and
send the same string need no change. A request whose form carries a field, a
repeated field or a value that the signature did not cover is refused. Direct
server calls and JSON bodies have no raw form and use the rebuilt text.

An `Authorization: Basic` header must name the same client as `client_id`.

### `syncProfileToUser`

By default (`true`, unchanged) the selected identity's name and image are copied
onto the Better Auth `user` row at sign-in and at each code exchange, because the
id_token's `name` and `picture` come from `user.name` and `user.image`. `user`
is one row per person, so it shows whichever identity signed in last. A host
that supplies identity claims itself (userinfo and `customIdTokenClaims` reading
the grant's `referenceId`) can set `syncProfileToUser: false`; the provider then
writes nothing to `user` and skips the profile read.

### When the token endpoint needs a Bitcoin signature

`POST /oauth2/token` covers both `authorization_code` and `refresh_token`. These rules hold whatever any option says:

- **An app with an `accountPubkey` or an `ownerBapId`** sends a valid Bitcoin-signed `X-Auth-Token`. The one exception is an app registered for the Bitcoin assertion method (`/provider/bitcoin-client-authentication`): it sends that assertion instead, and Better Auth checks it against the app's own key. Such an app can never authenticate with a JWT assertion or a client secret.
- **An app stored with `tokenEndpointAuthMethod: "none"` that also holds a client secret** needs the signature too.
- **Any other app has no Bitcoin key,** so Better Auth checks the method it registered:
  - PKCE for `"none"`;
  - its client secret, sent in a Basic header (with or without `client_id` in the form) or in the form;
  - its own keys (`private_key_jwt`).

  This holds only when the request names that one client everywhere Better Auth reads one from:
  - **For a public client:** the body, the raw form, the query, the URL and the `Authorization` header. The request may carry no other credential.
  - **For any other client:** the body, the raw form, a Basic header (decoded as Better Auth decodes it), and the `iss` and `sub` of a `client_assertion`. `iss` and `sub` must be equal, and must match `client_id` when one is sent.

  Otherwise the signature is required.

### `resolveOAuthClientAuthentication` (optional deny policy)

Without this option, the rules above decide. With it, an app with no key and no owner is left to Better Auth only when `resolveOAuthClientAuthentication(clientId, client)` returns the mode matching its stored row:
- `"standard-public"` for a `"none"` row;
- `"better-auth-client"` for any other method.

Any other answer keeps the signature requirement, and a throw or rejection fails the request.

The resolver gates every path for these apps, client assertions included. The one path it does not see is an app registered for the Bitcoin assertion method, which Better Auth checks against the app's own key. For a request with a client assertion, the client judged is the one `client_id` names, or, when there is none, the one the assertion's `iss` and `sub` name. `iss` and `sub` must be equal, and must match `client_id` when both are present; otherwise the request is refused with `invalid_client`. Only `"better-auth-client"` lets such an app's assertion through to Better Auth; any other answer, or a throw, is `invalid_client`. An app registered for the Bitcoin assertion method is checked by Better Auth against its own key. Without a resolver, assertions are left to Better Auth as described above.

The resolver cannot let a keyed or owned app skip its signature. It receives a deep-frozen copy of the row, is called on every request, and must decide from the server's own record of how the client registered, never from request metadata.

### `additionalGrantTypes`

The token hook accepts `authorization_code` and `refresh_token` and refuses every other `grant_type`. To leave another official grant to Better Auth, name it on the plugin: `sigmaProvider({ additionalGrantTypes: ["client_credentials"] })`. The client still has to authenticate as described above, and the grant still has to be enabled in the OAuth provider and on the client.

The provider plugin intercepts `POST /oauth2/token` to validate the Bitcoin-signed `X-Auth-Token` header — verifying the signature pubkey matches the `accountPubkey` registered for the OAuth client — and, unless `syncProfileToUser` is `false`, to update the user's name and avatar from their selected BAP profile once the token exchange succeeds.

---

## Type reference

### `SigmaUserInfo`

Returned by `handleCallback` and the `userinfo` endpoint.

```typescript
interface SigmaUserInfo {
  sub: string;              // User ID
  name?: string;
  given_name?: string;
  family_name?: string;
  picture?: string;
  email?: string;           // RAW userinfo: verified or not. Host callbacks get `SigmaHostUser`, where it is always a string
  email_verified?: boolean; // only a strict true makes `email` an identifier
  pubkey: string;           // Bitcoin public key
  bap_id?: string;          // BAP identity ID
  bap?: BAPProfile;         // Full BAP profile
}
```

### `BAPProfile`

```typescript
interface BAPProfile {
  idKey: string;            // BAP identity key
  rootAddress: string;      // Root Bitcoin address
  currentAddress?: string;
  identity?: {
    "@type"?: string;
    alternateName?: string; // Display name
    givenName?: string;
    familyName?: string;
    image?: string;
    banner?: string;
    description?: string;
  };
}
```

### `OAuthCallbackResult`

```typescript
interface OAuthCallbackResult {
  user: SigmaUserInfo;
  access_token: string;
  id_token: string;         // OIDC JWT
  refresh_token?: string;
}
```

### `SubscriptionStatus`

```typescript
interface SubscriptionStatus {
  tier: "free" | "plus" | "pro" | "premium" | "enterprise";
  isActive: boolean;
  nftOrigin?: string;
  walletAddress?: string;
  expiresAt?: Date;
  features?: string[];
}
```

---

## Troubleshooting

### 403 on token exchange

**Symptom:** OAuth completes, redirect comes back with `?code=...`, but then you get "Token Exchange Failed — Server returned 403."

**Cause:** Better Auth's CSRF protection rejects the POST because the requesting origin is not in `trustedOrigins`. This is common on Vercel preview deployments where URLs change per branch.

**Fix:** Add Vercel's automatic environment variables to `trustedOrigins`:

```typescript
export const auth = betterAuth({
  trustedOrigins: [
    "https://your-production-domain.com",
    process.env.VERCEL_URL ? `https://${process.env.VERCEL_URL}` : "",
    process.env.VERCEL_BRANCH_URL ? `https://${process.env.VERCEL_BRANCH_URL}` : "",
    "http://localhost:3000",
  ].filter(Boolean),
});
```

This is a Better Auth configuration requirement.

### Callback URL not registered

Register every domain you deploy to — including Vercel preview URLs — as an allowed redirect URI in your Sigma OAuth client settings.

### `web clients require https redirect URIs on non-loopback hosts`

A public app or agent registered itself with a localhost callback as a web app: it sent `"application_type": "web"` or left the field out. Register again with `"application_type": "native"`:

```bash
curl -X POST https://auth.sigmaidentity.com/api/auth/oauth2/register \
  -H 'Content-Type: application/json' \
  -d '{
    "client_name": "My agent",
    "application_type": "native",
    "redirect_uris": ["http://localhost:8787/callback"],
    "token_endpoint_auth_method": "none",
    "grant_types": ["authorization_code", "refresh_token"],
    "response_types": ["code"]
  }'
```

Send `application_type` every time: `"native"` when the app runs on the person's own computer, with a localhost or custom-scheme callback; `"web"` when it is hosted, with an `https` callback.

This is for apps that register themselves. An app that uses this package's callback helpers is registered in your Sigma account instead, with its signing key.

### Old refresh token used again

Keep only the newest refresh token. Using an old one again ends all of that person's sign-ins to your app, on every device.

### `SIGMA_ACCOUNT_PRIVATE_KEY` mismatch

The WIF key in your environment must correspond to the public key registered as `accountPubkey` on your OAuth client record. If they differ, the signature verification step will reject every token exchange with `invalid_client`.

To verify: derive the public key from your WIF using `@bsv/sdk`, then compare it to the `accountPubkey` in your database.

### `Missing id_token in token response`

Ensure the `openid` scope is included in the authorization request. It is required for OIDC `id_token` issuance. The plugin defaults to `"openid profile email"`, which covers this — you only need to think about this if you've overridden the `scope` option and removed `openid`.

### `email` is missing from the userinfo response

There are two normal reasons:

- The app did not ask for the `email` scope. The plugin asks for `openid profile email` by default.
- The person has no confirmed email. Sigma gives an address only after its code is confirmed, so many people have none.

Handle a missing email. Recognize people by `sub`, never by email alone. The callbacks already do this: see [How the callbacks find the person](#how-the-callbacks-find-the-person).

### Local signer not detected

The local [TokenPass](https://tokenpas.app) server must be running at `http://localhost:21000` (or your configured `localServerUrl`) before the page loads. The probe runs once on initialization; if the server starts after the page loads, call `authClient.sigma.detectServer()` to retry.

---

## Claude Code plugin

An AI-assisted setup plugin is available for Claude Code:

```bash
claude plugin install sigma-auth@b-open-io
```

Available skills:

| Skill | Command | Description |
|-------|---------|-------------|
| setup-nextjs | `/sigma-auth:setup-nextjs` | Project detection, env validation, and health check |
| setup-convex | `/sigma-auth:setup-convex` | Convex + Better Auth integration guide |
| bitcoin-auth-diagnostics | `/sigma-auth:bitcoin-auth-diagnostics` | Diagnose token verification and signature errors |
| tokenpass | `/sigma-auth:tokenpass` | Token-gated access patterns with NFT ownership |
| device-authorization | `/sigma-auth:device-authorization` | Device authorization flow for CLI tools and IoT |

---

## Why Bitcoin authentication

| Concern | Password auth | Bitcoin auth |
|---------|--------------|--------------|
| Password breach | All users affected | Irrelevant — authentication uses cryptographic signatures |
| Account recovery | Email link or support ticket | Encrypted backup, recoverable by the user |
| Identity portability | Locked to one provider | Same identity works across any Sigma-compatible app |
| Phishing resistance | Vulnerable to credential theft | Signatures are request-specific and non-replayable |
| Privacy | Provider knows your email | Only your pubkey is required |
| Regulatory exposure | PII storage obligations | No PII unless the user voluntarily provides it |

The Sigma Identity flow is a single redirect with the same UX as "Sign in with Google" — the difference is that the resulting identity belongs to the user and works across every app that accepts Bitcoin signatures.

---

## Resources

- **Sigma Identity** — [sigmaidentity.com](https://sigmaidentity.com)
- **Full documentation** — [sigmaidentity.com/docs](https://sigmaidentity.com/docs)
- **Better Auth** — [better-auth.com](https://www.better-auth.com)
- **BAP specification** — [bap.network](https://bap.network)
- **GitHub** — [github.com/b-open-io/better-auth-plugin](https://github.com/b-open-io/better-auth-plugin)
- **Issues** — [github.com/b-open-io/better-auth-plugin/issues](https://github.com/b-open-io/better-auth-plugin/issues)

## License

MIT
