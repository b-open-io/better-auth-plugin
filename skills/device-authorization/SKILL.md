---
name: device-authorization
description: This skill should be used when the user asks to "implement device auth", "add device authorization", "authenticate desktop app", "authenticate CLI tool", "sign an agent in", "connect to an MCP server that uses Sigma", "device code flow", "RFC 8628", or "poll for token". Picks the right Sigma sign-in for CLIs, desktop apps, agents and devices without a browser, and covers the device code flow.
version: 0.2.0
---

# Signing in from a CLI, a desktop app, an agent or a device

## Pick the flow

| You need | Use |
| --- | --- |
| A service that uses Sigma, such as an MCP server | [Sign in to a service](#sign-in-to-a-service-that-uses-sigma) |
| Tokens for your own app, and the program can open a browser | [Register your own client](#register-your-own-client), with a localhost callback |
| Only to know who is at a device that can't open a browser | [Device code](#device-code) |
| A program that acts for someone, with its own keys and limits | An agent: https://sigmaidentity.com/docs/guides/agents |

## Sign in to a service that uses Sigma

To use a service that signs people in with Sigma, such as an MCP server:

1. Add the service's MCP address to your client, for example `https://mcp.mintflow.me`.
2. The service answers 401 and names Sigma. Your client registers itself and opens Sigma in the person's browser.
3. The person signs in and approves. Your client receives its token by itself.

That is the whole path. There is no API token to create, copy or paste, and nothing to set up at Sigma first. If your client cannot open a browser, give the person the link.

## Register your own client

If you write your own client, register it first. No sign-in is needed:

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

Send `application_type` every time you register:

- `"native"` when you run on the person's own computer, with a callback such as `http://localhost:8787/callback`, `http://127.0.0.1:8787/callback` or a custom scheme.
- `"web"` when you are hosted, with an `https` callback.

Also send `"token_endpoint_auth_method": "none"`. Without it, Sigma registers an app that needs its own signing key: registration works, but sign-in fails later. The port of a localhost callback may differ at sign-in; the host and path must match what you registered.

**Error: `web clients require https redirect URIs on non-loopback hosts`.** You registered a localhost callback as a web app. Register again with `"application_type": "native"`. Nothing is wrong with the service or the person's account.

Then use the authorization code flow with PKCE (S256), and name the service as `resource`. Keep only the newest refresh token. Using an old one again ends all of that person's sign-ins to your app, on every device. Code: https://sigmaidentity.com/docs/setup/public-client

## Device code

A device shows a code, the person approves it in a browser, and the device learns who they are. **That is all it can do.** The session can read who signed in and sign out, nothing else. It lasts 30 days from approval and is not renewed.

### 1. Ask for a code

```typescript
const SIGMA = "https://auth.sigmaidentity.com";
const CLIENT_ID = "your-client-id";

const response = await fetch(`${SIGMA}/api/auth/device/code`, {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ client_id: CLIENT_ID, scope: "openid profile" }),
});
if (!response.ok) throw new Error(`Device code failed: ${response.status}`);
const device = await response.json();
// device_code, user_code, verification_uri, verification_uri_complete,
// expires_in (900 seconds), interval (5 seconds)
```

Show `user_code` and `verification_uri`. Keep `device_code` private. The person should approve only if they started this themselves.

### 2. Wait for approval

```typescript
async function waitForApproval(deviceCode: string, interval: number) {
  let wait = interval * 1000;
  while (true) {
    await new Promise((resolve) => setTimeout(resolve, wait));
    const response = await fetch(`${SIGMA}/api/auth/device/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: deviceCode,
        client_id: CLIENT_ID,
      }),
    });
    if (response.status === 429) {
      const seconds = Number(response.headers.get("Retry-After")) || interval;
      wait = Math.max(wait, seconds * 1000);
      continue;
    }
    const data = await response.json();
    if (data.access_token) return data.access_token as string;
    if (data.error === "authorization_pending") continue;
    if (data.error === "slow_down") {
      wait += 5000;
      continue;
    }
    // expired_token: start again. access_denied: stop.
    throw new Error(data.error ?? `Device sign-in failed: ${response.status}`);
  }
}
```

`access_token` here is a Sigma session, not an OAuth access token. There is no refresh token or ID token, and it does not work at `/api/auth/oauth2/userinfo`.

### 3. Read who signed in

```typescript
const session = await fetch(`${SIGMA}/api/auth/get-session`, {
  headers: { Authorization: `Bearer ${token}` },
}).then((r) => r.json());
// session.user.id says who it is. An email can be missing.
```

To sign out, send `POST /api/auth/sign-out` with the same header. Any other address refuses it; under `/api/auth` that is 403 with `device_session_restricted`.

## Opening the browser from Tauri

```typescript
import { open } from "@tauri-apps/plugin-shell";
await open(device.verification_uri_complete);
```

## Reference

- https://sigmaidentity.com/docs/guides/device-authorization
- [RFC 8628](https://datatracker.ietf.org/doc/html/rfc8628)
