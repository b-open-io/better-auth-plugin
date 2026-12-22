/**
 * Payload CMS integration for Sigma Auth
 * Provides callback handler that creates local better-auth sessions for Payload
 *
 * @example
 * ```typescript
 * // app/api/auth/sigma/callback/route.ts
 * import configPromise from "@payload-config";
 * import { createPayloadCallbackHandler } from "@sigma-auth/better-auth-plugin/payload";
 *
 * export const POST = createPayloadCallbackHandler({ configPromise });
 * ```
 */

// `AuthContext` is imported from `better-auth` rather than `@better-auth/core`:
// the latter is a transitive package of `better-auth`, not a declared
// dependency of this one, so the type only resolved where the installer
// happened to flatten it. `better-auth`'s root entry re-exports it
// (`export * from "@better-auth/core"`).
import type { AuthContext } from "better-auth";
import {
	SIGMA_PROVIDER_ID,
	upsertSigmaAccount,
} from "../server/account-record.js";
import {
	exchangeCodeForTokens,
	type TokenExchangeError,
	type TokenExchangeResult,
} from "../server/index.js";
import { refuseForeignOrigin, refuseNonJson } from "../server/request-guard.js";
import { signSessionCookieValue } from "../server/session-cookie.js";
import {
	addressForNewUser,
	claimsForHost,
	resolveSigmaUser,
	SigmaAccountNotLinkedError,
} from "../server/user-resolution.js";
import type { SigmaHostUser } from "../types/index.js";
import { resolveAccountPrivateKey } from "../utils/env.js";

/**
 * Next.js request interface (minimal typing for compatibility)
 */
interface NextRequest {
	json(): Promise<unknown>;
	url: string;
	headers: Headers;
}

/**
 * Payload instance with better-auth (from payload-auth)
 */
interface PayloadWithBetterAuth {
	find: (args: {
		collection: string;
		where: Record<string, unknown>;
		limit: number;
	}) => Promise<{
		docs: Array<{ id: number | string; emailVerified?: boolean }>;
	}>;
	findByID?: (args: {
		collection: string;
		id: string | number;
	}) => Promise<{ id: number | string; emailVerified?: boolean }>;
	create: (args: {
		collection: string;
		data: Record<string, unknown>;
	}) => Promise<{ id: number | string }>;
	betterAuth: {
		$context: Promise<AuthContext>;
	};
}

/**
 * Configuration for the Payload callback handler
 */
export interface PayloadCallbackConfig {
	/**
	 * Payload config promise (import configPromise from "@payload-config")
	 * Will be used to get the Payload instance via getPayloadAuth
	 */
	configPromise: Promise<unknown>;

	/**
	 * Function to get the Payload instance with better-auth
	 * If not provided, will dynamically import from payload-auth/better-auth/plugin
	 */
	getPayloadAuth?: (config: Promise<unknown>) => Promise<PayloadWithBetterAuth>;

	/** Sigma Auth server URL (default: NEXT_PUBLIC_SIGMA_AUTH_URL or https://auth.sigmaidentity.com) */
	issuerUrl?: string;

	/** OAuth client ID (default: NEXT_PUBLIC_SIGMA_CLIENT_ID) */
	clientId?: string;

	/** Account private key for signing (default: SIGMA_ACCOUNT_PRIVATE_KEY env) */
	accountPrivateKey?: string;

	/** Callback path (default: /auth/sigma/callback) */
	callbackPath?: string;

	/** Users collection slug (default: "users") */
	usersCollection?: string;

	/** Sessions collection slug (default: "sessions") */
	sessionsCollection?: string;

	/** Session cookie name (default: "better-auth.session_token") */
	sessionCookieName?: string;

	/** Session duration in milliseconds (default: 30 days) */
	sessionDuration?: number;

	/**
	 * Custom user creation handler
	 * Override to customize how users are created from Sigma identity
	 */
	createUser?: (
		payload: PayloadWithBetterAuth,
		sigmaUser: SigmaHostUser,
	) => Promise<{ id: number | string }>;

	/**
	 * Custom user lookup handler
	 * Override to customize how existing users are found
	 */
	findUser?: (
		payload: PayloadWithBetterAuth,
		sigmaUser: SigmaHostUser,
	) => Promise<{ id: number | string } | null>;
}

/**
 * Result returned from the callback handler
 */
export interface PayloadCallbackResult extends TokenExchangeResult {
	/** The Payload user ID that was created or found */
	payloadUserId: string;
	/** Whether a new user was created */
	isNewUser: boolean;
}

/**
 * Creates a Next.js POST route handler for Sigma OAuth callback with Payload session creation
 *
 * This handler:
 * 1. Exchanges the authorization code for tokens
 * 2. Finds or creates a user in Payload
 * 3. Creates a better-auth session in Payload's sessions collection
 * 4. Sets the session cookie
 * 5. Returns the tokens and user data
 *
 * @example
 * ```typescript
 * // app/api/auth/sigma/callback/route.ts
 * import configPromise from "@payload-config";
 * import { createPayloadCallbackHandler } from "@sigma-auth/better-auth-plugin/payload";
 *
 * export const POST = createPayloadCallbackHandler({ configPromise });
 * ```
 *
 * @example
 * ```typescript
 * // With custom user creation
 * export const POST = createPayloadCallbackHandler({
 *   configPromise,
 *   createUser: async (payload, sigmaUser) => {
 *     return payload.create({
 *       collection: "users",
 *       data: {
 *         // always a string; the placeholder address when not verified
 *         email: sigmaUser.email,
 *         name: sigmaUser.name,
 *         emailVerified: sigmaUser.email_verified,
 *         role: ["subscriber"], // Custom role
 *         bapId: sigmaUser.bap_id,
 *       },
 *     });
 *   },
 * });
 * ```
 */
export function createPayloadCallbackHandler(config: PayloadCallbackConfig) {
	return async (request: NextRequest) => {
		try {
			const notJson = refuseNonJson(request);
			if (notJson) return notJson;
			const body = (await request.json()) as {
				code?: string;
				code_verifier?: string;
			};
			const { code, code_verifier } = body;

			if (!code) {
				return Response.json(
					{ error: "Missing authorization code" },
					{ status: 400 },
				);
			}

			// Get configuration from env or config
			const accountPrivateKey = resolveAccountPrivateKey(
				config.accountPrivateKey,
			);
			if (!accountPrivateKey) {
				console.error(
					"[Sigma Payload Callback] SIGMA_ACCOUNT_PRIVATE_KEY not configured",
				);
				return Response.json(
					{
						error: "Server configuration error",
						details: "Missing SIGMA_ACCOUNT_PRIVATE_KEY",
					},
					{ status: 500 },
				);
			}

			const issuerUrl =
				config.issuerUrl ||
				process.env.NEXT_PUBLIC_SIGMA_AUTH_URL ||
				"https://auth.sigmaidentity.com";

			const clientId =
				config.clientId || process.env.NEXT_PUBLIC_SIGMA_CLIENT_ID;
			if (!clientId) {
				console.error(
					"[Sigma Payload Callback] NEXT_PUBLIC_SIGMA_CLIENT_ID not configured",
				);
				return Response.json(
					{ error: "Server configuration error", details: "Missing client ID" },
					{ status: 500 },
				);
			}

			const callbackPath = config.callbackPath || "/auth/sigma/callback";

			// Determine origin from headers or env
			let origin = process.env.NEXT_PUBLIC_SERVER_URL;
			if (!origin) {
				const forwardedHost = request.headers.get("x-forwarded-host");
				const forwardedProto =
					request.headers.get("x-forwarded-proto") || "https";
				if (forwardedHost) {
					origin = `${forwardedProto}://${forwardedHost}`;
				} else {
					origin = new URL(request.url).origin;
				}
			}
			const foreignOrigin = refuseForeignOrigin(request, [
				origin,
				new URL(request.url).origin,
			]);
			if (foreignOrigin) return foreignOrigin;
			const redirectUri = `${origin}${callbackPath}`;

			console.log("[Sigma Payload Callback] Exchanging code for tokens:", {
				issuerUrl,
				clientId,
				redirectUri,
			});

			// Exchange authorization code for tokens
			const result = await exchangeCodeForTokens({
				code,
				redirectUri,
				clientId,
				accountPrivateKey,
				codeVerifier: code_verifier,
				issuerUrl,
			});

			console.log("[Sigma Payload Callback] Token exchange success:", {
				hasBap: !!result.user.bap,
			});

			// Get Payload instance
			let payload: PayloadWithBetterAuth;
			if (config.getPayloadAuth) {
				payload = await config.getPayloadAuth(config.configPromise);
			} else {
				// Dynamic import to avoid hard dependency
				// @ts-expect-error - payload-auth is an optional peer dependency
				const mod = await import("payload-auth/better-auth/plugin");
				payload = await mod.getPayloadAuth(config.configPromise);
			}

			const usersCollection = config.usersCollection || "users";
			// Note: sessionsCollection config is no longer used - sessions are created via Better Auth's internal adapter

			const placeholder = `${result.user.sub}@sigma.identity`;

			// Find or create user
			let userId: string;
			let isNewUser = false;

			if (config.findUser) {
				const existingUser = await config.findUser(
					payload,
					claimsForHost(result.user, placeholder),
				);
				if (existingUser) {
					userId = String(existingUser.id);
				} else if (config.createUser) {
					const newUser = await config.createUser(
						payload,
						claimsForHost(result.user, placeholder),
					);
					userId = String(newUser.id);
					isNewUser = true;
				} else {
					// Default user creation
					const created = addressForNewUser(result.user, placeholder);
					const newUser = await payload.create({
						collection: usersCollection,
						data: {
							email: created.email,
							name: result.user.name || result.user.sub,
							emailVerified: created.emailVerified,
							role: ["user"],
						},
					});
					userId = String(newUser.id);
					isNewUser = true;
				}
			} else {
				// Default user lookup: a linked Sigma account first; an address only
				// when Sigma verified it and Better Auth's linking rules allow it.
				const betterAuthContext = await payload.betterAuth.$context;
				type Found = { id: string | number; emailVerified?: boolean };
				let existingUser: Found | null = null;
				try {
					existingUser = (
						await resolveSigmaUser<{ id: string; emailVerified?: boolean }>(
							{
								findByAccount: async (accountId) => {
									const account = await betterAuthContext.adapter.findOne<{
										userId: string;
									}>({
										model: "account",
										where: [
											{ field: "providerId", value: SIGMA_PROVIDER_ID },
											{ field: "accountId", value: accountId },
										],
									});
									if (!account) return null;
									const found = await (payload.findByID
										? payload
												.findByID({
													collection: usersCollection,
													id: account.userId,
												})
												.catch(() => null)
										: payload
												.find({
													collection: usersCollection,
													where: { id: { equals: account.userId } },
													limit: 1,
												})
												.then((r) => r.docs[0] ?? null));
									return found
										? {
												id: String(found.id),
												emailVerified: found.emailVerified,
											}
										: null;
								},
								findByEmail: async (address) => {
									const users = await payload.find({
										collection: usersCollection,
										where: { email: { equals: address } },
										limit: 1,
									});
									const doc = users.docs[0];
									return doc
										? { id: String(doc.id), emailVerified: doc.emailVerified }
										: null;
								},
								syntheticEmail: placeholder,
								sigmaAccountOf: async (userId) =>
									(
										await betterAuthContext.adapter.findOne<{
											accountId: string;
										}>({
											model: "account",
											where: [
												{ field: "providerId", value: SIGMA_PROVIDER_ID },
												{ field: "userId", value: userId },
											],
										})
									)?.accountId ?? null,
								linking: betterAuthContext.options.account?.accountLinking,
							},
							result.user,
						)
					).user;
				} catch (error) {
					if (error instanceof SigmaAccountNotLinkedError) {
						return Response.json(
							{
								error: "Account not linked",
								code: error.code,
								message: error.message,
							},
							{ status: 403 },
						);
					}
					throw error;
				}
				if (existingUser) {
					userId = String(existingUser.id);
				} else if (config.createUser) {
					const newUser = await config.createUser(
						payload,
						claimsForHost(result.user, placeholder),
					);
					userId = String(newUser.id);
					isNewUser = true;
				} else {
					// Default user creation
					const created = addressForNewUser(result.user, placeholder);
					const newUser = await payload.create({
						collection: usersCollection,
						data: {
							email: created.email,
							name: result.user.name || result.user.sub,
							emailVerified: created.emailVerified,
							role: ["user"],
						},
					});
					userId = String(newUser.id);
					isNewUser = true;
				}
			}

			console.log(
				"[Sigma Payload Callback]",
				isNewUser ? "Created new user" : "Found existing user",
			);

			// Create session using Better Auth's internal adapter
			// This properly handles all field validations and schema requirements
			const ctx = await payload.betterAuth.$context;

			// Record the Sigma account so the next sign-in finds this person by the
			// linked account, not by an address. Without it, a person Sigma has no
			// verified address for would be created again on every sign-in.
			try {
				await upsertSigmaAccount({
					adapter: ctx.adapter,
					accountId: result.user.sub,
					userId,
					accessToken: result.access_token,
					refreshToken: result.refresh_token,
					idToken: result.id_token,
					accessTokenExpiresAt: result.expires_in
						? new Date(Date.now() + result.expires_in * 1000)
						: undefined,
					logPrefix: "[Sigma Payload Callback]",
				});
			} catch (error) {
				console.error(
					"[Sigma Payload Callback] Could not record the Sigma account:",
					error instanceof Error ? error.message : "unknown error",
				);
			}
			const session = await ctx.internalAdapter.createSession(userId);

			const sessionToken = session.token;

			// Get the correct cookie name and options from Better Auth's configuration
			// Better Auth uses __Secure- prefix in production (HTTPS), and signs cookies with HMAC
			const cookieName =
				config.sessionCookieName ||
				ctx.authCookies?.sessionToken?.name ||
				"better-auth.session_token";
			const cookieOptions = ctx.authCookies?.sessionToken?.attributes || {};
			const secret = ctx.secret;

			// Sign the session token the same way Better Auth does
			// (`<token>.<signature>`), via the shared helper. This used to sign
			// with `base64urlnopad`, which better-call's `getSignedCookie`
			// rejects outright — the callback reported success and every
			// subsequent session read failed. See `../server/session-cookie.ts`.
			// Fails closed: Better Auth rejects an unsigned token outright, so a
			// fallback here would return 200 with a cookie that cannot
			// authenticate — the OAuth code already consumed and a session row
			// already created, but the user not signed in. Let the outer handler
			// surface the failure so the caller can retry.
			const signedValue = await signSessionCookieValue(sessionToken, secret);

			// Build Set-Cookie header directly on the response
			// Using next/headers cookies().set() doesn't reliably merge into Response.json()
			const secure =
				cookieOptions.secure ?? process.env.NODE_ENV === "production";
			const sameSite =
				(cookieOptions.sameSite as "lax" | "strict" | "none") ?? "lax";
			const path = cookieOptions.path ?? "/";
			const maxAge = ctx.sessionConfig?.expiresIn;

			const cookieParts = [
				`${cookieName}=${encodeURIComponent(signedValue)}`,
				`Path=${path}`,
				"HttpOnly",
				`SameSite=${sameSite}`,
			];
			if (secure) cookieParts.push("Secure");
			if (maxAge) cookieParts.push(`Max-Age=${maxAge}`);

			console.log("[Sigma Payload Callback] Session created");
			console.log("[Sigma Payload Callback] Setting cookie:", cookieName);

			return Response.json(
				{
					user: result.user,
					access_token: result.access_token,
					id_token: result.id_token,
					refresh_token: result.refresh_token,
					expires_in: result.expires_in,
					payloadUserId: userId,
					isNewUser,
				} satisfies PayloadCallbackResult,
				{
					headers: {
						"Set-Cookie": cookieParts.join("; "),
					},
				},
			);
		} catch (error) {
			console.error("[Sigma Payload Callback] Error:", error);

			// Check if it's a TokenExchangeError
			if (
				error &&
				typeof error === "object" &&
				"error" in error &&
				"endpoint" in error
			) {
				const tokenError = error as TokenExchangeError;
				return Response.json(
					{
						error: tokenError.error,
						details: tokenError.details,
						status: tokenError.status,
						endpoint: tokenError.endpoint,
					},
					{ status: tokenError.status || 500 },
				);
			}

			return Response.json(
				{
					error: "Internal server error",
					details: error instanceof Error ? error.message : "Unknown error",
				},
				{ status: 500 },
			);
		}
	};
}
