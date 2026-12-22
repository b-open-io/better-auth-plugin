/**
 * Next.js App Router integration for Sigma Auth
 * Provides ready-to-use route handlers for OAuth callback
 */

import type { Auth, BetterAuthOptions } from "better-auth";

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

interface NextRequest {
	json(): Promise<unknown>;
	nextUrl: {
		origin: string;
	};
	headers: Headers;
}

/**
 * Configuration for the callback route handler
 * All values can be set via environment variables
 */
export interface CallbackRouteConfig {
	/** Sigma Auth server URL (default: NEXT_PUBLIC_SIGMA_AUTH_URL or https://auth.sigmaidentity.com) */
	issuerUrl?: string;
	/** OAuth client ID (default: NEXT_PUBLIC_SIGMA_CLIENT_ID) */
	clientId?: string;
	/** Account private key for signing (default: SIGMA_ACCOUNT_PRIVATE_KEY env) */
	accountPrivateKey?: string;
	/** Callback path (default: /auth/sigma/callback) */
	callbackPath?: string;
}

/**
 * Creates a Next.js POST route handler for OAuth callback
 * This handler exchanges the authorization code for tokens using bitcoin-auth signature
 *
 * @example
 * ```typescript
 * // app/api/auth/sigma/callback/route.ts
 * import { createCallbackHandler } from "@sigma-auth/better-auth-plugin/next";
 *
 * export const POST = createCallbackHandler();
 * ```
 */
export function createCallbackHandler(config?: CallbackRouteConfig) {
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
				config?.accountPrivateKey,
			);
			if (!accountPrivateKey) {
				console.error(
					"[Sigma OAuth Callback] SIGMA_ACCOUNT_PRIVATE_KEY not configured",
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
				config?.issuerUrl ||
				process.env.NEXT_PUBLIC_SIGMA_AUTH_URL ||
				"https://auth.sigmaidentity.com";

			const clientId =
				config?.clientId || process.env.NEXT_PUBLIC_SIGMA_CLIENT_ID;
			if (!clientId) {
				console.error(
					"[Sigma OAuth Callback] NEXT_PUBLIC_SIGMA_CLIENT_ID not configured",
				);
				return Response.json(
					{ error: "Server configuration error", details: "Missing client ID" },
					{ status: 500 },
				);
			}

			const callbackPath = config?.callbackPath || "/auth/sigma/callback";

			// Determine the origin - prefer explicit env var, then x-forwarded headers, then request origin
			// This handles reverse proxy scenarios where request.nextUrl.origin returns localhost
			let origin = process.env.NEXT_PUBLIC_APP_URL;
			if (!origin) {
				const forwardedHost = request.headers.get("x-forwarded-host");
				const forwardedProto =
					request.headers.get("x-forwarded-proto") || "https";
				if (forwardedHost) {
					origin = `${forwardedProto}://${forwardedHost}`;
				} else {
					origin = request.nextUrl.origin;
				}
			}
			const foreignOrigin = refuseForeignOrigin(request, [
				origin,
				request.nextUrl.origin,
			]);
			if (foreignOrigin) return foreignOrigin;
			const redirectUri = `${origin}${callbackPath}`;

			console.log("[Sigma OAuth Callback] Exchanging code for tokens:", {
				issuerUrl,
				clientId,
				redirectUri,
			});

			const result = await exchangeCodeForTokens({
				code,
				redirectUri,
				clientId,
				accountPrivateKey,
				codeVerifier: code_verifier,
				issuerUrl,
			});

			console.log("[Sigma OAuth Callback] Success:", {
				hasBap: !!result.user.bap,
			});

			return Response.json({
				user: result.user,
				access_token: result.access_token,
				id_token: result.id_token,
				refresh_token: result.refresh_token,
			});
		} catch (error) {
			console.error("[Sigma OAuth Callback] Error:", error);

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

/**
 * Error info extracted from URL search params
 */
export interface SigmaAuthError {
	error: string;
	errorDescription: string;
}

/**
 * Parse error from URL search params on error callback page
 *
 * @param searchParams - URL search params from error callback
 * @returns Parsed error info or null if no error
 *
 * @example
 * ```typescript
 * // app/auth/sigma/error/page.tsx
 * import { parseErrorParams } from "@sigma-auth/better-auth-plugin/next";
 *
 * export default function ErrorPage() {
 *   const searchParams = useSearchParams();
 *   const error = parseErrorParams(searchParams);
 *
 *   return (
 *     <div>
 *       <h1>{error?.error || "Unknown Error"}</h1>
 *       <p>{error?.errorDescription}</p>
 *     </div>
 *   );
 * }
 * ```
 */
export function parseErrorParams(
	searchParams: URLSearchParams | { get: (key: string) => string | null },
): SigmaAuthError | null {
	const error = searchParams.get("error");
	if (!error) return null;

	return {
		error,
		errorDescription:
			searchParams.get("error_description") || "An unknown error occurred",
	};
}

/**
 * Extract adapter type from Auth for use in custom handlers.
 * Generic over `BetterAuthOptions` so the adapter matches whatever
 * plugins the consumer's Auth was built with.
 */
type AuthAdapter<O extends BetterAuthOptions = BetterAuthOptions> = Awaited<
	Auth<O>["$context"]
>["adapter"];

/**
 * Extract user data from token exchange for custom handlers
 */
type SigmaUser = SigmaHostUser;

/**
 * Configuration for the Better Auth callback route handler.
 *
 * Generic over `BetterAuthOptions` so the caller's specific `Auth<O>`
 * shape (with whatever plugins they enabled — admin, stripe, etc.)
 * flows through without losing the extra User/Session fields those
 * plugins contribute. Defaults to the base `BetterAuthOptions` when
 * inference can't pick one up.
 */
export interface BetterAuthCallbackConfig<
	O extends BetterAuthOptions = BetterAuthOptions,
> extends CallbackRouteConfig {
	/**
	 * Better Auth instance from your auth-server.ts
	 * @example
	 * ```typescript
	 * import { auth } from "@/lib/auth-server";
	 * export const POST = createBetterAuthCallbackHandler({ auth });
	 * ```
	 */
	auth: Auth<O>;

	/**
	 * Domain to use for fallback email when Sigma user has no email set.
	 * Email will be formatted as `{bapId}@{emailDomain}`.
	 * Defaults to "sigma.local".
	 * @example "myapp.com" → "Go8vCHAa4S6AhXKTABGpANiz35J@myapp.com"
	 */
	emailDomain?: string;

	/**
	 * Custom user creation handler
	 * Override to customize how users are created from Sigma identity
	 */
	createUser?: (
		adapter: AuthAdapter<O>,
		sigmaUser: SigmaUser,
	) => Promise<{ id: string }>;

	/**
	 * Custom user lookup handler
	 * Override to customize how existing users are found
	 */
	findUser?: (
		adapter: AuthAdapter<O>,
		sigmaUser: SigmaUser,
	) => Promise<{ id: string } | null>;

	/**
	 * Custom user update handler
	 * Override to customize how existing users are updated with latest profile data
	 * Set to false to disable updates entirely
	 */
	updateUser?:
		| ((
				adapter: AuthAdapter<O>,
				userId: string,
				sigmaUser: SigmaUser,
		  ) => Promise<void>)
		| false;

	/**
	 * Disable implicit sign up for new users.
	 * When true, the callback will return a 403 error if no existing user
	 * is found, instead of creating a new one.
	 * @default false
	 */
	disableImplicitSignUp?: boolean;
}

/**
 * Result returned from the Better Auth callback handler
 */
export interface BetterAuthCallbackResult extends TokenExchangeResult {
	/** The Better Auth user ID */
	userId: string;
	/** Whether a new user was created */
	isNewUser: boolean;
}

/**
 * Creates a Next.js POST route handler for Sigma OAuth callback with Better Auth session creation
 *
 * This handler:
 * 1. Exchanges the authorization code for tokens
 * 2. Finds or creates a user in Better Auth
 * 3. Creates a session via Better Auth's internal adapter
 * 4. Sets the session cookie
 * 5. Returns the tokens and user data
 *
 * @example
 * ```typescript
 * // app/api/auth/sigma/callback/route.ts
 * import { createBetterAuthCallbackHandler } from "@sigma-auth/better-auth-plugin/next";
 * import { auth } from "@/lib/auth-server";
 *
 * export const runtime = "nodejs";
 * export const POST = createBetterAuthCallbackHandler({ auth });
 * ```
 *
 * @example
 * ```typescript
 * // With custom user creation
 * export const POST = createBetterAuthCallbackHandler({
 *   auth,
 *   createUser: async (adapter, sigmaUser) => {
 *     return adapter.create({
 *       model: "user",
 *       data: {
 *         // always a string; the placeholder address when not verified
 *         email: sigmaUser.email,
 *         name: sigmaUser.name,
 *         emailVerified: sigmaUser.email_verified,
 *         bapId: sigmaUser.bap_id,
 *         role: "subscriber", // Custom field
 *         createdAt: new Date(),
 *         updatedAt: new Date(),
 *       },
 *     });
 *   },
 * });
 * ```
 */
export function createBetterAuthCallbackHandler<
	O extends BetterAuthOptions = BetterAuthOptions,
>(config: BetterAuthCallbackConfig<O>) {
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
					"[Sigma BA Callback] SIGMA_ACCOUNT_PRIVATE_KEY not configured",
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
					"[Sigma BA Callback] NEXT_PUBLIC_SIGMA_CLIENT_ID not configured",
				);
				return Response.json(
					{ error: "Server configuration error", details: "Missing client ID" },
					{ status: 500 },
				);
			}

			const callbackPath = config.callbackPath || "/auth/sigma/callback";

			// Determine the origin
			let origin = process.env.NEXT_PUBLIC_APP_URL;
			if (!origin) {
				const forwardedHost = request.headers.get("x-forwarded-host");
				const forwardedProto =
					request.headers.get("x-forwarded-proto") || "https";
				if (forwardedHost) {
					origin = `${forwardedProto}://${forwardedHost}`;
				} else {
					origin = request.nextUrl.origin;
				}
			}
			const foreignOrigin = refuseForeignOrigin(request, [
				origin,
				request.nextUrl.origin,
			]);
			if (foreignOrigin) return foreignOrigin;
			const redirectUri = `${origin}${callbackPath}`;

			console.log(
				`[Sigma BA Callback] Exchanging code for tokens: clientId=${clientId}, redirectUri=${redirectUri}`,
			);

			// Exchange authorization code for tokens
			const result = await exchangeCodeForTokens({
				code,
				redirectUri,
				clientId,
				accountPrivateKey,
				codeVerifier: code_verifier,
				issuerUrl,
			});

			const bapId =
				result.user.bap_id ||
				(typeof result.user.bap === "object"
					? result.user.bap?.idKey
					: undefined);
			console.log("[Sigma BA Callback] Token exchange success");

			// Get Better Auth context
			const ctx = await config.auth.$context;
			const { adapter, internalAdapter } = ctx;

			// Extract user info from Sigma response
			const bap = typeof result.user.bap === "object" ? result.user.bap : null;
			const emailDomain = config.emailDomain || "sigma.local";
			// Only an address Sigma verified is an identifier or is stored; see
			// addressForNewUser and resolveSigmaUser.
			const synthetic = `${bapId || result.user.sub}@${emailDomain}`;
			const created = addressForNewUser(result.user, synthetic);
			const name = result.user.name || bap?.identity?.alternateName || "User";
			const image = result.user.picture || bap?.identity?.image;

			// Find or create user
			let userId: string;
			let isNewUser = false;

			if (config.findUser) {
				const existingUser = await config.findUser(
					adapter,
					claimsForHost(result.user, synthetic),
				);
				if (existingUser) {
					userId = existingUser.id;
					// Update user if handler provided
					if (config.updateUser !== false) {
						if (config.updateUser) {
							await config.updateUser(
								adapter,
								userId,
								claimsForHost(result.user, synthetic),
							);
						} else {
							// Default update
							await adapter.update({
								model: "user",
								where: [{ field: "id", value: userId }],
								update: {
									name,
									image,
									updatedAt: new Date(),
								},
							});
						}
					}
				} else {
					// No existing user found — check disableImplicitSignUp
					if (config.disableImplicitSignUp) {
						return Response.json(
							{
								error:
									"Account not found. Sign up is required before signing in.",
								code: "USER_NOT_FOUND",
							},
							{ status: 403 },
						);
					}

					if (config.createUser) {
						const newUser = await config.createUser(
							adapter,
							claimsForHost(result.user, synthetic),
						);
						userId = newUser.id;
						isNewUser = true;
					} else {
						// Default user creation
						const newUser = await adapter.create<{ id: string }>({
							model: "user",
							data: {
								email: created.email,
								name,
								image,
								emailVerified: created.emailVerified,
								createdAt: new Date(),
								updatedAt: new Date(),
							},
						});
						userId = newUser.id;
						isNewUser = true;
					}
				}
			} else {
				// Default user lookup: the linked Sigma account first; an address only
				// when Sigma verified it and Better Auth's linking rules allow it.
				let existingUser: { id: string } | null = null;
				try {
					existingUser = (
						await resolveSigmaUser<{ id: string; emailVerified?: boolean }>(
							{
								findByAccount: async (accountId) => {
									const account = await adapter.findOne<{ userId: string }>({
										model: "account",
										where: [
											{ field: "providerId", value: SIGMA_PROVIDER_ID },
											{ field: "accountId", value: accountId },
										],
									});
									return account
										? adapter.findOne<{ id: string; emailVerified?: boolean }>({
												model: "user",
												where: [{ field: "id", value: account.userId }],
											})
										: null;
								},
								findByEmail: (address) =>
									adapter.findOne<{ id: string; emailVerified?: boolean }>({
										model: "user",
										where: [{ field: "email", value: address }],
									}),
								sigmaAccountOf: async (userId) =>
									(
										await adapter.findOne<{ accountId: string }>({
											model: "account",
											where: [
												{ field: "providerId", value: SIGMA_PROVIDER_ID },
												{ field: "userId", value: userId },
											],
										})
									)?.accountId ?? null,
								linking: ctx.options.account?.accountLinking,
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
					userId = existingUser.id;
					// Update user with latest profile data
					if (config.updateUser !== false) {
						if (config.updateUser) {
							await config.updateUser(
								adapter,
								userId,
								claimsForHost(result.user, synthetic),
							);
						} else {
							await adapter.update({
								model: "user",
								where: [{ field: "id", value: userId }],
								update: {
									name,
									image,
									updatedAt: new Date(),
								},
							});
						}
					}
				} else {
					// No existing user found — check disableImplicitSignUp
					if (config.disableImplicitSignUp) {
						return Response.json(
							{
								error:
									"Account not found. Sign up is required before signing in.",
								code: "USER_NOT_FOUND",
							},
							{ status: 403 },
						);
					}

					if (config.createUser) {
						const newUser = await config.createUser(
							adapter,
							claimsForHost(result.user, synthetic),
						);
						userId = newUser.id;
						isNewUser = true;
					} else {
						// Default user creation
						const newUser = await adapter.create<{ id: string }>({
							model: "user",
							data: {
								email: created.email,
								name,
								image,
								emailVerified: created.emailVerified,
								createdAt: new Date(),
								updatedAt: new Date(),
							},
						});
						userId = newUser.id;
						isNewUser = true;
					}
				}
			}

			console.log(
				"[Sigma BA Callback]",
				isNewUser ? "Created new user" : "Found existing user",
			);

			// Create or update account record for multi-provider support.
			// Keyed on (providerId, accountId) — Better Auth 1.7.3's account identity
			// and the key of its unique index. Conflict-safe: a create that loses
			// the race to a concurrent callback is retried as an update.
			const sigmaAccountId = result.user.sub;
			const accessTokenExpiresAt = result.expires_in
				? new Date(Date.now() + result.expires_in * 1000)
				: null;

			await upsertSigmaAccount({
				adapter,
				accountId: sigmaAccountId,
				userId,
				accessToken: result.access_token,
				refreshToken: result.refresh_token,
				idToken: result.id_token,
				accessTokenExpiresAt,
				logPrefix: "[Sigma BA Callback]",
			});

			// Create session using internal adapter
			const session = await internalAdapter.createSession(
				userId,
				false, // dontRememberMe
			);

			if (!session) {
				console.error("[Sigma BA Callback] Failed to create session");
				return Response.json(
					{ error: "Failed to create session" },
					{ status: 500 },
				);
			}

			console.log("[Sigma BA Callback] Session created");

			// Build session cookie
			const sessionCookieName = ctx.authCookies.sessionToken.name;
			const sessionTokenConfig = ctx.authCookies.sessionToken as {
				name: string;
				attributes?: Record<string, unknown>;
				options?: Record<string, unknown>;
			};
			const cookieAttrs =
				sessionTokenConfig.attributes || sessionTokenConfig.options || {};

			// Signed through the shared helper, which delegates to Better Auth's
			// own `makeSignature`. The encoding is load-bearing: better-call's
			// `getSignedCookie` rejects anything that is not 44 characters of
			// padded standard Base64. See `../server/session-cookie.ts`.
			const signedToken = await signSessionCookieValue(
				session.token,
				ctx.secret,
			);

			const cookiePath = (cookieAttrs?.path as string) ?? "/";
			const cookieSecure = (cookieAttrs?.secure as boolean) ?? true;
			const cookieSameSite = ((cookieAttrs?.sameSite as string) ?? "lax") as
				| "lax"
				| "strict"
				| "none";
			const maxAge = ctx.sessionConfig.expiresIn;

			console.log("[Sigma BA Callback] Setting cookie:", sessionCookieName);

			const responseBody = {
				user: {
					...result.user,
					sub: userId,
				},
				access_token: result.access_token,
				id_token: result.id_token,
				refresh_token: result.refresh_token,
				expires_in: result.expires_in,
				userId,
				isNewUser,
			} satisfies BetterAuthCallbackResult;

			// Set cookie via Set-Cookie response header
			// Note: Do NOT use Next.js cookies().set() + Response.json() - Next.js
			// only merges mutable cookies into NextResponse, not plain Response.
			// A plain Response with Set-Cookie header works correctly.
			const encodedToken = encodeURIComponent(signedToken);
			const cookieValue = `${sessionCookieName}=${encodedToken}; Path=${cookiePath}; HttpOnly; ${cookieSecure ? "Secure; " : ""}SameSite=${cookieSameSite}; Max-Age=${maxAge}`;
			return new Response(JSON.stringify(responseBody), {
				status: 200,
				headers: {
					"Content-Type": "application/json",
					"Set-Cookie": cookieValue,
				},
			});
		} catch (error) {
			console.error("[Sigma BA Callback] Error:", error);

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
