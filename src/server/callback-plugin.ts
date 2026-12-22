import type { BetterAuthPlugin, User } from "better-auth";
import { APIError, createAuthEndpoint } from "better-auth/api";
import { setSessionCookie } from "better-auth/cookies";
import { z } from "zod";
import type { BAPProfile } from "../types/index.js";
import { resolveAccountPrivateKey } from "../utils/env.js";
import { SIGMA_PROVIDER_ID, upsertSigmaAccount } from "./account-record.js";
import { exchangeCodeForTokens } from "./index.js";
import {
	addressForNewUser,
	resolveSigmaUser,
	SigmaAccountNotLinkedError,
} from "./user-resolution.js";

/**
 * Options for the sigmaCallbackPlugin
 * All values fall back to environment variables if not provided
 */
export interface SigmaCallbackOptions {
	/** Account private key (WIF) for signing token exchange. Default: SIGMA_ACCOUNT_PRIVATE_KEY env */
	accountPrivateKey?: string;
	/** OAuth client ID. Default: NEXT_PUBLIC_SIGMA_CLIENT_ID env */
	clientId?: string;
	/** Sigma Auth server URL. Default: NEXT_PUBLIC_SIGMA_AUTH_URL or https://auth.sigmaidentity.com */
	issuerUrl?: string;
	/** OAuth callback path. Default: /auth/sigma/callback */
	callbackPath?: string;
	/** Email domain for generated emails when user has no email. Default: sigma.local */
	emailDomain?: string;
}

/**
 * Better Auth server-side plugin that handles the Sigma OAuth callback.
 *
 * Registers POST /sigma/callback which:
 * 1. Exchanges authorization code for tokens (via bitcoin-auth signed request)
 * 2. Finds or creates user in Better Auth database
 * 3. Creates/updates account record (providerId: "sigma")
 * 4. Creates session and sets cookie
 *
 * Works in any Better Auth environment (Convex, Prisma, standalone).
 * No local Auth instance needed — runs inside Better Auth via createAuthEndpoint.
 *
 * @example
 * ```typescript
 * import { sigmaCallbackPlugin } from "@sigma-auth/better-auth-plugin/server";
 *
 * // Convex
 * export const createAuth = (ctx) => betterAuth({
 *   plugins: [convex({ authConfig }), sigmaCallbackPlugin()],
 * });
 *
 * // Standalone
 * export const auth = betterAuth({
 *   plugins: [sigmaCallbackPlugin({ accountPrivateKey: "..." })],
 * });
 * ```
 */
export function sigmaCallbackPlugin(
	options?: SigmaCallbackOptions,
): BetterAuthPlugin {
	return {
		id: "sigma-callback",
		endpoints: {
			sigmaCallback: createAuthEndpoint(
				"/sigma/callback",
				{
					method: "POST",
					body: z.object({
						code: z.string(),
						state: z.string().optional(),
						code_verifier: z.string().optional(),
						redirect_uri: z.string().optional(),
					}),
				},
				async (ctx) => {
					// 1. Read config from options or env vars
					const accountPrivateKey = resolveAccountPrivateKey(
						options?.accountPrivateKey,
					);
					if (!accountPrivateKey) {
						throw new APIError("INTERNAL_SERVER_ERROR", {
							message: "SIGMA_ACCOUNT_PRIVATE_KEY not configured",
						});
					}

					const clientId =
						options?.clientId || process.env.NEXT_PUBLIC_SIGMA_CLIENT_ID;
					if (!clientId) {
						throw new APIError("INTERNAL_SERVER_ERROR", {
							message: "NEXT_PUBLIC_SIGMA_CLIENT_ID not configured",
						});
					}

					const issuerUrl =
						options?.issuerUrl ||
						process.env.NEXT_PUBLIC_SIGMA_AUTH_URL ||
						"https://auth.sigmaidentity.com";

					const callbackPath = options?.callbackPath || "/auth/sigma/callback";
					const emailDomain = options?.emailDomain || "sigma.local";

					console.log(
						"[Sigma Callback Plugin] Config: clientId=%s, issuerUrl=%s",
						clientId,
						issuerUrl,
					);

					// 2. Build redirect_uri
					// Preferred: accept from client (they know the real origin)
					// Fallback: reconstruct from request headers or baseURL
					let redirectUri = ctx.body.redirect_uri;
					const forwardedHost = ctx.headers?.get("x-forwarded-host");
					if (!redirectUri) {
						const forwardedProto =
							ctx.headers?.get("x-forwarded-proto") || "https";
						let origin: string;
						if (forwardedHost) {
							origin = `${forwardedProto}://${forwardedHost}`;
						} else {
							origin = ctx.context.baseURL;
						}
						redirectUri = `${origin}${callbackPath}`;
					}

					console.log(
						"[Sigma Callback Plugin] redirect_uri=%s (source: %s)",
						redirectUri,
						ctx.body.redirect_uri
							? "body"
							: forwardedHost
								? "x-forwarded-host"
								: "baseURL",
					);

					// 3. Exchange code for tokens
					const result = await exchangeCodeForTokens({
						code: ctx.body.code,
						redirectUri,
						clientId,
						accountPrivateKey,
						codeVerifier: ctx.body.code_verifier,
						issuerUrl,
					});

					// 4. Extract user info
					// bap field may be a JSON string (from JWT) — parse if needed
					let bap: BAPProfile | null = null;
					if (typeof result.user.bap === "string") {
						try {
							bap = JSON.parse(result.user.bap) as BAPProfile;
						} catch {
							// Malformed BAP JSON in token — fall back to null
						}
					} else {
						bap = result.user.bap ?? null;
					}

					const bapId = result.user.bap_id || bap?.idKey;

					console.log("[Sigma Callback Plugin] Token exchange success");

					const synthetic = `${bapId || result.user.sub}@${emailDomain}`;
					const name =
						result.user.name || bap?.identity?.alternateName || "User";
					const image =
						result.user.picture || bap?.identity?.image || undefined;

					// 5. Find or create user. The linked Sigma account decides first; an
					// address is used only when Sigma verified it, and only linked when
					// Better Auth's account-linking rules allow it.
					const { adapter, internalAdapter } = ctx.context;

					let resolved: Awaited<ReturnType<typeof resolveSigmaUser<User>>>;
					try {
						resolved = await resolveSigmaUser<User>(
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
										? adapter.findOne<User>({
												model: "user",
												where: [{ field: "id", value: account.userId }],
											})
										: null;
								},
								findByEmail: async (address) => {
									const found = await adapter.findMany<User>({
										model: "user",
										where: [{ field: "email", value: address }],
									});
									return found[0] ?? null;
								},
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
								linking: ctx.context.options.account?.accountLinking,
							},
							result.user,
						);
					} catch (error) {
						if (error instanceof SigmaAccountNotLinkedError) {
							throw new APIError("FORBIDDEN", {
								code: error.code,
								message: error.message,
							});
						}
						throw error;
					}

					let user = resolved.user ?? undefined;
					let isNewUser = false;

					if (user) {
						// Update with latest profile data. The email is never changed here.
						await adapter.update({
							model: "user",
							where: [{ field: "id", value: user.id }],
							update: {
								name,
								image,
								updatedAt: new Date(),
							},
						});
					} else {
						// Create new user. Only an address Sigma verified is stored as the
						// user's email, and only that is marked verified.
						const created = addressForNewUser(result.user, synthetic);
						user = (await adapter.create({
							model: "user",
							data: {
								email: created.email,
								name,
								image,
								emailVerified: created.emailVerified,
								createdAt: new Date(),
								updatedAt: new Date(),
							},
						})) as User;
						isNewUser = true;
					}

					console.log(
						"[Sigma Callback Plugin] User %s",
						isNewUser ? "created" : "found",
					);

					// 6. Create/update account record.
					// Keyed on (providerId, accountId) — Better Auth 1.7.3's account
					// identity and the key of its unique index. Conflict-safe: a
					// create that loses the race to a concurrent callback is
					// retried as an update.
					const sigmaAccountId = result.user.sub;
					const accessTokenExpiresAt = result.expires_in
						? new Date(Date.now() + result.expires_in * 1000)
						: undefined;

					await upsertSigmaAccount({
						adapter,
						accountId: sigmaAccountId,
						userId: user.id,
						accessToken: result.access_token,
						refreshToken: result.refresh_token,
						idToken: result.id_token,
						accessTokenExpiresAt,
						logPrefix: "[Sigma Callback Plugin]",
					});

					// 7. Create session
					const session = await internalAdapter.createSession(user.id);

					if (!session) {
						throw new APIError("INTERNAL_SERVER_ERROR", {
							message: "Failed to create session",
						});
					}

					// 8. Set session cookie
					await setSessionCookie(ctx, { session, user });

					// 9. Return response
					return ctx.json({
						user: {
							...result.user,
							sub: user.id,
						},
						access_token: result.access_token,
						id_token: result.id_token,
						refresh_token: result.refresh_token,
						expires_in: result.expires_in,
						userId: user.id,
						isNewUser,
					});
				},
			),
		},
	};
}
