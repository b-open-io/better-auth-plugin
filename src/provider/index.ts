import { PublicKey } from "@bsv/sdk";
import type { Pool } from "@neondatabase/serverless";
import type { BetterAuthPlugin, User } from "better-auth";
import {
	APIError,
	createAuthEndpoint,
	createAuthMiddleware,
} from "better-auth/api";
import { setSessionCookie } from "better-auth/cookies";
// Import organization from dedicated path for tree-shaking (per Better Auth best practices)
import {
	type OrganizationOptions,
	organization,
} from "better-auth/plugins/organization";
import { parseAuthToken, verifyAuthToken } from "bitcoin-auth";
import { z } from "zod";
import { BITCOIN_CLIENT_ASSERTION_TYPE } from "../shared/bitcoin-client-assertion.js";
import { sha256Base64UrlNoPad } from "../utils/webcrypto.js";
import {
	assertBasicHeaderNamesThisClient,
	basicHeaderClientId,
} from "./basic-header-client.js";
import {
	assertedClientId,
	type ResolveOAuthClientAuthentication,
	requestActsOnlyAsClient,
	requestNamesOnlyThisClient,
	type TokenRequestView,
} from "./oauth-client-authentication.js";
import {
	SIGNED_REQUEST_MAX_AGE_MINUTES,
	type SignedBodyView,
	verifySignedRequest,
} from "./signed-body.js";

/**
 * Hash a token using SHA-256, matching oauth-provider's storeTokens: "hashed"
 * behaviour. Uses this package's own Web Crypto helper rather than
 * `@better-auth/utils`, which is a transitive package of `better-auth` and is
 * not resolvable under strict (non-flattened) installs.
 */
/** RFC 7523's assertion type, the one Better Auth's private_key_jwt reads. */
const JWT_BEARER_ASSERTION_TYPE =
	"urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/** A deep, frozen copy of a stored row: a resolver can read it but change nothing. */
function frozenCopy(
	row: Record<string, unknown>,
): Readonly<Record<string, unknown>> {
	const freeze = (value: unknown): unknown => {
		if (value && typeof value === "object" && !Object.isFrozen(value)) {
			Object.freeze(value);
			for (const inner of Object.values(value)) freeze(inner);
		}
		return value;
	};
	return freeze(structuredClone(row)) as Readonly<Record<string, unknown>>;
}

const hashToken = (token: string): Promise<string> =>
	sha256Base64UrlNoPad(token);

/**
 * Debug logger that only logs when debug mode is enabled
 */
interface DebugLogger {
	log: (message: string, ...args: unknown[]) => void;
	warn: (message: string, ...args: unknown[]) => void;
	error: (message: string, ...args: unknown[]) => void;
}

function createDebugLogger(enabled: boolean): DebugLogger {
	const noop = () => {};
	if (!enabled) {
		return { log: noop, warn: noop, error: noop };
	}
	return {
		log: (message: string, ...args: unknown[]) => {
			console.log(`[Sigma Debug] ${message}`, ...args);
		},
		warn: (message: string, ...args: unknown[]) => {
			console.warn(`[Sigma Debug] ${message}`, ...args);
		},
		error: (message: string, ...args: unknown[]) => {
			console.error(`[Sigma Debug] ${message}`, ...args);
		},
	};
}

/**
 * Base OAuth client from Better Auth oauth-provider plugin
 */
interface BaseOAuthClient {
	clientId: string;
	redirectUris: string[];
	name: string;
	uri?: string;
	icon?: string;
	logoUri?: string;
	tosUri?: string;
	policyUri?: string;
	contacts?: string;
	public: boolean;
	disabled?: boolean;
}

/**
 * OAuth client with Sigma-specific extensions
 */
interface OAuthClient extends BaseOAuthClient {
	/** Account public key for signature verification. */
	accountPubkey?: string;
	ownerBapId: string; // BAP ID of the client owner
}

/**
 * Configuration options for the Sigma Auth provider plugin
 */
export interface SigmaProviderOptions {
	/**
	 * Copy the selected identity's profile name and image onto the Better Auth
	 * `user` row at sign-in and at each authorization-code exchange. Default
	 * `true`, the behaviour of every earlier release, so apps whose id_token
	 * `name`/`picture` comes from `user.name`/`user.image` keep working.
	 *
	 * `user` is one row per person while name and image belong to each identity,
	 * so the copy makes the row show whichever identity signed in last. A host
	 * that serves identity claims itself (userinfo and `customIdTokenClaims`
	 * reading the profile of the grant's `referenceId`) should set `false`: the
	 * provider then writes nothing to `user` and skips the profile read that copies a name and image onto it (other profile reads, such as the schema check at sign-up, still run).
	 */
	syncProfileToUser?: boolean;

	/**
	 * Optional deny policy, server-owned. Without it, an app with no account key
	 * and no owner is left to Better Auth, which checks the method it registered
	 * (PKCE, a client secret or its own keys). With it, such an app is left to
	 * Better Auth only when the resolver returns the mode matching its row:
	 * "standard-public" for a "none" row, "better-auth-client" for any other.
	 * Any other answer keeps the Bitcoin signature requirement, and a throw fails
	 * the request. The resolver gates every path, assertions included: a request
	 * with a client assertion is judged for the client its client_id names, or
	 * with none, the client its iss and sub name (they must agree with each other
	 * and with client_id). Only "better-auth-client" lets such an app's assertion
	 * through; any other answer or a throw is invalid_client. Apps registered for
	 * the Bitcoin assertion method are checked by Better Auth against their own
	 * key. An app with an account key or an owner always needs its signature. A mode must come from the server's own record of how the client
	 * registered, never from request metadata.
	 */
	resolveOAuthClientAuthentication?: ResolveOAuthClientAuthentication;

	/**
	 * Official grant types, beyond `authorization_code` and `refresh_token`, to
	 * leave to Better Auth's own token endpoint. Default none: any other
	 * `grant_type` is refused. Today only `"client_credentials"` is official. A
	 * named grant still needs the client's authentication (a Bitcoin signature or
	 * a mode from `resolveOAuthClientAuthentication`); naming it here also needs
	 * the grant enabled in the OAuth provider's own `grantTypes` and on the client.
	 */
	additionalGrantTypes?: readonly "client_credentials"[];

	/**
	 * Optional BAP (Bitcoin Attestation Protocol) ID resolver
	 * Resolves a Bitcoin pubkey to a BAP ID and registers it
	 * @param pool Database connection pool (implementation-specific)
	 * @param userId User ID in your database
	 * @param pubkey Bitcoin public key
	 * @param register Whether to register the BAP ID
	 * @returns BAP ID or null if not found
	 */
	resolveBAPId?: (
		pool: Pool,
		userId: string,
		pubkey: string,
		register: boolean,
	) => Promise<string | null>;

	/**
	 * Optional database pool getter
	 * Returns a database connection pool for BAP ID resolution
	 */
	getPool?: () => Pool;

	/**
	 * @deprecated Nothing in this plugin reads or writes it any more. It was only
	 * used by the removed `/sigma/store-consent-bap-id` endpoint. The type stays so
	 * existing configurations still compile.
	 */
	cache?: {
		get: <T = unknown>(key: string) => Promise<T | null>;
		set: (
			key: string,
			value: unknown,
			options?: { ex?: number },
		) => Promise<void>;
		delete?: (key: string) => Promise<void>;
	};

	/**
	 * Enable subscription tier support
	 * Adds subscriptionTier field to user and session
	 * @default false
	 */
	enableSubscription?: boolean;

	/**
	 * Enable debug logging for troubleshooting
	 * Logs headers and request details to help diagnose auth issues
	 * @default false
	 */
	debug?: boolean;

	/**
	 * Disable implicit sign up for new users via the /sign-in/sigma endpoint.
	 * When true, only existing users can sign in — new users will receive a
	 * FORBIDDEN error instructing them to sign up first.
	 * @default false
	 */
	disableImplicitSignUp?: boolean;

	/**
	 * Organization behaviour during sign-up / sign-in enrollment.
	 */
	organizations?: SigmaOrganizationsOptions;
}

/**
 * Organization behaviour of the provider plugin during enrollment.
 */
export interface SigmaOrganizationsOptions {
	/**
	 * Whether the plugin writes the `organization` and `member` rows for a BAP
	 * identity while enrolling the user (sign-up / sign-in).
	 *
	 * Set to `false` when the application creates the organization itself —
	 * for example when `organization.id` references a row the application only
	 * writes later in the flow, so an early write from here would violate a
	 * foreign key.
	 *
	 * @default true
	 */
	ensureOnEnrollment?: boolean;
}

/**
 * Options for customizing the BAP identity organization config
 */
export interface BapOrganizationOptions {
	/**
	 * Additional options to merge with the base organization config
	 */
	additionalOptions?: Partial<OrganizationOptions>;
}

/**
 * Ensure an organization + member record exists for a BAP identity.
 * Each BAP identity maps to an organization with the user as sole owner.
 * Handles race conditions (duplicate key) gracefully.
 */
export interface BapOrganizationAdapter {
	findOne: <T>(opts: {
		model: string;
		where: { field: string; value: string }[];
	}) => Promise<T | null>;
	create: (opts: {
		model: string;
		data: Record<string, unknown>;
		forceAllowId?: boolean;
	}) => Promise<unknown>;
}

async function ensureBapOrganization(
	adapter: BapOrganizationAdapter,
	debug: DebugLogger,
	bapId: string,
	userId: string,
	userName: string | null,
) {
	const existingOrg = await adapter.findOne<{ id: string }>({
		model: "organization",
		where: [{ field: "id", value: bapId }],
	});
	if (existingOrg) return;

	try {
		await adapter.create({
			model: "organization",
			data: {
				id: bapId,
				name: userName || bapId,
				slug: bapId,
				createdAt: new Date(),
			},
			forceAllowId: true,
		});
		await adapter.create({
			model: "member",
			data: {
				organizationId: bapId,
				userId,
				role: "owner",
				createdAt: new Date(),
			},
			forceAllowId: true,
		});
		debug.log("Created organization for a BAP ID");
	} catch (error: unknown) {
		if (
			error &&
			typeof error === "object" &&
			"code" in error &&
			error.code === "23505"
		) {
			debug.log("Organization already exists (race)");
			return;
		}
		throw error;
	}
}

/**
 * Enrollment-time entry point for {@link ensureBapOrganization}.
 *
 * Applies the `organizations.ensureOnEnrollment` gate: when the application
 * owns organization creation the plugin writes nothing here and records a
 * single debug line so operators can see the delegation in logs.
 */
export async function ensureBapOrganizationOnEnrollment(
	organizations: SigmaOrganizationsOptions | undefined,
	adapter: BapOrganizationAdapter,
	debug: DebugLogger,
	bapId: string,
	userId: string,
	userName: string | null,
) {
	if (organizations?.ensureOnEnrollment === false) {
		debug.log("organization creation delegated to the application");
		return;
	}
	await ensureBapOrganization(adapter, debug, bapId, userId, userName);
}

/**
 * Columns of sigma-auth's public.profile that this provider's raw SQL
 * depends on. Checked once per process before the first profile query so
 * a schema drift (e.g. an unapplied rename migration) fails closed with
 * an actionable message instead of surfacing as Postgres 42703s deep in
 * signup and token flows.
 */
const REQUIRED_PROFILE_COLUMNS = [
	"user_id",
	"bap_id",
	"name",
	"image",
	"account_pubkey",
	"is_primary",
];

let profileSchemaVerified = false;

/** Reset the schema-verification cache. Test-only. */
export function resetProfileSchemaVerification(): void {
	profileSchemaVerified = false;
}

export async function assertProfileSchema(pool: Pool): Promise<void> {
	if (profileSchemaVerified) {
		return;
	}
	const result = await pool.query<{ column_name: string }>(
		"SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'profile'",
	);
	const present = new Set(result.rows.map((row) => row.column_name));
	const missing = REQUIRED_PROFILE_COLUMNS.filter(
		(column) => !present.has(column),
	);
	if (missing.length > 0) {
		throw new Error(
			`@sigma-auth/better-auth-plugin requires profile columns [${REQUIRED_PROFILE_COLUMNS.join(", ")}]; missing [${missing.join(", ")}]. Apply sigma-auth's pending migrations (bun scripts/db/migrate.ts) before serving traffic with this plugin version.`,
		);
	}
	profileSchemaVerified = true;
}

/**
 * Create the organization plugin configured for BAP identities
 *
 * BAP identities are personal - each organization has exactly one owner (the user).
 * This config disables invitations and multi-member organizations.
 *
 * @example
 * ```typescript
 * import { betterAuth } from "better-auth";
 * import { sigmaProvider, createBapOrganization } from "@sigma-auth/better-auth-plugin/provider";
 *
 * export const auth = betterAuth({
 *   plugins: [
 *     sigmaProvider({ ... }),
 *     createBapOrganization(),
 *   ],
 * });
 * ```
 */
export const createBapOrganization = (options?: BapOrganizationOptions) => {
	return organization({
		// BAP IDs are personal identities - disable invitations
		sendInvitationEmail: async () => {
			throw new Error("Invitations not supported for BAP identities");
		},
		// Users can create organizations (BAP identities)
		allowUserToCreateOrganization: true,
		// Creator is always the owner
		creatorRole: "owner",
		// Single member per organization
		membershipLimit: 1,
		// Merge any additional options
		...options?.additionalOptions,
	});
};

export type { OrganizationOptions };
// Re-export for convenience
export { organization };

/**
 * Sigma Auth provider plugin for Better Auth
 * This is the OAuth provider that runs on auth.sigmaidentity.com
 *
 * @example
 * ```typescript
 * import { betterAuth } from "better-auth";
 * import { sigmaProvider } from "@sigma-auth/better-auth-plugin/provider";
 *
 * export const auth = betterAuth({
 *   plugins: [
 *     sigmaProvider({
 *       getPool: () => dbPool,
 *       cache: redisCache,
 *       resolveBAPId: async (pool, userId, pubkey, register) => {
 *         // Custom BAP ID resolution logic
 *       },
 *     }),
 *   ],
 * });
 * ```
 */
export const sigmaProvider = (
	options?: SigmaProviderOptions,
): BetterAuthPlugin => {
	const debug = createDebugLogger(options?.debug ?? false);

	return {
		id: "sigma",

		schema: {
			user: {
				fields: {
					// `pubkey` stays on user only because sigma-auth's sign-in
					// path still looks users up by it; full removal is gated
					// on a backfill of profile.account_pubkey for active users
					// + a sign-in flow rewrite to query profile-side. Tracked
					// separately. Until then, the parasitic "overwrite on
					// every consent" writes have been removed (see hooks
					// below) so the value is no longer churned.
					pubkey: {
						type: "string",
						required: false,
						unique: true,
					},
					// `bapId` deliberately removed. It is per-BAP, served via
					// OIDC userinfo claims from the selected BAP's profile,
					// and never persisted on the user row. Storing it here
					// with UNIQUE forced "one user, one bapId" which
					// contradicts the multi-BAP-per-human model.
					...(options?.enableSubscription
						? {
								subscriptionTier: {
									type: "string",
									required: false,
									defaultValue: "free",
								},
							}
						: {}),
				},
			},
			session: {
				fields: {
					...(options?.enableSubscription
						? {
								subscriptionTier: {
									type: "string",
									required: false,
								},
							}
						: {}),
				},
			},
			oauthClient: {
				fields: {
					ownerBapId: {
						type: "string",
						required: false,
					},
					accountPubkey: {
						type: "string",
						required: false,
					},
				},
			},
		},

		hooks: {
			after: [
				{
					matcher: (ctx) => ctx.path === "/oauth2/token",
					handler: createAuthMiddleware(async (ctx) => {
						debug.log("AFTER hook triggered for /oauth2/token");
						const body = ctx.body as Record<string, unknown>;
						const grantType = body.grant_type as string;

						// Only handle authorization_code grant (not refresh_token)
						if (grantType !== "authorization_code") {
							return;
						}

						// Check if token exchange was successful
						const responseBody = ctx.context.returned;
						if (
							!responseBody ||
							typeof responseBody !== "object" ||
							!("access_token" in responseBody)
						) {
							return; // Token exchange failed, skip profile update
						}

						// Only proceed if we have getPool for profile lookup, and the host
						// has not taken over identity claims (syncProfileToUser: false).
						if (!options?.getPool || options.syncProfileToUser === false) {
							return;
						}

						try {
							// Get the access token from response to find the token record
							const accessToken = (responseBody as { access_token: string })
								.access_token;

							// Hash the token to match what's stored in the database
							// (oauth-provider uses storeTokens: "hashed" by default)
							const hashedToken = await hashToken(accessToken);

							// Query the access token record to get userId and referenceId
							// referenceId is set by Better Auth via postLogin.consentReferenceId
							// and contains the BAP ID (activeOrganizationId)
							const tokenRecords = await ctx.context.adapter.findMany<{
								userId: string;
								clientId: string;
								token: string;
								referenceId: string | null;
							}>({
								model: "oauthAccessToken",
								where: [{ field: "token", value: hashedToken }],
								limit: 1,
							});

							if (tokenRecords.length === 0 || !tokenRecords[0]) {
								debug.warn("No access token found in database");
								return;
							}

							const { userId, referenceId } = tokenRecords[0];

							// referenceId is the BAP ID (set via postLogin.consentReferenceId from activeOrganizationId)
							if (!referenceId) {
								debug.log(
									"No referenceId (BAP ID) in token, skipping profile update",
								);
								return;
							}

							debug.log("Found a BAP ID in the token referenceId");

							// Update user record with selected identity's profile data
							const pool = options.getPool();
							await assertProfileSchema(pool);
							// Use pool.query() directly to avoid connect/release pattern
							// This prevents "Pool release event triggered outside of request scope" warning
							const profileResult = await pool.query<{
								bap_id: string;
								name: string;
								image: string | null;
								account_pubkey: string | null;
							}>(
								"SELECT bap_id, name, image, account_pubkey FROM profile WHERE bap_id = $1 AND user_id = $2 LIMIT 1",
								[referenceId, userId],
							);

							const profile = profileResult.rows[0];
							if (profile) {
								// Only store URL-based images in user record.
								// Data URIs (base64 images) are too large for session cookies
								// and cause 494 REQUEST_HEADER_TOO_LARGE errors on Vercel.
								// Profile images are served via OIDC userinfo claims instead.
								const safeImage =
									profile.image && !profile.image.startsWith("data:")
										? profile.image
										: null;
								if (profile.image && !safeImage) {
									debug.warn(
										`Skipping data URI image (${profile.image.length} bytes). ` +
											"Data URI images are too large for session cookies. Use a URL instead.",
									);
								}
								// Update user record with profile data. Only user-level
								// fields (name, image) — never copy per-BAP attributes
								// like account_pubkey onto the user row. Per-BAP data is
								// served fresh from profile.account_pubkey via the OIDC
								// userinfo claims, not cached here.
								await ctx.context.adapter.update({
									model: "user",
									where: [{ field: "id", value: userId }],
									update: {
										name: profile.name,
										image: safeImage,
										updatedAt: new Date(),
									},
								});
								debug.log("Updated user profile from BAP identity");
							}
						} catch (error) {
							debug.error("Error updating user profile from identity:", error);
						}
					}),
				},
				// NOTE: /oauth2/consent hook removed - BAP ID selection now uses:
				// 1. organization.setActive({ organizationId: bapId }) - sets session.activeOrganizationId
				// 2. oauth2Continue({ postLogin: true }) - triggers token issuance
				// 3. postLogin.consentReferenceId returns activeOrganizationId
				// 4. Better Auth stores it in oauthAccessToken.referenceId automatically
			],
			before: [
				{
					matcher: (ctx) => ctx.path === "/oauth2/token",
					handler: createAuthMiddleware(async (ctx) => {
						// A token request with no readable body is a client error, not a crash.
						const body = ctx.body;
						if (!body || typeof body !== "object" || Array.isArray(body)) {
							throw new APIError("BAD_REQUEST", {
								error: "invalid_request",
								error_description: "Missing request body",
							});
						}
						const fields = body as Record<string, unknown>;
						const grantType =
							typeof fields.grant_type === "string"
								? fields.grant_type
								: undefined;

						// Only the two grants Sigma apps use, plus any official grant the
						// server names. Everything else is refused here.
						const extraGrants: readonly string[] =
							options?.additionalGrantTypes ?? [];
						if (
							grantType !== "authorization_code" &&
							grantType !== "refresh_token" &&
							!(grantType && extraGrants.includes(grantType))
						) {
							throw new APIError("BAD_REQUEST", {
								error: "unsupported_grant_type",
								error_description: `Unsupported grant_type: ${String(grantType)}`,
							});
						}

						if (
							grantType === "refresh_token" &&
							typeof fields.refresh_token !== "string"
						) {
							throw new APIError("BAD_REQUEST", {
								error: "invalid_request",
								error_description: "Missing refresh_token",
							});
						}

						// A client assertion Better Auth will check itself: both fields
						// non-empty, of a type it has registered. Better Auth names the
						// client from the assertion and refuses any client not registered
						// for that method. Any other shape (empty, partial or unknown
						// fields, which Better Auth ignores) gets the checks below.
						const assertionToBetterAuth =
							typeof fields.client_assertion === "string" &&
							fields.client_assertion.length > 0 &&
							(fields.client_assertion_type === JWT_BEARER_ASSERTION_TYPE ||
								fields.client_assertion_type === BITCOIN_CLIENT_ASSERTION_TYPE);
						const resolve = options?.resolveOAuthClientAuthentication;
						const bodyNamesNoClient =
							fields.client_id === undefined || fields.client_id === "";
						if (assertionToBetterAuth) {
							// The client is the body's client_id, or the assertion's iss and
							// sub (unverified, only to choose the row judged here; Better Auth
							// then verifies the assertion against that same client).
							const asserted = assertedClientId(
								fields.client_assertion_type as string,
								fields.client_assertion as string,
							);
							if (
								!asserted ||
								(!bodyNamesNoClient && fields.client_id !== asserted)
							)
								throw new APIError("UNAUTHORIZED", {
									error: "invalid_client",
									error_description:
										"client_id and the client assertion must name the same client",
								});
							const found = await ctx.context.adapter.findMany({
								model: "oauthClient",
								where: [{ field: "clientId", value: asserted }],
							});
							const asRow = found[0] as Record<string, unknown> | undefined;
							if (!asRow)
								throw new APIError("UNAUTHORIZED", {
									error: "invalid_client",
									error_description: `OAuth client not registered: ${asserted}`,
								});
							const refuse = (): never => {
								throw new APIError("UNAUTHORIZED", {
									error: "invalid_client",
									error_description:
										"client assertion is not accepted for this client",
								});
							};
							// An app on the Bitcoin method: Better Auth checks the Bitcoin
							// assertion against the row's own key. Nothing else is accepted.
							if (
								asRow.tokenEndpointAuthMethod === BITCOIN_CLIENT_ASSERTION_TYPE
							) {
								if (
									fields.client_assertion_type === BITCOIN_CLIENT_ASSERTION_TYPE
								)
									return;
								refuse();
							}
							// Any other app with a Bitcoin key or an owner proves itself with
							// its signature, never with an assertion.
							if (asRow.accountPubkey || asRow.ownerBapId) refuse();
							if (!resolve) return;
							let mode: unknown;
							try {
								mode = await resolve(asserted, frozenCopy(asRow));
							} catch {
								mode = undefined;
							}
							if (mode === "better-auth-client") return;
							refuse();
						}

						// The client Better Auth will act as: the body's client_id, or with
						// none, the one an Authorization Basic header names.
						const clientId =
							fields.client_id === undefined || fields.client_id === ""
								? basicHeaderClientId(ctx.headers, ctx.request?.headers)
								: fields.client_id;
						if (typeof clientId !== "string" || !clientId) {
							throw new APIError("BAD_REQUEST", {
								error: "invalid_request",
								error_description: "Missing client_id in request body",
							});
						}

						// Lookup OAuth client by client_id
						const clients = await ctx.context.adapter.findMany({
							model: "oauthClient",
							where: [{ field: "clientId", value: clientId }],
						});

						if (clients.length === 0) {
							throw new APIError("UNAUTHORIZED", {
								error: "invalid_client",
								error_description: `OAuth client not registered: ${clientId}`,
							});
						}

						const client = clients[0] as OAuthClient;
						assertBasicHeaderNamesThisClient(
							ctx.headers,
							ctx.request?.headers,
							clientId,
						);
						const view = ctx as unknown as TokenRequestView;
						// An app with no account key and no owner never signs with a Bitcoin
						// key: Better Auth checks the method it registered. The request must
						// name only this client everywhere Better Auth reads one, so the
						// client judged here is the one Better Auth acts as. A public client
						// may carry no other credential, and a "none" row holding a secret
						// is never treated as public. A configured resolver can only deny:
						// it must return the mode matching the row, and a throw fails the
						// request.
						const row = clients[0] as Record<string, unknown>;
						const isPublic = row.tokenEndpointAuthMethod === "none";
						if (
							!row.accountPubkey &&
							!row.ownerBapId &&
							!(isPublic && row.clientSecret) &&
							(isPublic
								? await requestNamesOnlyThisClient(view, clientId)
								: await requestActsOnlyAsClient(view, clientId))
						) {
							if (
								!resolve ||
								(await resolve(clientId, frozenCopy(row))) ===
									(isPublic ? "standard-public" : "better-auth-client")
							) {
								return;
							}
						}

						// Validate client authentication via Bitcoin signature
						const headers = new Headers(ctx.headers || {});
						const authToken = headers.get("x-auth-token");

						if (!authToken) {
							throw new APIError("UNAUTHORIZED", {
								error: "invalid_client",
								error_description:
									"Missing X-Auth-Token header for client authentication",
							});
						}

						// Parse the auth token to extract pubkey
						const parsed = parseAuthToken(authToken);
						if (!parsed?.pubkey) {
							throw new APIError("UNAUTHORIZED", {
								error: "invalid_client",
								error_description:
									"Invalid Bitcoin auth token format - unable to extract pubkey",
							});
						}

						// Verify the pubkey from signature matches the client's registered key
						const expectedPubkey = client.accountPubkey;
						if (!expectedPubkey) {
							throw new APIError("UNAUTHORIZED", {
								error: "invalid_client",
								error_description: `Client ${clientId} has no account pubkey configured`,
							});
						}

						if (parsed.pubkey !== expectedPubkey) {
							throw new APIError("UNAUTHORIZED", {
								error: "invalid_client",
								error_description:
									"Signature pubkey does not match registered member key - check SIGMA_ACCOUNT_PRIVATE_KEY matches the public key registered for this OAuth client",
							});
						}

						// Verify the Bitcoin signature over exactly what the library will read.
						const isValid = await verifySignedRequest(
							authToken,
							parsed.timestamp,
							ctx as unknown as SignedBodyView,
						);
						if (!isValid) {
							throw new APIError("UNAUTHORIZED", {
								error: "invalid_client",
								error_description:
									"Bitcoin signature verification failed - signature expired or request body was modified",
							});
						}

						debug.log("Client authenticated via Bitcoin signature");

						// Nothing to return: the request already names this client, and
						// returning a copy of ctx would overwrite changes that earlier hooks
						// made to the request (for example a corrected resource address).
						return;
					}),
				},
			],
		},

		endpoints: {
			signInSigma: createAuthEndpoint(
				"/sign-in/sigma",
				{
					method: "POST",
					body: z.optional(
						z.object({
							bapId: z.string().optional(),
						}),
					),
				},
				async (ctx) => {
					try {
						debug.log("Sign-in request received", {
							hasAuthToken: !!ctx.headers?.get("x-auth-token"),
						});

						// Get auth token from header
						const authToken = ctx.headers?.get("x-auth-token");
						if (!authToken) {
							throw new APIError("UNAUTHORIZED", {
								message: "No auth token provided",
							});
						}

						// Parse the auth token
						const parsed = parseAuthToken(authToken);
						if (!parsed?.pubkey) {
							throw new APIError("BAD_REQUEST", {
								message: "Invalid auth token format",
							});
						}

						// Verify the auth token
						const verifyData = {
							requestPath: "/api/auth/sign-in/sigma",
							timestamp: parsed.timestamp,
						};

						const isValid = verifyAuthToken(authToken, verifyData, 5, "utf8", {
							maxAgeMinutes: SIGNED_REQUEST_MAX_AGE_MINUTES,
						});

						if (!isValid) {
							throw new APIError("UNAUTHORIZED", {
								message: "Invalid auth token signature",
							});
						}

						// Extract pubkey from the parsed token
						const pubkey = parsed.pubkey;

						// Find or create user by pubkey
						interface UserWithPubkey extends User {
							pubkey: string;
						}

						// Try to find user by pubkey first
						const users = await ctx.context.adapter.findMany<UserWithPubkey>({
							model: "user",
							where: [{ field: "pubkey", value: pubkey }],
						});

						let user = users[0] as UserWithPubkey | undefined;

						// If not found by user.pubkey, check profile table for account_pubkey
						if (!user && options?.getPool) {
							const pool = options.getPool();
							await assertProfileSchema(pool);
							// Use pool.query() directly to avoid connect/release pattern
							const profileResult = await pool.query<{ user_id: string }>(
								"SELECT user_id FROM profile WHERE account_pubkey = $1 LIMIT 1",
								[pubkey],
							);

							const profileRow = profileResult.rows[0];
							if (profileRow) {
								const userId = profileRow.user_id;

								// Fetch the user record
								const foundUsers =
									await ctx.context.adapter.findMany<UserWithPubkey>({
										model: "user",
										where: [{ field: "id", value: userId }],
									});
								user = foundUsers[0] as UserWithPubkey | undefined;
							}
						}

						if (!user) {
							// Respect disableImplicitSignUp — refuse to create new users
							if (options?.disableImplicitSignUp) {
								throw new APIError("FORBIDDEN", {
									message:
										"Account not found. Sign up is required before signing in.",
									code: "USER_NOT_FOUND",
								});
							}

							// Create new user with pubkey (no email)
							try {
								user = (await ctx.context.adapter.create({
									model: "user",
									data: {
										name: PublicKey.fromString(pubkey).toAddress(),
										pubkey,
										emailVerified: false,
										createdAt: new Date(),
										updatedAt: new Date(),
									},
								})) as UserWithPubkey;
							} catch (error: unknown) {
								// If duplicate key error, try to find the user again by pubkey
								if (
									error &&
									typeof error === "object" &&
									"code" in error &&
									error.code === "23505"
								) {
									const existingUsers =
										await ctx.context.adapter.findMany<UserWithPubkey>({
											model: "user",
											where: [{ field: "pubkey", value: pubkey }],
										});

									user = existingUsers[0] as UserWithPubkey | undefined;

									if (!user) {
										throw new APIError("INTERNAL_SERVER_ERROR", {
											message: "User exists but cannot be found",
										});
									}
								} else {
									throw error;
								}
							}
						}

						// Resolve BAP ID if resolver is provided
						if (options?.resolveBAPId && options?.getPool) {
							const pool = options.getPool();
							await assertProfileSchema(pool);

							const bapId = await options.resolveBAPId(
								pool,
								user.id,
								pubkey,
								true,
							);

							if (bapId) {
								debug.log("BAP ID resolved and registered");

								await ensureBapOrganizationOnEnrollment(
									options?.organizations,
									ctx.context.adapter,
									debug,
									bapId,
									user.id,
									user.name,
								);

								// Update user record with profile data from profile table
								const selectedBapId = ctx.body?.bapId;
								let profileResult: {
									rows: Array<{
										bap_id: string;
										name: string;
										image: string | null;
										account_pubkey: string | null;
									}>;
								};

								if (options?.syncProfileToUser === false) {
									profileResult = { rows: [] };
								} else if (selectedBapId) {
									// Query profile for selected identity
									// Use pool.query() directly to avoid connect/release pattern
									profileResult = await pool.query<{
										bap_id: string;
										name: string;
										image: string | null;
										account_pubkey: string | null;
									}>(
										"SELECT bap_id, name, image, account_pubkey FROM profile WHERE bap_id = $1 AND user_id = $2 LIMIT 1",
										[selectedBapId, user.id],
									);
								} else {
									// Query for primary profile
									profileResult = await pool.query<{
										bap_id: string;
										name: string;
										image: string | null;
										account_pubkey: string | null;
									}>(
										"SELECT bap_id, name, image, account_pubkey FROM profile WHERE user_id = $1 AND is_primary = true LIMIT 1",
										[user.id],
									);
								}

								const selectedProfile = profileResult.rows[0];
								if (selectedProfile) {
									// Only store URL-based images in user record.
									// Data URIs (base64 images) are too large for session cookies
									// and cause 494 REQUEST_HEADER_TOO_LARGE errors on Vercel.
									// Profile images are served via OIDC userinfo claims instead.
									const safeImage =
										selectedProfile.image &&
										!selectedProfile.image.startsWith("data:")
											? selectedProfile.image
											: null;
									if (selectedProfile.image && !safeImage) {
										debug.warn(
											`Skipping data URI image (${selectedProfile.image.length} bytes). ` +
												"Data URI images are too large for session cookies. Use a URL instead.",
										);
									}
									// Update user record with profile data. Only user-level
									// fields (name, image) — per-BAP account_pubkey lives
									// in profile.account_pubkey and is served from there
									// via OIDC userinfo, never cached on the user row.
									await ctx.context.adapter.update({
										model: "user",
										where: [{ field: "id", value: user.id }],
										update: {
											name: selectedProfile.name,
											image: safeImage,
											updatedAt: new Date(),
										},
									});
								}

								// Re-fetch user to get updated profile data
								const updatedUsers =
									await ctx.context.adapter.findMany<UserWithPubkey>({
										model: "user",
										where: [{ field: "id", value: user.id }],
									});
								if (updatedUsers[0]) {
									user = updatedUsers[0];
								}
							}
						}

						// If resolveBAPId didn't run or returned null, but the client
						// sent a bapId (new identity not yet on-chain), ensure the org exists.
						const clientBapId = ctx.body?.bapId;
						if (clientBapId) {
							await ensureBapOrganizationOnEnrollment(
								options?.organizations,
								ctx.context.adapter,
								debug,
								clientBapId,
								user.id,
								user.name,
							);
						}

						// Create session
						const session = await ctx.context.internalAdapter.createSession(
							user.id,
						);

						if (!session) {
							throw new APIError("INTERNAL_SERVER_ERROR", {
								message: "Internal Server Error",
								status: 500,
							});
						}

						await setSessionCookie(ctx, { session, user });

						return ctx.json({
							token: session.token,
							user: {
								id: user.id,
								pubkey: user.pubkey,
								name: user.name,
							},
						});
					} catch (error) {
						debug.error(
							"signInSigma unhandled error:",
							error instanceof Error ? error.message : "unknown error",
						);
						throw error;
					}
				},
			),
		},
	};
};
