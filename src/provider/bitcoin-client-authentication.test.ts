import { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { oauthProvider } from "@better-auth/oauth-provider";
import { PrivateKey } from "@bsv/sdk";
import { type BetterAuthPlugin, betterAuth } from "better-auth";
import { getMigrations } from "better-auth/db/migration";
import { getAuthToken } from "bitcoin-auth";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import {
	BITCOIN_CLIENT_ASSERTION_TYPE,
	createBitcoinClientAssertion,
	sigmaBitcoinClientAuthentication,
} from "./bitcoin-client-authentication.js";
import { sigmaProvider } from "./index.js";

// The real, unmodified @better-auth/oauth-provider 1.7.31 over Better Auth's
// own SQLite support, migrated by Better Auth. A real database matters here:
// the single-use jti rests on its primary key, which the memory adapter does
// not enforce. Nothing in the token path is stubbed.

const ORIGIN = "http://localhost:3000";
const CALLBACK = "http://localhost:3000/cb";
const VERIFIER = "P".repeat(64);
const CHALLENGE = createHash("sha256").update(VERIFIER).digest("base64url");
const TOKEN = "/oauth2/token";
const TOKEN_URL = `${ORIGIN}/api/auth${TOKEN}`;
const FORM = { "content-type": "application/x-www-form-urlencoded" };
const JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const SCOPES = ["openid", "profile", "offline_access"];

type Row = Record<string, unknown>;

/** The account-key fields, without the token hook: Better Auth alone. */
const accountKeyFields = {
	id: "account-key-fields",
	schema: {
		oauthClient: {
			fields: {
				accountPubkey: { type: "string", required: false },
				ownerBapId: { type: "string", required: false },
			},
		},
	},
} satisfies BetterAuthPlugin;

/**
 * "transition": sigmaProvider's token hook (resolver classifies apps) plus the
 * Bitcoin assertion method. "final": the hook gone, Better Auth alone with the
 * Bitcoin assertion method.
 */
async function boot(
	stage: "transition" | "final",
	resolver: "classify" | "unset" = "classify",
) {
	const publicIds = new Set<string>();
	const betterAuthIds = new Set<string>();
	let resolverFails = false;
	const options = {
		baseURL: ORIGIN,
		secret: "bitcoin-assertion-secret-0123456789abcdef",
		database: new Database(":memory:"),
		emailAndPassword: { enabled: true },
		trustedOrigins: [ORIGIN],
		plugins: [
			oauthProvider({
				loginPage: "/login",
				consentPage: "/consent",
				disableJwtPlugin: true,
				allowDynamicClientRegistration: true,
				allowUnauthenticatedClientRegistration: true,
				scopes: SCOPES,
				grantTypes: ["authorization_code", "refresh_token"],
			}),
			sigmaBitcoinClientAuthentication(),
			...(stage === "transition"
				? [
						sigmaProvider({
							...(resolver === "classify" && {
								resolveOAuthClientAuthentication: async (clientId: string) => {
									if (resolverFails) throw new Error("policy store down");
									return publicIds.has(clientId)
										? "standard-public"
										: betterAuthIds.has(clientId)
											? "better-auth-client"
											: "sigma-signed";
								},
							}),
						}),
					]
				: [accountKeyFields]),
		],
	} satisfies Parameters<typeof betterAuth>[0];
	await (await getMigrations(options)).runMigrations();
	const auth = betterAuth(options);
	const context = await auth.$context;
	const call = (path: string, init: RequestInit) =>
		auth.handler(
			new Request(`${ORIGIN}/api/auth${path}`, {
				...init,
				headers: {
					origin: ORIGIN,
					...(init.headers as Record<string, string>),
				},
			}),
		);
	await auth.api.signUpEmail({
		body: {
			email: "u@example.test",
			password: "Disposable-Password-123!",
			name: "U",
		},
	});
	const signIn = await call("/sign-in/email", {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({
			email: "u@example.test",
			password: "Disposable-Password-123!",
		}),
	});
	const cookie = signIn.headers
		.getSetCookie()
		.map((c) => c.split(";")[0])
		.join("; ");

	async function store(clientId: string, data: Row) {
		await context.adapter.create({
			model: "oauthClient",
			data: {
				clientId,
				name: clientId,
				redirectUris: [CALLBACK],
				scopes: SCOPES,
				grantTypes: ["authorization_code", "refresh_token"],
				responseTypes: ["code"],
				createdAt: new Date(),
				updatedAt: new Date(),
				...data,
			},
		});
	}
	/** An owned app with an account key, stored with the given method. */
	async function keyedApp(clientId: string, method: string) {
		const key = PrivateKey.fromRandom();
		await store(clientId, {
			tokenEndpointAuthMethod: method,
			accountPubkey: key.toPublicKey().toString(),
			ownerBapId: "bap-owner",
		});
		return key;
	}
	async function register(method: string, extra: Row = {}) {
		const response = await call("/oauth2/register", {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({
				client_name: `fixture-${method}`,
				application_type: "native",
				redirect_uris: [CALLBACK],
				token_endpoint_auth_method: method,
				grant_types: ["authorization_code", "refresh_token"],
				response_types: ["code"],
				scope: SCOPES.join(" "),
				...extra,
			}),
		});
		const body = (await response.json()) as Row;
		if (response.status !== 201)
			throw new Error(`register ${method}: ${JSON.stringify(body)}`);
		return body as { client_id: string; client_secret?: string };
	}
	async function code(clientId: string): Promise<string> {
		const query = new URLSearchParams({
			client_id: clientId,
			code_challenge: CHALLENGE,
			code_challenge_method: "S256",
			redirect_uri: CALLBACK,
			response_type: "code",
			scope: SCOPES.join(" "),
			state: "s",
		});
		const first = await call(`/oauth2/authorize?${query}`, {
			headers: { accept: "application/json", cookie },
		});
		let url = first.headers.get("location");
		if (!url) url = ((await first.json()) as { url: string }).url;
		let found = new URL(url, ORIGIN).searchParams.get("code");
		if (!found) {
			const consent = await call("/oauth2/consent", {
				method: "POST",
				headers: {
					accept: "application/json",
					"content-type": "application/json",
					cookie,
				},
				body: JSON.stringify({
					accept: true,
					oauth_query: new URL(url, ORIGIN).searchParams.toString(),
				}),
			});
			found = new URL(
				((await consent.json()) as { url: string }).url,
			).searchParams.get("code");
		}
		if (!found) throw new Error(`no code for ${clientId}`);
		return found;
	}
	async function post(
		fields: Record<string, string>,
		headers: Record<string, string> = {},
	) {
		const body = new URLSearchParams(fields).toString();
		const response = await call(TOKEN, {
			method: "POST",
			headers: { ...FORM, ...headers },
			body,
		});
		const parsed = (await response.json().catch(() => ({}))) as Record<
			string,
			string
		>;
		return {
			status: response.status,
			ok: Boolean(parsed.access_token),
			refresh: parsed.refresh_token,
			error: parsed.error,
			description: parsed.error_description,
		};
	}
	const codeFields = (c: string) => ({
		grant_type: "authorization_code",
		code: c,
		redirect_uri: CALLBACK,
		code_verifier: VERIFIER,
	});
	const assertionFields = (
		clientId: string,
		key: PrivateKey,
		audience = TOKEN_URL,
	) => ({
		client_assertion_type: BITCOIN_CLIENT_ASSERTION_TYPE,
		client_assertion: createBitcoinClientAssertion({
			clientId,
			accountPrivateKey: key.toWif(),
			audience,
		}),
	});
	/** Gives the resolver (when one is set) the mode matching how the app registered. */
	const classify = (
		id: string,
		mode: "standard-public" | "better-auth-client",
	) => (mode === "standard-public" ? publicIds : betterAuthIds).add(id);
	/** Adds an account key and owner to a registered app, keeping its secret. */
	const keyExisting = async (clientId: string) => {
		const key = PrivateKey.fromRandom();
		await context.adapter.update({
			model: "oauthClient",
			where: [{ field: "clientId", value: clientId }],
			update: {
				accountPubkey: key.toPublicKey().toString(),
				ownerBapId: "bap-owner",
			},
		});
		return key;
	};
	const setFields = async (clientId: string, update: Row) =>
		context.adapter.update({
			model: "oauthClient",
			where: [{ field: "clientId", value: clientId }],
			update,
		});
	return {
		setFields,
		failResolver: () => {
			resolverFails = true;
		},
		classify,
		keyExisting,
		publicIds,
		betterAuthIds,
		store,
		keyedApp,
		register,
		code,
		post,
		codeFields,
		assertionFields,
	};
}

const basic = (id: string, secret: string) => ({
	authorization: `Basic ${btoa(`${encodeURIComponent(id)}:${encodeURIComponent(secret)}`)}`,
});

async function keySet() {
	const { publicKey, privateKey } = await generateKeyPair("ES256");
	const jwk = {
		...(await exportJWK(publicKey)),
		kid: "k1",
		alg: "ES256",
		use: "sig",
	};
	const sign = (clientId: string, subject = clientId) =>
		new SignJWT({})
			.setProtectedHeader({ alg: "ES256", kid: "k1" })
			.setIssuer(clientId)
			.setSubject(subject)
			.setAudience(TOKEN_URL)
			.setIssuedAt()
			.setExpirationTime("2m")
			.setJti(crypto.randomUUID())
			.sign(privateKey);
	return { jwks: { keys: [jwk] }, sign };
}

for (const stage of ["transition", "final"] as const) {
	describe(`${stage}: the Bitcoin assertion is a Better Auth client authentication method`, () => {
		test("code and refresh with the assertion alone, no client_id, no X-Auth-Token", async () => {
			const h = await boot(stage);
			const key = await h.keyedApp("btc-app", BITCOIN_CLIENT_ASSERTION_TYPE);
			const first = await h.post({
				...h.codeFields(await h.code("btc-app")),
				...h.assertionFields("btc-app", key),
			});
			expect({ ok: first.ok, e: first.error, d: first.description }).toEqual({
				ok: true,
				e: undefined,
				d: undefined,
			});
			const refreshed = await h.post({
				grant_type: "refresh_token",
				refresh_token: first.refresh as string,
				...h.assertionFields("btc-app", key),
			});
			expect(refreshed.ok).toBe(true);
		});

		test("a Bitcoin-registered app cannot skip its assertion", async () => {
			const h = await boot(stage);
			const key = await h.keyedApp("btc-app", BITCOIN_CLIENT_ASSERTION_TYPE);
			const fields = {
				...h.codeFields(await h.code("btc-app")),
				client_id: "btc-app",
			};
			// The old header alone, signed by the right key.
			const signed = await h.post(fields, {
				"x-auth-token": getAuthToken({
					body: new URLSearchParams(fields).toString(),
					privateKeyWif: key.toWif(),
					requestPath: `/api/auth${TOKEN}`,
					scheme: "brc77",
				} as never),
			});
			expect(signed.ok).toBe(false);
			expect(signed.error).toBe("invalid_client");
			// Nothing at all: public-client style.
			const bare = await h.post(fields);
			expect(bare.ok).toBe(false);
			expect(bare.error).toBe("invalid_client");
		});

		test("wrong key, wrong audience, replay and a mismatched client_id are refused", async () => {
			const h = await boot(stage);
			const key = await h.keyedApp("btc-app", BITCOIN_CLIENT_ASSERTION_TYPE);
			const c = h.codeFields(await h.code("btc-app"));
			const wrongKey = await h.post({
				...c,
				...h.assertionFields("btc-app", PrivateKey.fromRandom()),
			});
			expect([wrongKey.ok, wrongKey.error]).toEqual([false, "invalid_client"]);
			const wrongAud = await h.post({
				...c,
				...h.assertionFields(
					"btc-app",
					key,
					`${ORIGIN}/api/auth/oauth2/introspect`,
				),
			});
			expect([wrongAud.ok, wrongAud.error]).toEqual([false, "invalid_client"]);
			const otherId = await h.post({
				...c,
				client_id: "someone-else",
				...h.assertionFields("btc-app", key),
			});
			expect([otherId.ok, otherId.error]).toEqual([false, "invalid_client"]);
			// The control: the same code, a fresh assertion, works.
			const once = h.assertionFields("btc-app", key);
			const good = await h.post({ ...c, ...once });
			expect(good.ok).toBe(true);
			// The same assertion again (its jti is spent), with a fresh code.
			const replay = await h.post({
				...h.codeFields(await h.code("btc-app")),
				...once,
			});
			expect([replay.ok, replay.error, replay.description]).toEqual([
				false,
				"invalid_client",
				"client assertion jti has already been used",
			]);
		});

		test("an assertion signed with the BSM scheme is refused", async () => {
			const h = await boot(stage);
			const key = await h.keyedApp("btc-app", BITCOIN_CLIENT_ASSERTION_TYPE);
			const now = Math.floor(Date.now() / 1000);
			const claims = JSON.stringify({
				iss: "btc-app",
				sub: "btc-app",
				aud: TOKEN_URL,
				iat: now,
				exp: now + 60,
				jti: crypto.randomUUID(),
			});
			const token = getAuthToken({
				privateKeyWif: key.toWif(),
				requestPath: `/api/auth${TOKEN}`,
				body: claims,
				scheme: "bsm",
			} as never);
			const r = await h.post({
				...h.codeFields(await h.code("btc-app")),
				client_assertion_type: BITCOIN_CLIENT_ASSERTION_TYPE,
				client_assertion: `${Buffer.from(claims).toString("base64url")}.${token}`,
			});
			expect([r.ok, r.error]).toEqual([false, "invalid_client"]);
		});

		test("an app registered for another method cannot use the Bitcoin assertion", async () => {
			const h = await boot(stage);
			const key = await h.keyedApp("none-app", "none");
			const r = await h.post({
				...h.codeFields(await h.code("none-app")),
				...h.assertionFields("none-app", key),
			});
			expect([r.ok, r.error]).toEqual([false, "invalid_client"]);
		});

		test("registration accepts the method and issues no secret", async () => {
			const h = await boot(stage);
			const reg = await h.register(BITCOIN_CLIENT_ASSERTION_TYPE);
			expect(reg.client_secret).toBeUndefined();
		});

		test("standard methods reach Better Auth: private_key_jwt with no client_id", async () => {
			const h = await boot(stage);
			const ks = await keySet();
			const app = await h.register("private_key_jwt", { jwks: ks.jwks });
			// With the transition resolver set, it must allow the app.
			h.classify(app.client_id, "better-auth-client");
			const first = await h.post({
				...h.codeFields(await h.code(app.client_id)),
				client_assertion_type: JWT_BEARER,
				client_assertion: await ks.sign(app.client_id),
			});
			expect({ ok: first.ok, e: first.error, d: first.description }).toEqual({
				ok: true,
				e: undefined,
				d: undefined,
			});
			const refreshed = await h.post({
				grant_type: "refresh_token",
				refresh_token: first.refresh as string,
				client_assertion_type: JWT_BEARER,
				client_assertion: await ks.sign(app.client_id),
			});
			expect(refreshed.ok).toBe(true);
			const forged = await h.post({
				...h.codeFields(await h.code(app.client_id)),
				client_assertion_type: JWT_BEARER,
				client_assertion: await (await keySet()).sign(app.client_id),
			});
			expect([forged.ok, forged.error]).toEqual([false, "invalid_client"]);
		});

		test("standard methods: client_secret_basic, client_secret_post and none with PKCE", async () => {
			const h = await boot(stage);
			const basicApp = await h.register("client_secret_basic");
			const postApp = await h.register("client_secret_post");
			const publicApp = await h.register("none");
			if (stage === "transition") {
				// Until the hook goes, the server classifies these rows (migration 053 in Sigma).
				h.betterAuthIds.add(basicApp.client_id);
				h.betterAuthIds.add(postApp.client_id);
				h.publicIds.add(publicApp.client_id);
			}
			const viaBasic = await h.post(
				{
					...h.codeFields(await h.code(basicApp.client_id)),
					client_id: basicApp.client_id,
				},
				basic(basicApp.client_id, basicApp.client_secret as string),
			);
			const viaPost = await h.post({
				...h.codeFields(await h.code(postApp.client_id)),
				client_id: postApp.client_id,
				client_secret: postApp.client_secret as string,
			});
			const viaPkce = await h.post({
				...h.codeFields(await h.code(publicApp.client_id)),
				client_id: publicApp.client_id,
			});
			expect([viaBasic.ok, viaPost.ok, viaPkce.ok]).toEqual([true, true, true]);
			const wrongSecret = await h.post({
				...h.codeFields(await h.code(postApp.client_id)),
				client_id: postApp.client_id,
				client_secret: "wrong",
			});
			expect([wrongSecret.ok, wrongSecret.error]).toEqual([
				false,
				"invalid_client",
			]);
		});
	});
}

for (const grant of ["authorization_code", "refresh_token"] as const) {
	describe(`transition, ${grant}: empty or unknown assertion fields cannot skip X-Auth-Token`, () => {
		const shapes: Record<string, Record<string, string>> = {
			"empty client_assertion": { client_assertion: "" },
			"empty client_assertion with a known type": {
				client_assertion: "",
				client_assertion_type: JWT_BEARER,
			},
			"client_assertion_type alone, empty": { client_assertion_type: "" },
			"both empty": { client_assertion: "", client_assertion_type: "" },
			"unknown assertion type": {
				client_assertion: "x",
				client_assertion_type: "urn:example:other",
			},
		};
		for (const [name, extra] of Object.entries(shapes)) {
			test(`${name}: refused for an owned 'none' app`, async () => {
				const h = await boot("transition");
				const key = await h.keyedApp("legacy-app", "none");
				let fields: Record<string, string>;
				if (grant === "authorization_code") {
					fields = {
						...h.codeFields(await h.code("legacy-app")),
						client_id: "legacy-app",
					};
				} else {
					// A real refresh token, from a properly signed code exchange.
					const first = {
						...h.codeFields(await h.code("legacy-app")),
						client_id: "legacy-app",
					};
					const issued = await h.post(first, {
						"x-auth-token": getAuthToken({
							body: new URLSearchParams(first).toString(),
							privateKeyWif: key.toWif(),
							requestPath: `/api/auth${TOKEN}`,
							scheme: "brc77",
						} as never),
					});
					expect(issued.ok).toBe(true);
					fields = {
						grant_type: "refresh_token",
						refresh_token: issued.refresh as string,
						client_id: "legacy-app",
					};
				}
				const r = await h.post({ ...fields, ...extra });
				expect(r.ok).toBe(false);
				expect(r.error).toBe("invalid_client");
			});
		}
	});
}

describe("final: standard methods with Better Auth alone, both grants", () => {
	test("Basic header with no client_id, secret in the body, and none with PKCE, then refresh", async () => {
		const h = await boot("final");
		const basicApp = await h.register("client_secret_basic");
		const postApp = await h.register("client_secret_post");
		const publicApp = await h.register("none");
		const auth = basic(basicApp.client_id, basicApp.client_secret as string);
		const viaBasic = await h.post(
			h.codeFields(await h.code(basicApp.client_id)),
			auth,
		);
		const postCreds = {
			client_id: postApp.client_id,
			client_secret: postApp.client_secret as string,
		};
		const viaPost = await h.post({
			...h.codeFields(await h.code(postApp.client_id)),
			...postCreds,
		});
		const viaPkce = await h.post({
			...h.codeFields(await h.code(publicApp.client_id)),
			client_id: publicApp.client_id,
		});
		expect([viaBasic.ok, viaPost.ok, viaPkce.ok]).toEqual([true, true, true]);
		const refresh = (token: string | undefined) => ({
			grant_type: "refresh_token",
			refresh_token: token as string,
		});
		const r1 = await h.post(refresh(viaBasic.refresh), auth);
		const r2 = await h.post({ ...refresh(viaPost.refresh), ...postCreds });
		const r3 = await h.post({
			...refresh(viaPkce.refresh),
			client_id: publicApp.client_id,
		});
		expect([r1.ok, r2.ok, r3.ok]).toEqual([true, true, true]);
	});
});

for (const resolver of ["classify", "unset"] as const) {
	describe(`transition, resolver ${resolver}: standard methods reach Better Auth`, () => {
		test("client_secret_basic with the Basic header alone (no client_id), then refresh", async () => {
			const h = await boot("transition", resolver);
			const app = await h.register("client_secret_basic");
			h.classify(app.client_id, "better-auth-client");
			const auth = basic(app.client_id, app.client_secret as string);
			const first = await h.post(
				h.codeFields(await h.code(app.client_id)),
				auth,
			);
			expect({ ok: first.ok, e: first.error, d: first.description }).toEqual({
				ok: true,
				e: undefined,
				d: undefined,
			});
			const refreshed = await h.post(
				{ grant_type: "refresh_token", refresh_token: first.refresh as string },
				auth,
			);
			expect(refreshed.ok).toBe(true);
		});

		test("client_secret_basic with client_id too, client_secret_post, and none with PKCE", async () => {
			const h = await boot("transition", resolver);
			const basicApp = await h.register("client_secret_basic");
			const postApp = await h.register("client_secret_post");
			const publicApp = await h.register("none");
			h.classify(basicApp.client_id, "better-auth-client");
			h.classify(postApp.client_id, "better-auth-client");
			h.classify(publicApp.client_id, "standard-public");
			const viaBasic = await h.post(
				{
					...h.codeFields(await h.code(basicApp.client_id)),
					client_id: basicApp.client_id,
				},
				basic(basicApp.client_id, basicApp.client_secret as string),
			);
			const postCreds = {
				client_id: postApp.client_id,
				client_secret: postApp.client_secret as string,
			};
			const viaPost = await h.post({
				...h.codeFields(await h.code(postApp.client_id)),
				...postCreds,
			});
			const viaPkce = await h.post({
				...h.codeFields(await h.code(publicApp.client_id)),
				client_id: publicApp.client_id,
			});
			expect([
				viaBasic.description,
				viaPost.description,
				viaPkce.description,
			]).toEqual([undefined, undefined, undefined]);
			const r2 = await h.post({
				grant_type: "refresh_token",
				refresh_token: viaPost.refresh as string,
				...postCreds,
			});
			const r3 = await h.post({
				grant_type: "refresh_token",
				refresh_token: viaPkce.refresh as string,
				client_id: publicApp.client_id,
			});
			expect([r2.ok, r3.ok]).toEqual([true, true]);
		});

		test("a wrong secret, or a Basic header naming another app, is still refused", async () => {
			const h = await boot("transition", resolver);
			const app = await h.register("client_secret_basic");
			const wrong = await h.post(
				h.codeFields(await h.code(app.client_id)),
				basic(app.client_id, "wrong"),
			);
			expect([wrong.ok, wrong.error]).toEqual([false, "invalid_client"]);
			// A keyed app that also holds a secret (like a client_secret_basic Sigma app):
			// its secret alone must not do, with or without client_id.
			await h.store("keyed-secret", {
				tokenEndpointAuthMethod: "client_secret_basic",
				accountPubkey: PrivateKey.fromRandom().toPublicKey().toString(),
				ownerBapId: "bap-owner",
			});
			const other = await h.register("none");
			const viaHeader = await h.post(
				h.codeFields(await h.code(other.client_id)),
				basic("keyed-secret", "anything"),
			);
			const mismatched = await h.post(
				{
					...h.codeFields(await h.code(other.client_id)),
					client_id: other.client_id,
				},
				basic("keyed-secret", "anything"),
			);
			expect([viaHeader.ok, mismatched.ok]).toEqual([false, false]);
		});
	});
}

describe("transition: a configured resolver can only deny", () => {
	test("an unkeyed app the resolver calls sigma-signed still needs a signature", async () => {
		const h = await boot("transition", "classify");
		const secretApp = await h.register("client_secret_basic");
		const publicApp = await h.register("none");
		const viaBasic = await h.post(
			h.codeFields(await h.code(secretApp.client_id)),
			basic(secretApp.client_id, secretApp.client_secret as string),
		);
		const viaPkce = await h.post({
			...h.codeFields(await h.code(publicApp.client_id)),
			client_id: publicApp.client_id,
		});
		expect([viaBasic.description, viaPkce.description]).toEqual([
			"Missing X-Auth-Token header for client authentication",
			"Missing X-Auth-Token header for client authentication",
		]);
	});

	test("a mode that does not match the row denies", async () => {
		const h = await boot("transition", "classify");
		const secretApp = await h.register("client_secret_basic");
		const publicApp = await h.register("none");
		h.classify(secretApp.client_id, "standard-public");
		h.classify(publicApp.client_id, "better-auth-client");
		const viaBasic = await h.post(
			h.codeFields(await h.code(secretApp.client_id)),
			basic(secretApp.client_id, secretApp.client_secret as string),
		);
		const viaPkce = await h.post({
			...h.codeFields(await h.code(publicApp.client_id)),
			client_id: publicApp.client_id,
		});
		expect([viaBasic.ok, viaPkce.ok]).toEqual([false, false]);
	});
});

describe("transition: a configured resolver gates assertion requests too", () => {
	async function jwtApp(classified: boolean) {
		const h = await boot("transition", "classify");
		const ks = await keySet();
		const app = await h.register("private_key_jwt", { jwks: ks.jwks });
		if (classified) h.classify(app.client_id, "better-auth-client");
		return { h, ks, id: app.client_id };
	}
	const assertion = async (
		ks: Awaited<ReturnType<typeof keySet>>,
		iss: string,
		sub = iss,
	) => ({
		client_assertion_type: JWT_BEARER,
		client_assertion: await ks.sign(iss, sub),
	});

	test("no client_id: denied unless the resolver allows the asserted client", async () => {
		const denied = await jwtApp(false);
		const r = await denied.h.post({
			...denied.h.codeFields(await denied.h.code(denied.id)),
			...(await assertion(denied.ks, denied.id)),
		});
		expect([r.ok, r.error]).toEqual([false, "invalid_client"]);
		const allowed = await jwtApp(true);
		const ok = await allowed.h.post({
			...allowed.h.codeFields(await allowed.h.code(allowed.id)),
			...(await assertion(allowed.ks, allowed.id)),
		});
		expect(ok.ok).toBe(true);
	});

	test("with client_id: denied unless the resolver allows it", async () => {
		const { h, ks, id } = await jwtApp(false);
		const r = await h.post({
			...h.codeFields(await h.code(id)),
			client_id: id,
			...(await assertion(ks, id)),
		});
		expect([r.ok, r.error]).toEqual([false, "invalid_client"]);
	});

	test("a client_id that differs from the assertion is refused", async () => {
		const { h, ks, id } = await jwtApp(true);
		const other = await h.register("none");
		h.classify(other.client_id, "standard-public");
		const r = await h.post({
			...h.codeFields(await h.code(id)),
			client_id: other.client_id,
			...(await assertion(ks, id)),
		});
		expect([r.ok, r.error]).toEqual([false, "invalid_client"]);
	});

	test("an assertion whose iss and sub differ is refused", async () => {
		const { h, ks, id } = await jwtApp(true);
		const other = await h.register("none");
		h.classify(other.client_id, "standard-public");
		const r = await h.post({
			...h.codeFields(await h.code(id)),
			...(await assertion(ks, other.client_id, id)),
		});
		expect([r.ok, r.error]).toEqual([false, "invalid_client"]);
	});

	test("a resolver that throws on the assertion path refuses", async () => {
		const { h, ks, id } = await jwtApp(true);
		h.failResolver();
		const r = await h.post({
			...h.codeFields(await h.code(id)),
			...(await assertion(ks, id)),
		});
		expect(r.ok).toBe(false);
	});
});

describe("transition: keyed or owned apps never use a JWT assertion", () => {
	for (const resolver of ["classify", "unset"] as const) {
		for (const [name, extra] of Object.entries({
			"key only": {
				accountPubkey: PrivateKey.fromRandom().toPublicKey().toString(),
			},
			"owner only": { ownerBapId: "bap-owner" },
		})) {
			test(`resolver ${resolver}, ${name}: private_key_jwt is refused even when allowed`, async () => {
				const h = await boot("transition", resolver);
				const ks = await keySet();
				const app = await h.register("private_key_jwt", { jwks: ks.jwks });
				h.classify(app.client_id, "better-auth-client");
				const code = await h.code(app.client_id);
				await h.setFields(app.client_id, extra);
				const r = await h.post({
					...h.codeFields(code),
					client_assertion_type: JWT_BEARER,
					client_assertion: await ks.sign(app.client_id),
				});
				expect([r.ok, r.description]).toEqual([
					false,
					"client assertion is not accepted for this client",
				]);
			});
		}
	}

	test("a key-only 'none' app still needs X-Auth-Token without an assertion", async () => {
		const h = await boot("transition", "unset");
		await h.store("key-only", {
			tokenEndpointAuthMethod: "none",
			accountPubkey: PrivateKey.fromRandom().toPublicKey().toString(),
		});
		const r = await h.post({
			...h.codeFields(await h.code("key-only")),
			client_id: "key-only",
		});
		expect(r.description).toBe(
			"Missing X-Auth-Token header for client authentication",
		);
	});

	test("a client_id that differs from the assertion is refused by the hook", async () => {
		const h = await boot("transition", "unset");
		const ks = await keySet();
		const app = await h.register("private_key_jwt", { jwks: ks.jwks });
		const r = await h.post({
			...h.codeFields(await h.code(app.client_id)),
			client_id: "someone-else",
			client_assertion_type: JWT_BEARER,
			client_assertion: await ks.sign(app.client_id),
		});
		expect(r.description).toBe(
			"client_id and the client assertion must name the same client",
		);
	});

	test("a Bitcoin-method app cannot send a JWT assertion", async () => {
		const h = await boot("transition", "classify");
		await h.keyedApp("btc-app", BITCOIN_CLIENT_ASSERTION_TYPE);
		const ks = await keySet();
		const r = await h.post({
			...h.codeFields(await h.code("btc-app")),
			client_assertion_type: JWT_BEARER,
			client_assertion: await ks.sign("btc-app"),
		});
		expect(r.description).toBe(
			"client assertion is not accepted for this client",
		);
	});
});

describe("transition: rows that never reach Better Auth unsigned", () => {
	test("a 'none' row holding a client secret", async () => {
		const h = await boot("transition", "unset");
		await h.store("none-with-secret", {
			tokenEndpointAuthMethod: "none",
			clientSecret: "stored-secret-value",
		});
		const r = await h.post({
			...h.codeFields(await h.code("none-with-secret")),
			client_id: "none-with-secret",
		});
		expect(r.description).toBe(
			"Missing X-Auth-Token header for client authentication",
		);
	});

	for (const grant of ["authorization_code", "refresh_token"] as const) {
		test(`${grant}: a keyed app with a real secret cannot use the secret alone`, async () => {
			const h = await boot("transition", "unset");
			const app = await h.register("client_secret_basic");
			const auth = basic(app.client_id, app.client_secret as string);
			let refresh: string | undefined;
			if (grant === "refresh_token") {
				const first = await h.post(
					h.codeFields(await h.code(app.client_id)),
					auth,
				);
				expect(first.ok).toBe(true);
				refresh = first.refresh;
			}
			await h.keyExisting(app.client_id);
			const fields =
				grant === "authorization_code"
					? h.codeFields(await h.code(app.client_id))
					: { grant_type: "refresh_token", refresh_token: refresh as string };
			const headerOnly = await h.post(fields, auth);
			const withId = await h.post(
				{ ...fields, client_id: app.client_id },
				auth,
			);
			expect([headerOnly.description, withId.description]).toEqual([
				"Missing X-Auth-Token header for client authentication",
				"Missing X-Auth-Token header for client authentication",
			]);
		});
	}
});

describe("why every X-Auth-Token row must move first", () => {
	test("transition: an owned 'none' app cannot use any assertion to skip X-Auth-Token", async () => {
		const h = await boot("transition");
		const key = await h.keyedApp("legacy-app", "none");
		const ks = await keySet();
		const shapes: Record<string, Record<string, string>> = {
			"jwt-bearer signed by some key": {
				client_assertion_type: JWT_BEARER,
				client_assertion: await ks.sign("legacy-app"),
			},
			"unknown assertion type": {
				client_assertion_type: "urn:example:other",
				client_assertion: "x",
			},
			"assertion type alone": { client_assertion_type: JWT_BEARER },
			"Bitcoin assertion by its own key": h.assertionFields("legacy-app", key),
		};
		const results: Record<string, [boolean, string | undefined]> = {};
		for (const [name, fields] of Object.entries(shapes)) {
			const r = await h.post({
				...h.codeFields(await h.code("legacy-app")),
				client_id: "legacy-app",
				...fields,
			});
			results[name] = [r.ok, r.error];
		}
		expect(results).toEqual({
			"jwt-bearer signed by some key": [false, "invalid_client"],
			"unknown assertion type": [false, "invalid_client"],
			"assertion type alone": [false, "invalid_client"],
			"Bitcoin assertion by its own key": [false, "invalid_client"],
		});
	});

	test("transition: an owned 'none' app still needs X-Auth-Token", async () => {
		const h = await boot("transition");
		await h.keyedApp("legacy-app", "none");
		const r = await h.post({
			...h.codeFields(await h.code("legacy-app")),
			client_id: "legacy-app",
		});
		expect([r.ok, r.description]).toEqual([
			false,
			"Missing X-Auth-Token header for client authentication",
		]);
	});

	test("transition: with no client_id, an assertion naming an owned 'none' app is refused", async () => {
		const h = await boot("transition");
		const key = await h.keyedApp("legacy-app", "none");
		const ks = await keySet();
		const viaJwt = await h.post({
			...h.codeFields(await h.code("legacy-app")),
			client_assertion_type: JWT_BEARER,
			client_assertion: await ks.sign("legacy-app"),
		});
		const viaBitcoin = await h.post({
			...h.codeFields(await h.code("legacy-app")),
			...h.assertionFields("legacy-app", key),
		});
		expect([viaJwt.ok, viaJwt.error, viaBitcoin.ok, viaBitcoin.error]).toEqual([
			false,
			"invalid_client",
			false,
			"invalid_client",
		]);
	});

	test("final: without the hook, an owned 'none' app gets tokens with PKCE alone", async () => {
		const h = await boot("final");
		await h.keyedApp("legacy-app", "none");
		const r = await h.post({
			...h.codeFields(await h.code("legacy-app")),
			client_id: "legacy-app",
		});
		// This is Better Auth working as designed for a public client. It is why
		// every Bitcoin-signed row is moved to the assertion method before the hook goes.
		expect(r.ok).toBe(true);
	});
});
