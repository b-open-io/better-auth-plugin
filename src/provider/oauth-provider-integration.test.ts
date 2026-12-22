import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { oauthProvider } from "@better-auth/oauth-provider";
import { PrivateKey } from "@bsv/sdk";
import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { createAuthMiddleware } from "better-auth/api";
import { getAuthToken } from "bitcoin-auth";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { type SigmaProviderOptions, sigmaProvider } from "./index.js";

// The token endpoint of the real, unmodified @better-auth/oauth-provider with
// sigmaProvider in front, over Better Auth's own memory adapter. Nothing in
// the token path is stubbed.

const ORIGIN = "http://localhost:3000";
const CALLBACK = "http://localhost:3000/cb";
const VERIFIER = "P".repeat(64);
const CHALLENGE = createHash("sha256").update(VERIFIER).digest("base64url");
const JSON_ACCEPT = { accept: "application/json" };
const TOKEN = "/oauth2/token";
const FORM = { "content-type": "application/x-www-form-urlencoded" };

type Row = Record<string, unknown>;

interface BootOptions {
	/** An application-level before hook that runs first (like sigma-auth's), correcting a resource spelling. */
	rewriteResource?: { from: string; to: string };
	/** Services the provider knows, with no per-client link required. */
	resources?: string[];
	/** Official grants left to Better Auth by the plugin option. */
	additionalGrantTypes?: readonly "client_credentials"[];
}

async function boot(option: "on" | "off", extra: BootOptions = {}) {
	const publicIds = new Set<string>();
	const betterAuthIds = new Set<string>();
	const resolver: SigmaProviderOptions["resolveOAuthClientAuthentication"] =
		async (clientId) =>
			publicIds.has(clientId)
				? "standard-public"
				: betterAuthIds.has(clientId)
					? "better-auth-client"
					: "sigma-signed";
	const db: Record<string, Row[]> = {};
	for (const model of [
		"user",
		"session",
		"account",
		"verification",
		"oauthClient",
		"oauthAccessToken",
		"oauthRefreshToken",
		"oauthConsent",
		"oauthResource",
		"oauthClientResource",
	]) {
		db[model] = [];
	}
	const auth = betterAuth({
		baseURL: ORIGIN,
		secret: "plugin-integration-secret-0123456789abcdef",
		database: memoryAdapter(db),
		emailAndPassword: { enabled: true },
		trustedOrigins: [ORIGIN],
		...(extra.rewriteResource && {
			hooks: {
				before: createAuthMiddleware(async (ctx) => {
					const body = ctx.body as Record<string, unknown> | undefined;
					const rewrite = extra.rewriteResource;
					if (
						ctx.path === TOKEN &&
						rewrite &&
						body?.resource === rewrite.from
					) {
						return {
							context: { body: { ...body, resource: rewrite.to } },
						} as never;
					}
				}),
			},
		}),
		plugins: [
			oauthProvider({
				loginPage: "/login",
				consentPage: "/consent",
				disableJwtPlugin: true,
				allowDynamicClientRegistration: true,
				allowUnauthenticatedClientRegistration: true,
				scopes: ["openid", "profile", "offline_access"],
				...((extra.rewriteResource || extra.resources) && {
					resources: [
						...new Set([
							...(extra.resources ?? []),
							...(extra.rewriteResource ? [extra.rewriteResource.to] : []),
						]),
					].map((identifier) => ({ identifier })),
					enforcePerClientResources: false,
				}),
			}),
			sigmaProvider({
				...(option === "on" && {
					resolveOAuthClientAuthentication: resolver,
				}),
				...(extra.additionalGrantTypes && {
					additionalGrantTypes: extra.additionalGrantTypes,
				}),
			}),
		],
	});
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

	async function register(
		method: string,
		grantTypes: string[] = ["authorization_code", "refresh_token"],
	) {
		const response = await call("/oauth2/register", {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({
				client_name: `fixture-${method}`,
				application_type: "native",
				redirect_uris: [CALLBACK],
				token_endpoint_auth_method: method,
				grant_types: grantTypes,
				response_types: ["code"],
				scope: "openid profile offline_access",
			}),
		});
		const reg = (await response.json()) as {
			client_id: string;
			client_secret?: string;
		};
		return reg;
	}
	async function authorizationCode(
		clientId: string,
		resource?: string | string[],
	): Promise<string> {
		const query = new URLSearchParams({
			client_id: clientId,
			code_challenge: CHALLENGE,
			code_challenge_method: "S256",
			redirect_uri: CALLBACK,
			response_type: "code",
			scope: "openid profile offline_access",
			state: "s",
		});
		for (const value of [resource ?? []].flat())
			query.append("resource", value);
		const first = await call(`/oauth2/authorize?${query}`, {
			headers: { ...JSON_ACCEPT, cookie },
		});
		let url = first.headers.get("location");
		if (!url) url = ((await first.json()) as { url: string }).url;
		let code = new URL(url, ORIGIN).searchParams.get("code");
		if (!code) {
			const consent = await call("/oauth2/consent", {
				method: "POST",
				headers: { ...JSON_ACCEPT, "content-type": "application/json", cookie },
				body: JSON.stringify({
					accept: true,
					oauth_query: new URL(url, ORIGIN).searchParams.toString(),
				}),
			});
			code = new URL(
				((await consent.json()) as { url: string }).url,
			).searchParams.get("code");
		}
		if (!code) throw new Error(`no authorization code for ${clientId}`);
		return code;
	}
	async function post(body: string, headers: Record<string, string>) {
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
	const sign = (key: PrivateKey, body: string) => ({
		"x-auth-token": getAuthToken({
			body,
			privateKeyWif: key.toWif(),
			requestPath: `/api/auth${TOKEN}`,
			scheme: "brc77",
		} as never),
	});
	const basic = (id: string, secret: string) => ({
		authorization: `Basic ${btoa(`${encodeURIComponent(id)}:${encodeURIComponent(secret)}`)}`,
	});
	const codeForm = (id: string, code: string) => ({
		client_id: id,
		redirect_uri: CALLBACK,
		grant_type: "authorization_code",
		code,
		code_verifier: VERIFIER,
	});
	const refreshForm = (id: string, token: string) => ({
		client_id: id,
		grant_type: "refresh_token",
		refresh_token: token,
	});
	const enc = (fields: Record<string, string>) =>
		new URLSearchParams(fields).toString();

	/** A keyed, owned app, as every production signed app is. */
	async function keyedApp(clientId: string, method: string, secret?: string) {
		const key = PrivateKey.fromRandom();
		if (secret === undefined) {
			await context.adapter.create({
				model: "oauthClient",
				data: {
					clientId,
					name: clientId,
					redirectUris: [CALLBACK],
					scopes: ["openid", "profile", "offline_access"],
					tokenEndpointAuthMethod: method,
					grantTypes: ["authorization_code", "refresh_token"],
					responseTypes: ["code"],
					accountPubkey: key.toPublicKey().toString(),
					ownerBapId: "bap-owner",
					createdAt: new Date(),
					updatedAt: new Date(),
				},
			});
		}
		return key;
	}
	/** Registration refuses client_credentials unauthenticated; set it on the stored row. */
	async function allowGrant(clientId: string, grant: string) {
		await context.adapter.update({
			model: "oauthClient",
			where: [{ field: "clientId", value: clientId }],
			update: {
				grantTypes: ["authorization_code", "refresh_token", grant],
				clientCredentialsScopes: ["profile"],
			},
		});
	}
	async function keyExistingApp(clientId: string) {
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
	}
	/** An app that proves itself with its own key set (private_key_jwt), as a URL-identified app like ChatGPT does. */
	async function keySetApp(clientId: string) {
		const { publicKey, privateKey } = await generateKeyPair("RS256");
		const jwk = { ...(await exportJWK(publicKey)), alg: "RS256", kid: "k1" };
		await context.adapter.create({
			model: "oauthClient",
			data: {
				clientId,
				name: clientId,
				redirectUris: [CALLBACK],
				scopes: ["openid", "profile", "offline_access"],
				tokenEndpointAuthMethod: "private_key_jwt",
				jwks: JSON.stringify({ keys: [jwk] }),
				grantTypes: ["authorization_code", "refresh_token"],
				responseTypes: ["code"],
				createdAt: new Date(),
				updatedAt: new Date(),
			},
		});
		const assertion = (claims: { iss?: string; sub?: string } = {}) =>
			new SignJWT({})
				.setProtectedHeader({ alg: "RS256", kid: "k1" })
				.setIssuer(claims.iss ?? clientId)
				.setSubject(claims.sub ?? clientId)
				.setAudience(`${ORIGIN}/api/auth${TOKEN}`)
				.setIssuedAt()
				.setExpirationTime("2m")
				.setJti(crypto.randomUUID())
				.sign(privateKey);
		return { assertion };
	}
	return {
		keySetApp,
		publicIds,
		betterAuthIds,
		register,
		authorizationCode,
		post,
		sign,
		basic,
		codeForm,
		refreshForm,
		enc,
		keyedApp,
		keyExistingApp,
		allowGrant,
		call,
	};
}

for (const grant of ["authorization_code", "refresh_token"] as const) {
	describe(`real oauth-provider, ${grant}, option on`, () => {
		/** A form that the grant under test will accept for `id` (code or refresh token, from a legitimate exchange). */
		async function victimForm(
			h: Awaited<ReturnType<typeof boot>>,
			id: string,
			key: PrivateKey,
			extra: Record<string, string> = {},
			extraForm: Record<string, string> = {},
		) {
			const code = await h.authorizationCode(id);
			const first = h.codeForm(id, code);
			if (grant === "authorization_code") return first;
			const body = h.enc({ ...first, ...extraForm });
			const exchanged = await h.post(body, { ...h.sign(key, body), ...extra });
			if (!exchanged.refresh)
				throw new Error(
					`control exchange failed for ${id}: ${exchanged.error} ${exchanged.description}`,
				);
			return h.refreshForm(id, exchanged.refresh);
		}
		async function publicForm(h: Awaited<ReturnType<typeof boot>>, id: string) {
			const code = await h.authorizationCode(id);
			const first = h.codeForm(id, code);
			if (grant === "authorization_code") return first;
			const exchanged = await h.post(h.enc(first), {});
			if (!exchanged.refresh)
				throw new Error(
					`public control exchange failed: ${exchanged.error} ${exchanged.description}`,
				);
			return h.refreshForm(id, exchanged.refresh);
		}

		test("a normal public sign-in works", async () => {
			const h = await boot("on");
			const pub = await h.register("none");
			h.publicIds.add(pub.client_id);
			const form = await publicForm(h, pub.client_id);
			expect((await h.post(h.enc(form), {})).ok).toBe(true);
		});

		test("a normal signed sign-in works", async () => {
			const h = await boot("on");
			const key = await h.keyedApp("signed-n", "none");
			const form = await victimForm(h, "signed-n", key);
			expect((await h.post(h.enc(form), h.sign(key, h.enc(form)))).ok).toBe(
				true,
			);
		});

		test("public id in the body and a signed app's Basic header with its correct secret: refused, no tokens", async () => {
			const h = await boot("on");
			const pub = await h.register("none");
			h.publicIds.add(pub.client_id);
			const secretApp = await h.register("client_secret_basic");
			const key = await h.keyExistingApp(secretApp.client_id);
			const basic = h.basic(
				secretApp.client_id,
				secretApp.client_secret as string,
			);
			const form = await victimForm(h, secretApp.client_id, key, basic);
			// The legitimate grant (signed, Basic) must itself work.
			const attack = { ...form, client_id: pub.client_id };
			const result = await h.post(h.enc(attack), basic);
			expect(result.ok).toBe(false);
			expect(result.status).toBeGreaterThanOrEqual(400);
			expect(result.description ?? "").toMatch(
				/X-Auth-Token|Missing|different client/i,
			);
		});

		test("public id in the body with a signed app's client_secret in the form: refused", async () => {
			const h = await boot("on");
			const pub = await h.register("none");
			h.publicIds.add(pub.client_id);
			const post = await h.register("client_secret_post");
			const key = await h.keyExistingApp(post.client_id);
			const form = await victimForm(
				h,
				post.client_id,
				key,
				{},
				{ client_secret: post.client_secret as string },
			);
			const attack = {
				...form,
				client_id: pub.client_id,
				client_secret: post.client_secret as string,
			};
			expect((await h.post(h.enc(attack), {})).ok).toBe(false);
		});

		test("two client ids in the raw form (public then signed): refused", async () => {
			const h = await boot("on");
			const pub = await h.register("none");
			h.publicIds.add(pub.client_id);
			const key = await h.keyedApp("signed-n", "none");
			const form = await victimForm(h, "signed-n", key);
			const body = `client_id=${pub.client_id}&${h.enc(form)}`;
			expect((await h.post(body, {})).ok).toBe(false);
		});
	});

	describe(`real oauth-provider, ${grant}, option unset (as 0.0.102)`, () => {
		test("a public client still needs a signature, a signed app still works", async () => {
			const h = await boot("off");
			const pub = await h.register("none");
			h.publicIds.add(pub.client_id);
			const code = await h.authorizationCode(pub.client_id);
			const publicBody = h.enc(h.codeForm(pub.client_id, code));
			const refused = await h.post(publicBody, {});
			expect(refused.ok).toBe(false);
			expect(refused.description ?? "").toMatch(/X-Auth-Token/);

			const key = await h.keyedApp("signed-n", "none");
			const signedCode = await h.authorizationCode("signed-n");
			const first = h.codeForm("signed-n", signedCode);
			const exchanged = await h.post(h.enc(first), h.sign(key, h.enc(first)));
			expect(exchanged.ok).toBe(true);
			if (grant === "refresh_token") {
				const refresh = h.refreshForm("signed-n", exchanged.refresh as string);
				expect(
					(await h.post(h.enc(refresh), h.sign(key, h.enc(refresh)))).ok,
				).toBe(true);
				const attack = { ...refresh, client_id: pub.client_id };
				const result = await h.post(h.enc(attack), {});
				expect(result.ok).toBe(false);
			}
		});
	});
}

for (const grant of ["authorization_code", "refresh_token"] as const) {
	describe(`real oauth-provider, ${grant}: the Basic header must name the signed app`, () => {
		async function setup() {
			const h = await boot("off");
			// App S: keyed and owned, and it also holds a client secret.
			const s = await h.register("client_secret_basic");
			const sKey = await h.keyExistingApp(s.client_id);
			const sBasic = h.basic(s.client_id, s.client_secret as string);
			// The caller's own signed app A.
			const aKey = await h.keyedApp("attacker-app", "none");
			async function victimForm() {
				const code = await h.authorizationCode(s.client_id);
				const first = h.codeForm(s.client_id, code);
				if (grant === "authorization_code") return first;
				const body = h.enc(first);
				const exchanged = await h.post(body, {
					...h.sign(sKey, body),
					...sBasic,
				});
				if (!exchanged.refresh)
					throw new Error(
						`control failed: ${exchanged.error} ${exchanged.description}`,
					);
				return h.refreshForm(s.client_id, exchanged.refresh);
			}
			return { h, aKey, sKey, sBasic, victimForm };
		}

		test("the app's own signature with its own Basic header still works", async () => {
			const { h, sKey, sBasic, victimForm } = await setup();
			const form = await victimForm();
			expect(
				(await h.post(h.enc(form), { ...h.sign(sKey, h.enc(form)), ...sBasic }))
					.ok,
			).toBe(true);
		});

		test("a valid signature for app A with app S's Basic header and secret is refused", async () => {
			const { h, aKey, sBasic, victimForm } = await setup();
			const form = { ...(await victimForm()), client_id: "attacker-app" };
			const result = await h.post(h.enc(form), {
				...h.sign(aKey, h.enc(form)),
				...sBasic,
			});
			expect(result.ok).toBe(false);
			expect(result.description ?? "").toMatch(/different client/);
		});

		test("a Basic header that cannot be decoded is refused", async () => {
			const { h, aKey, victimForm } = await setup();
			const form = { ...(await victimForm()), client_id: "attacker-app" };
			const result = await h.post(h.enc(form), {
				...h.sign(aKey, h.enc(form)),
				authorization: "Basic !!!not-base64",
			});
			expect(result.ok).toBe(false);
		});
	});

	describe(`real oauth-provider, ${grant}: an earlier hook's corrected resource survives the signature check`, () => {
		const STORED = "https://svc.example";
		const SPELLED = "https://svc.example/";
		test("a signed app naming the service with a trailing slash is served", async () => {
			const h = await boot("off", {
				rewriteResource: { from: SPELLED, to: STORED },
			});
			const key = await h.keyedApp("signed-n", "none");
			const code = await h.authorizationCode("signed-n", STORED);
			const outcome = (r: Awaited<ReturnType<typeof h.post>>) => ({
				ok: r.ok,
				error: r.error,
				description: r.description,
			});
			if (grant === "authorization_code") {
				const form = { ...h.codeForm("signed-n", code), resource: SPELLED };
				expect(
					outcome(await h.post(h.enc(form), h.sign(key, h.enc(form)))),
				).toEqual({ ok: true, error: undefined, description: undefined });
				return;
			}
			const plain = h.codeForm("signed-n", code);
			const exchanged = await h.post(h.enc(plain), h.sign(key, h.enc(plain)));
			expect(exchanged.ok).toBe(true);
			const refresh = {
				...h.refreshForm("signed-n", exchanged.refresh as string),
				resource: SPELLED,
			};
			expect(
				outcome(await h.post(h.enc(refresh), h.sign(key, h.enc(refresh)))),
			).toEqual({ ok: true, error: undefined, description: undefined });
		});
	});
}

const SERVICE_A = "https://a.example";
const SERVICE_B = "https://b.example";

for (const grant of ["authorization_code", "refresh_token"] as const) {
	describe(`real oauth-provider, ${grant}: the signature covers what was sent`, () => {
		async function signedApp() {
			const h = await boot("off", { resources: [SERVICE_A, SERVICE_B] });
			const key = await h.keyedApp("signed-n", "none");
			const code = await h.authorizationCode("signed-n", [
				SERVICE_A,
				SERVICE_B,
			]);
			return { h, key, code };
		}
		/** The form for the grant under test, plus a way to send raw text. */
		async function form(
			h: Awaited<ReturnType<typeof boot>>,
			key: PrivateKey,
			code: string,
			extra: [string, string][] = [],
		) {
			const base = h.codeForm("signed-n", code);
			if (grant === "authorization_code") {
				return new URLSearchParams([...Object.entries(base), ...extra]);
			}
			const first = h.enc(base);
			const exchanged = await h.post(first, h.sign(key, first));
			if (!exchanged.refresh) throw new Error("control exchange failed");
			return new URLSearchParams([
				...Object.entries(h.refreshForm("signed-n", exchanged.refresh)),
				...extra,
			]);
		}

		test("two services in one request, signed as sent, are served", async () => {
			const { h, key, code } = await signedApp();
			const text = (
				await form(h, key, code, [
					["resource", SERVICE_A],
					["resource", SERVICE_B],
				])
			).toString();
			const result = await h.post(text, h.sign(key, text));
			expect({ ok: result.ok, description: result.description }).toEqual({
				ok: true,
				description: undefined,
			});
		});

		test("a one-service request signed the way the SDK signs it still verifies", async () => {
			const { h, key, code } = await signedApp();
			const text = (
				await form(h, key, code, [["resource", SERVICE_A]])
			).toString();
			expect((await h.post(text, h.sign(key, text))).ok).toBe(true);
		});

		test("fields in another order than they were signed are refused, as before", async () => {
			const { h, key, code } = await signedApp();
			const params = await form(h, key, code, [["resource", SERVICE_A]]);
			const signedText = params.toString();
			const sent = new URLSearchParams([...params].reverse()).toString();
			expect(sent).not.toBe(signedText);
			expect((await h.post(sent, h.sign(key, signedText))).ok).toBe(false);
		});

		test("a service added after signing is refused", async () => {
			const { h, key, code } = await signedApp();
			const signedText = (
				await form(h, key, code, [["resource", SERVICE_A]])
			).toString();
			const sent = `${signedText}&resource=${encodeURIComponent(SERVICE_B)}`;
			const result = await h.post(sent, h.sign(key, signedText));
			expect(result.ok).toBe(false);
			expect(result.description ?? "").toMatch(/signature/i);
		});

		test("a service removed after signing is refused", async () => {
			const { h, key, code } = await signedApp();
			const params = await form(h, key, code, [
				["resource", SERVICE_A],
				["resource", SERVICE_B],
			]);
			const signedText = params.toString();
			const sent = new URLSearchParams(
				[...params].filter(([, value]) => value !== SERVICE_B),
			).toString();
			expect((await h.post(sent, h.sign(key, signedText))).ok).toBe(false);
		});

		test("an extra repeated field added to a signed request is refused", async () => {
			const { h, key, code } = await signedApp();
			const signedText = (
				await form(h, key, code, [["resource", SERVICE_A]])
			).toString();
			// Each of these repeats a field the signed text already carries, or adds one.
			for (const extra of [
				`resource=${encodeURIComponent(SERVICE_A)}`,
				`grant_type=${grant}`,
				"scope=openid",
				"redirect_uri=https%3A%2F%2Fevil.example%2Fcb",
			]) {
				const sent = `${signedText}&${extra}`;
				expect({
					extra,
					ok: (await h.post(sent, h.sign(key, signedText))).ok,
				}).toEqual({
					extra,
					ok: false,
				});
			}
		});

		test("a repeated client_id the signature did not cover is refused", async () => {
			const { h, key, code } = await signedApp();
			const signedText = (await form(h, key, code)).toString();
			const sent = `${signedText}&client_id=another`;
			expect((await h.post(sent, h.sign(key, signedText))).ok).toBe(false);
		});
	});
}

for (const grant of ["authorization_code", "refresh_token"] as const) {
	describe(`real oauth-provider, ${grant}: "better-auth-client" mode`, () => {
		/** An app with a secret and no Bitcoin key or owner. */
		async function secretApp(
			method: "client_secret_basic" | "client_secret_post",
		) {
			const h = await boot("on");
			const app = await h.register(method);
			const secret = app.client_secret as string;
			const credentials = (
				id: string,
			): { headers: Record<string, string>; form: Record<string, string> } =>
				method === "client_secret_basic"
					? { headers: h.basic(id, secret), form: {} }
					: { headers: {}, form: { client_secret: secret } };
			async function form(id: string) {
				const code = await h.authorizationCode(id);
				const first = h.codeForm(id, code);
				if (grant === "authorization_code") return first;
				const c = credentials(id);
				const exchanged = await h.post(
					h.enc({ ...first, ...c.form }),
					c.headers,
				);
				if (!exchanged.refresh)
					throw new Error(
						`control failed: ${exchanged.error} ${exchanged.description}`,
					);
				return h.refreshForm(id, exchanged.refresh);
			}
			return { h, app, secret, credentials, form };
		}

		for (const method of [
			"client_secret_basic",
			"client_secret_post",
		] as const) {
			test(`${method}: refused until the server says so, then Better Auth authenticates it`, async () => {
				const { h, app, credentials, form } = await secretApp(method);
				const c = credentials(app.client_id);
				// No mode: the Bitcoin signature is still required, and this app has no key.
				const first = h.codeForm(
					app.client_id,
					await h.authorizationCode(app.client_id),
				);
				const before = await h.post(h.enc({ ...first, ...c.form }), c.headers);
				expect(before.ok).toBe(false);
				h.betterAuthIds.add(app.client_id);
				const live = await form(app.client_id);
				const after = await h.post(h.enc({ ...live, ...c.form }), c.headers);
				expect({ ok: after.ok, d: after.description }).toEqual({
					ok: true,
					d: undefined,
				});
			});
		}

		test("a wrong secret is still refused by Better Auth", async () => {
			const { h, app, form } = await secretApp("client_secret_basic");
			h.betterAuthIds.add(app.client_id);
			const sent = await form(app.client_id);
			const result = await h.post(
				h.enc(sent),
				h.basic(app.client_id, "not-the-secret"),
			);
			expect(result.ok).toBe(false);
		});

		test("an app with a Bitcoin key can never use it", async () => {
			const { h, app, credentials, form } = await secretApp(
				"client_secret_basic",
			);
			await h.keyExistingApp(app.client_id);
			h.betterAuthIds.add(app.client_id);
			const sent = await form(app.client_id).catch(() => undefined);
			// Its code exchange needs a signature, so the control step may itself refuse.
			if (sent) {
				const c = credentials(app.client_id);
				expect((await h.post(h.enc(sent), c.headers)).ok).toBe(false);
			}
		});

		test("another client named in the Basic header, the form or an assertion is refused", async () => {
			const { h, app, credentials, form } = await secretApp(
				"client_secret_basic",
			);
			h.betterAuthIds.add(app.client_id);
			const other = await h.register("client_secret_basic");
			const sent = await form(app.client_id);
			const c = credentials(app.client_id);
			const body = h.enc(sent);
			const header = await h.post(
				body,
				h.basic(other.client_id, other.client_secret as string),
			);
			expect(header.ok).toBe(false);
			const twice = await h.post(
				`client_id=${other.client_id}&${body}`,
				c.headers,
			);
			expect(twice.ok).toBe(false);
			const jwt = (claims: object) =>
				`${Buffer.from("{}").toString("base64url")}.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.x`;
			const assertion = await h.post(
				`${body}&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&client_assertion=${jwt({ iss: other.client_id, sub: other.client_id })}`,
				c.headers,
			);
			expect(assertion.ok).toBe(false);
		});
	});
}

const ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/** The form with its client_id taken out: the client is named only by its credentials. */
function withoutClientId(form: Record<string, string>): Record<string, string> {
	const { client_id: _named, ...rest } = form;
	return rest;
}

for (const grant of ["authorization_code", "refresh_token"] as const) {
	describe(`real oauth-provider, ${grant}: the client named only by its credentials (RFC 6749 2.3.1, RFC 7523 3)`, () => {
		async function liveForm(
			h: Awaited<ReturnType<typeof boot>>,
			id: string,
			credentials: () => Promise<{
				headers: Record<string, string>;
				form: Record<string, string>;
			}>,
		) {
			const first = h.codeForm(id, await h.authorizationCode(id));
			if (grant === "authorization_code") return first;
			const c = await credentials();
			const exchanged = await h.post(h.enc({ ...first, ...c.form }), c.headers);
			if (!exchanged.refresh)
				throw new Error(
					`control failed: ${exchanged.error} ${exchanged.description}`,
				);
			return h.refreshForm(id, exchanged.refresh);
		}

		test("client_secret_basic with no client_id in the body is authenticated by Better Auth", async () => {
			const h = await boot("on");
			const app = await h.register("client_secret_basic");
			h.betterAuthIds.add(app.client_id);
			const headers = h.basic(app.client_id, app.client_secret as string);
			const form = await liveForm(h, app.client_id, async () => ({
				headers,
				form: {},
			}));
			const result = await h.post(h.enc(withoutClientId(form)), headers);
			expect({ ok: result.ok, d: result.description }).toEqual({
				ok: true,
				d: undefined,
			});
		});

		test("private_key_jwt with the client named only in the assertion is authenticated by Better Auth", async () => {
			const h = await boot("on");
			const id = "https://client.example/oauth/client.json";
			const app = await h.keySetApp(id);
			h.betterAuthIds.add(id);
			const credentials = async () => ({
				headers: {},
				form: {
					client_assertion_type: ASSERTION_TYPE,
					client_assertion: await app.assertion(),
				},
			});
			const form = await liveForm(h, id, credentials);
			const result = await h.post(
				h.enc({ ...withoutClientId(form), ...(await credentials()).form }),
				{},
			);
			expect({ ok: result.ok, d: result.description }).toEqual({
				ok: true,
				d: undefined,
			});
		});

		test("a wrong secret or a forged assertion is still refused", async () => {
			const h = await boot("on");
			const app = await h.register("client_secret_basic");
			h.betterAuthIds.add(app.client_id);
			const good = h.basic(app.client_id, app.client_secret as string);
			const form = await liveForm(h, app.client_id, async () => ({
				headers: good,
				form: {},
			}));
			const wrong = await h.post(
				h.enc(withoutClientId(form)),
				h.basic(app.client_id, "not-the-secret"),
			);
			expect([wrong.ok, wrong.status, wrong.error]).toEqual([
				false,
				401,
				"invalid_client",
			]);
			const id = "https://keys.example/client.json";
			const keyed = await h.keySetApp(id);
			h.betterAuthIds.add(id);
			const kform = await liveForm(h, id, async () => ({
				headers: {},
				form: {
					client_assertion_type: ASSERTION_TYPE,
					client_assertion: await keyed.assertion(),
				},
			}));
			const other = await h.keySetApp("https://other.example/client.json");
			const forged = await h.post(
				h.enc({
					...withoutClientId(kform),
					client_assertion_type: ASSERTION_TYPE,
					client_assertion: await other.assertion({ iss: id, sub: id }),
				}),
				{},
			);
			expect([forged.ok, forged.status, forged.error]).toEqual([
				false,
				401,
				"invalid_client",
			]);
		});

		test("credentials naming two different clients are refused", async () => {
			const h = await boot("on");
			const id = "https://keys.example/client.json";
			const keyed = await h.keySetApp(id);
			h.betterAuthIds.add(id);
			const other = await h.register("client_secret_basic");
			h.betterAuthIds.add(other.client_id);
			const form = await liveForm(h, id, async () => ({
				headers: {},
				form: {
					client_assertion_type: ASSERTION_TYPE,
					client_assertion: await keyed.assertion(),
				},
			}));
			const mixed = await h.post(
				h.enc({
					...withoutClientId(form),
					client_assertion_type: ASSERTION_TYPE,
					client_assertion: await keyed.assertion(),
				}),
				h.basic(other.client_id, other.client_secret as string),
			);
			// A Basic header and an assertion together name no single client.
			expect([mixed.ok, mixed.status, mixed.description]).toEqual([
				false,
				400,
				"Missing client_id in request body",
			]);
			const split = await h.post(
				h.enc({
					...withoutClientId(form),
					client_assertion_type: ASSERTION_TYPE,
					client_assertion: await keyed.assertion({ sub: other.client_id }),
				}),
				{},
			);
			// iss and sub disagree: neither client is judged, nothing proceeds.
			expect([split.ok, split.status, split.description]).toEqual([
				false,
				400,
				"Missing client_id in request body",
			]);
		});

		test("a Bitcoin-signed app, a public app, or no server policy still needs client_id in the body", async () => {
			for (const option of ["on", "off"] as const) {
				const h = await boot(option);
				const app = await h.register("client_secret_basic");
				// Not classified "better-auth-client": the Bitcoin signature path, which reads the signed body.
				const headers = h.basic(app.client_id, app.client_secret as string);
				// The hook decides before Better Auth reads the code or refresh token.
				const form =
					grant === "authorization_code"
						? h.codeForm(
								app.client_id,
								await h.authorizationCode(app.client_id),
							)
						: h.refreshForm(app.client_id, "a-refresh-token");
				const result = await h.post(h.enc(withoutClientId(form)), headers);
				expect([option, result.status, result.description]).toEqual([
					option,
					400,
					"Missing client_id in request body",
				]);
			}
			const h = await boot("on");
			const pub = await h.register("none");
			h.publicIds.add(pub.client_id);
			const form =
				grant === "authorization_code"
					? h.codeForm(pub.client_id, await h.authorizationCode(pub.client_id))
					: h.refreshForm(pub.client_id, "a-refresh-token");
			const result = await h.post(h.enc(withoutClientId(form)), {});
			expect([result.status, result.description]).toEqual([
				400,
				"Missing client_id in request body",
			]);
		});
	});
}

describe("real oauth-provider: token requests and grant types", () => {
	test("a request with no body is a 400, not a crash", async () => {
		const h = await boot("on");
		const statuses: Record<string, number> = {};
		for (const [name, body, headers] of [
			["empty form", "", FORM],
			["empty json object", "{}", { "content-type": "application/json" }],
			["json null", "null", { "content-type": "application/json" }],
		] as const) {
			statuses[name] = (await h.post(body, { ...headers })).status;
		}
		// No content type and no body at all: the case that used to be a 500.
		statuses["no content type"] = (
			await h.call(TOKEN, { method: "POST" })
		).status;
		expect(statuses).toEqual({
			"no content type": 400,
			"empty form": 400,
			// Better Auth's token endpoint takes forms only and refuses these itself.
			"empty json object": 415,
			"json null": 415,
		});
	});

	test("other grants are refused by default", async () => {
		const h = await boot("on");
		const app = await h.register("client_secret_basic");
		await h.allowGrant(app.client_id, "client_credentials");
		h.betterAuthIds.add(app.client_id);
		const result = await h.post(
			h.enc({ grant_type: "client_credentials", client_id: app.client_id }),
			h.basic(app.client_id, app.client_secret as string),
		);
		expect(result.ok).toBe(false);
		expect(result.error).toBe("unsupported_grant_type");
	});

	test("a named official grant is left to Better Auth for an app it may authenticate", async () => {
		const h = await boot("on", {
			additionalGrantTypes: ["client_credentials"],
		});
		const app = await h.register("client_secret_basic");
		await h.allowGrant(app.client_id, "client_credentials");
		const request = () =>
			h.post(
				h.enc({ grant_type: "client_credentials", client_id: app.client_id }),
				h.basic(app.client_id, app.client_secret as string),
			);
		// Not classified: still needs a Bitcoin signature.
		expect((await request()).ok).toBe(false);
		h.betterAuthIds.add(app.client_id);
		const served = await request();
		expect({ ok: served.ok, e: served.error, d: served.description }).toEqual({
			ok: true,
			e: undefined,
			d: undefined,
		});
		// A grant that was not named stays refused.
		const other = await h.post(
			h.enc({ grant_type: "password", client_id: app.client_id }),
			h.basic(app.client_id, app.client_secret as string),
		);
		expect(other.error).toBe("unsupported_grant_type");
	});
});
