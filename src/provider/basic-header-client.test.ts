import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { oauthProvider } from "@better-auth/oauth-provider";
import { PrivateKey } from "@bsv/sdk";
import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { getAuthToken } from "bitcoin-auth";
import { sigmaProvider } from "./index.js";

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

async function boot() {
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
		plugins: [
			oauthProvider({
				loginPage: "/login",
				consentPage: "/consent",
				disableJwtPlugin: true,
				allowDynamicClientRegistration: true,
				allowUnauthenticatedClientRegistration: true,
				scopes: ["openid", "profile", "offline_access"],
			}),
			sigmaProvider(),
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

	async function register(method: string) {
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
				scope: "openid profile offline_access",
			}),
		});
		return (await response.json()) as {
			client_id: string;
			client_secret?: string;
		};
	}
	async function authorizationCode(clientId: string): Promise<string> {
		const query = new URLSearchParams({
			client_id: clientId,
			code_challenge: CHALLENGE,
			code_challenge_method: "S256",
			redirect_uri: CALLBACK,
			response_type: "code",
			scope: "openid profile offline_access",
			state: "s",
		});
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
	return {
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
	};
}

for (const grant of ["authorization_code", "refresh_token"] as const) {
	describe(`real oauth-provider, ${grant}: the Basic header must name the signed app`, () => {
		async function setup() {
			const h = await boot();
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
			return { h, s, sKey, aKey, sBasic, victimForm };
		}

		test("the app's own signature with its own Basic header still works", async () => {
			const { h, sKey, sBasic, victimForm } = await setup();
			const form = await victimForm();
			const result = await h.post(h.enc(form), {
				...h.sign(sKey, h.enc(form)),
				...sBasic,
			});
			expect(result.ok).toBe(true);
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

		test("no Authorization header: a signed app works as before", async () => {
			const h = await boot();
			const key = await h.keyedApp("signed-n", "none");
			const code = await h.authorizationCode("signed-n");
			const form = h.codeForm("signed-n", code);
			expect((await h.post(h.enc(form), h.sign(key, h.enc(form)))).ok).toBe(
				true,
			);
		});
	});
}
