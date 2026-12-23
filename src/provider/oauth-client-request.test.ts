import { describe, expect, test } from "bun:test";
import { type SigmaProviderOptions, sigmaProvider } from "./index.js";
import { requestNamesOnlyThisClient } from "./oauth-client-authentication.js";

const standard = async () => "standard-public" as const;
const publicRow = { clientId: "pub", tokenEndpointAuthMethod: "none" };
const signedRow = {
	clientId: "signed",
	tokenEndpointAuthMethod: "none",
	accountPubkey: "k",
	ownerBapId: "o",
};
const rows: Record<string, Record<string, unknown>> = {
	pub: publicRow,
	signed: signedRow,
};

interface Shape {
	body: Record<string, unknown>;
	headers?: Record<string, string>;
	query?: Record<string, unknown>;
	raw?: string; // urlencoded text for a real Request
	url?: string;
}

async function invoke(
	grant: string,
	shape: Shape,
	options: SigmaProviderOptions,
) {
	const hook = sigmaProvider(options).hooks?.before?.[0];
	if (!hook) throw new Error("Expected Sigma token hook");
	const headers = new Headers(shape.headers ?? {});
	const request =
		shape.raw === undefined
			? undefined
			: new Request(shape.url ?? "https://auth.example/api/auth/oauth2/token", {
					method: "POST",
					headers: new Headers({
						"content-type": "application/x-www-form-urlencoded",
						...(shape.headers ?? {}),
					}),
					body: shape.raw,
				});
	try {
		const result = await hook.handler({
			path: "/oauth2/token",
			body: { grant_type: grant, code: "c", refresh_token: "r", ...shape.body },
			headers,
			query: shape.query,
			request,
			context: {
				adapter: {
					findMany: async (q: { where: { value: string }[] }) => {
						const row = rows[q.where[0]?.value as string];
						return row ? [row] : [];
					},
				},
			},
		} as unknown as Parameters<typeof hook.handler>[0]);
		return { passed: result === undefined };
	} catch (error) {
		return { passed: false, error };
	}
}

const on = { resolveOAuthClientAuthentication: standard };
const basic = `Basic ${btoa("signed:secret")}`;
const base = "grant_type=authorization_code&code=c&refresh_token=r";

for (const grant of ["authorization_code", "refresh_token"]) {
	describe(`${grant}: a public id in the body and a signed app's id elsewhere`, () => {
		test("the plain public request is let through", async () => {
			expect(
				(await invoke(grant, { body: { client_id: "pub" } }, on)).passed,
			).toBe(true);
			expect(
				(
					await invoke(
						grant,
						{ body: { client_id: "pub" }, raw: `${base}&client_id=pub` },
						on,
					)
				).passed,
			).toBe(true);
		});
		const attacks: Record<string, Shape> = {
			"Basic header for the signed app": {
				body: { client_id: "pub" },
				headers: { authorization: basic },
			},
			"Basic header, real request": {
				body: { client_id: "pub" },
				headers: { authorization: basic },
				raw: `${base}&client_id=pub`,
			},
			"Bearer header": {
				body: { client_id: "pub" },
				headers: { authorization: "Bearer x" },
			},
			"client_secret in body": {
				body: { client_id: "pub", client_secret: "s" },
			},
			"client_secret in the raw form": {
				body: { client_id: "pub" },
				raw: `${base}&client_id=pub&client_secret=s`,
			},
			"empty client_secret still counts": {
				body: { client_id: "pub", client_secret: "" },
			},
			"duplicate client_id in the raw form": {
				body: { client_id: "pub" },
				raw: `${base}&client_id=signed&client_id=pub`,
			},
			"raw form names the signed app, parsed body the public one": {
				body: { client_id: "pub" },
				raw: `${base}&client_id=signed`,
			},
			"client_id in the query": {
				body: { client_id: "pub" },
				query: { client_id: "signed" },
			},
			"client_id in the request URL": {
				body: { client_id: "pub" },
				raw: `${base}&client_id=pub`,
				url: "https://auth.example/api/auth/oauth2/token?client_id=signed",
			},
			"client_secret in the query": {
				body: { client_id: "pub" },
				query: { client_secret: "s" },
			},
			"array client_id": { body: { client_id: ["pub", "signed"] } },
			"signed id in the body": { body: { client_id: "signed" } },
		};
		for (const [name, shape] of Object.entries(attacks)) {
			test(`${name}: the signature is still required`, async () => {
				const result = await invoke(grant, shape, on);
				expect(result.passed).toBe(false);
			});
		}
		// A client assertion is Better Auth's to check: it names its own client and
		// is refused for any client not registered for that assertion method
		// (bitcoin-client-authentication.test.ts proves this on the real provider).
		for (const [name, body] of Object.entries({
			"client_assertion in body": {
				client_id: "pub",
				client_assertion: "jwt",
				client_assertion_type: "t",
			},
			"client_assertion_type alone": {
				client_id: "pub",
				client_assertion_type: "t",
			},
		})) {
			test(`${name}: left to Better Auth`, async () => {
				expect((await invoke(grant, { body }, on)).passed).toBe(true);
				expect((await invoke(grant, { body }, {})).passed).toBe(true);
			});
		}
		test("with the option unset the same shapes behave as before (all refused for a missing signature)", async () => {
			for (const shape of Object.values(attacks)) {
				expect((await invoke(grant, shape, {})).passed).toBe(false);
			}
		});
	});
}

describe("requestNamesOnlyThisClient", () => {
	test("an unreadable request fails closed", async () => {
		const request = new Request("https://a.example/t", {
			method: "POST",
			headers: { "content-type": "application/x-www-form-urlencoded" },
			body: "client_id=pub",
		});
		await request.text();
		expect(
			await requestNamesOnlyThisClient(
				{ body: { client_id: "pub" }, request },
				"pub",
			),
		).toBe(false);
	});
	test("a row that is not the judged client is refused", async () => {
		expect(
			await requestNamesOnlyThisClient({ body: { client_id: "PUB" } }, "pub"),
		).toBe(false);
	});
});
