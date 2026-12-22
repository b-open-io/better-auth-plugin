import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { PrivateKey } from "@bsv/sdk";
import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { createPayloadCallbackHandler } from "./index.js";

type Row = Record<string, unknown>;
const realFetch = globalThis.fetch;
const wif = PrivateKey.fromRandom().toWif();

function boot(
	account?: Record<string, unknown>,
	users: Row[] = [],
	host: Record<string, unknown> = {},
) {
	const db: Record<string, Row[]> = {
		user: users,
		account: [],
		session: [],
		verification: [],
	};
	const auth = betterAuth({
		baseURL: "https://app.test",
		secret: "s".repeat(40),
		database: memoryAdapter(db),
		account,
	});
	let nextId = 1;
	const payload = {
		find: async ({ where }: { where: Row }) => {
			const email = (where.email as { equals: string }).equals;
			return { docs: (db.user ?? []).filter((u) => u.email === email) };
		},
		findByID: async ({ id }: { id: string | number }) => {
			const doc = (db.user ?? []).find((u) => u.id === id);
			if (!doc) throw new Error("not found");
			return doc as { id: string; emailVerified?: boolean };
		},
		create: async ({ data }: { data: Row }) => {
			const id = `p${nextId++}`;
			if ((db.user ?? []).some((u) => u.email === data.email)) {
				throw new Error("duplicate email");
			}
			db.user?.push({
				id,
				createdAt: new Date(),
				updatedAt: new Date(),
				...data,
			});
			return { id };
		},
		betterAuth: { $context: auth.$context },
	};
	return {
		db,
		handler: createPayloadCallbackHandler({
			configPromise: Promise.resolve({}),
			getPayloadAuth: async () => payload as never,
			accountPrivateKey: wif,
			clientId: "app.test",
			issuerUrl: "https://sigma.test",
			...host,
		}),
	};
}

function mockSigma(userinfo: Row) {
	globalThis.fetch = (async (input: unknown) => {
		const url = String(input);
		if (url.endsWith("/oauth2/token")) {
			return Response.json({
				access_token: "at",
				refresh_token: "rt",
				id_token: "it",
			});
		}
		if (url.endsWith("/oauth2/userinfo")) return Response.json(userinfo);
		throw new Error(`unexpected fetch ${url}`);
	}) as typeof fetch;
}

const request = () =>
	({
		json: async () => ({ code: "c" }),
		headers: new Headers({
			"x-forwarded-host": "app.test",
			"content-type": "application/json",
			origin: "https://app.test",
		}),
		url: "https://app.test/api/sigma/callback",
	}) as never;

const victim: Row = {
	id: "victim-1",
	email: "v@example.com",
	emailVerified: true,
	name: "Victim",
	createdAt: new Date(),
	updatedAt: new Date(),
};

beforeEach(() => {
	globalThis.fetch = realFetch;
});
afterEach(() => {
	globalThis.fetch = realFetch;
});

describe("createPayloadCallbackHandler user resolution", () => {
	test("unverified address does not sign in as the existing user", async () => {
		for (const email_verified of [false, undefined, "true"]) {
			const { handler, db } = boot(undefined, [{ ...victim }]);
			mockSigma({ sub: "s1", email: "v@example.com", email_verified });
			const body = (await (await handler(request())).json()) as Row;
			expect(body.payloadUserId).not.toBe("victim-1");
			expect(body.isNewUser).toBe(true);
			expect(
				db.user?.find((u) => u.id === body.payloadUserId)?.emailVerified,
			).toBe(false);
		}
	});

	test("a verified address links a verified user", async () => {
		const { handler, db } = boot(undefined, [{ ...victim }]);
		mockSigma({ sub: "s1", email: "v@example.com", email_verified: true });
		const body = (await (await handler(request())).json()) as Row;
		expect(body.payloadUserId).toBe("victim-1");
		expect(db.account?.some((a) => a.accountId === "s1")).toBe(true);
	});

	test("an unverified local user is not linked", async () => {
		const { handler } = boot(undefined, [{ ...victim, emailVerified: false }]);
		mockSigma({ sub: "s1", email: "v@example.com", email_verified: true });
		const res = await handler(request());
		expect(res.status).toBe(403);
		expect(((await res.json()) as Row).code).toBe("ACCOUNT_NOT_LINKED");
	});

	test("disabled linking is followed", async () => {
		const { handler } = boot(
			{ accountLinking: { disableImplicitLinking: true } },
			[{ ...victim }],
		);
		mockSigma({ sub: "s1", email: "v@example.com", email_verified: true });
		expect((await handler(request())).status).toBe(403);
	});

	test("a person with no verified address signs in to the same user each time", async () => {
		const { handler, db } = boot();
		mockSigma({ sub: "s1", email: "x@example.com", email_verified: false });
		const first = (await (await handler(request())).json()) as Row;
		const second = (await (await handler(request())).json()) as Row;
		expect(second.payloadUserId).toBe(first.payloadUserId);
		expect(second.isNewUser).toBe(false);
		expect(db.user).toHaveLength(1);
	});

	test("a person created by 0.0.103 with a placeholder address is found again", async () => {
		const { handler, db } = boot(undefined, [
			{ ...victim, id: "old-1", email: "s9@sigma.identity" },
		]);
		mockSigma({ sub: "s9", email_verified: false });
		const body = (await (await handler(request())).json()) as Row;
		expect(body.payloadUserId).toBe("old-1");
		expect(body.isNewUser).toBe(false);
		expect(db.user).toHaveLength(1);
		expect(db.account?.some((a) => a.accountId === "s9")).toBe(true);
	});

	test("an adapter without findByID still resolves a linked account", async () => {
		const { handler, db } = boot(undefined, [
			{ ...victim, id: "old-2", email: "s8@sigma.identity" },
		]);
		mockSigma({ sub: "s8", email_verified: false });
		await handler(request());
		mockSigma({ sub: "s8", email_verified: false });
		const body = (await (await handler(request())).json()) as Row;
		expect(body.payloadUserId).toBe("old-2");
		expect(db.user).toHaveLength(1);
	});

	test("a user that already has a DIFFERENT Sigma account is not linked by address", async () => {
		const { handler, db } = boot(undefined, [{ ...victim }]);
		db.account?.push({
			id: "a1",
			providerId: "sigma",
			accountId: "OTHER",
			userId: "victim-1",
			createdAt: new Date(),
			updatedAt: new Date(),
		});
		mockSigma({ sub: "s1", email: "v@example.com", email_verified: true });
		const res = await handler(request());
		expect(res.status).toBe(403);
	});

	test("a post that is not JSON, or from another origin, is refused", async () => {
		const { handler } = boot();
		mockSigma({ sub: "s1" });
		const plain = request() as unknown as { headers: Headers };
		plain.headers.set("content-type", "text/plain");
		expect((await handler(plain as never)).status).toBe(415);
		const foreign = request() as unknown as { headers: Headers };
		foreign.headers.set("origin", "https://evil.test");
		expect((await handler(foreign as never)).status).toBe(403);
		expect((await handler(request())).status).toBe(200);
	});

	test("a host findUser always gets a string email", async () => {
		const seen: Row[] = [];
		const { handler } = boot(undefined, [], {
			findUser: async (_p: unknown, u: Row) => {
				seen.push(u);
				return null;
			},
		});
		mockSigma({ sub: "s1", email_verified: false });
		await handler(request());
		expect(seen[0]?.email).toBe("s1@sigma.identity");
		expect(seen[0]?.email_verified).toBe(false);
	});
});
