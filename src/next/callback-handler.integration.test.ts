import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { PrivateKey } from "@bsv/sdk";
import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import type { NextRequest } from "next/server";
import { createBetterAuthCallbackHandler } from "./index.js";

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
	return {
		db,
		handler: createBetterAuthCallbackHandler({
			auth,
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
		headers: new Headers({ "x-forwarded-host": "app.test" }),
		nextUrl: { origin: "https://app.test" },
	}) as unknown as NextRequest;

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

describe("createBetterAuthCallbackHandler user resolution", () => {
	test("unverified address does not sign in as the existing user", async () => {
		for (const email_verified of [false, undefined, "true"]) {
			const { handler, db } = boot(undefined, [{ ...victim }]);
			mockSigma({ sub: "s1", email: "v@example.com", email_verified });
			const body = (await (await handler(request())).json()) as Row;
			expect(body.userId).not.toBe("victim-1");
			expect(body.isNewUser).toBe(true);
			expect(db.user?.find((u) => u.id === body.userId)?.emailVerified).toBe(
				false,
			);
			expect(db.user?.find((u) => u.id === "victim-1")?.email).toBe(
				"v@example.com",
			);
		}
	});

	test("a verified address links a verified user and leaves its email alone", async () => {
		const { handler, db } = boot(undefined, [{ ...victim }]);
		mockSigma({ sub: "s1", email: "v@example.com", email_verified: true });
		const body = (await (await handler(request())).json()) as Row;
		expect(body.userId).toBe("victim-1");
		expect(db.user?.[0]?.email).toBe("v@example.com");
	});

	test("an unverified local user is not linked", async () => {
		const { handler } = boot(undefined, [{ ...victim, emailVerified: false }]);
		mockSigma({ sub: "s1", email: "v@example.com", email_verified: true });
		const res = await handler(request());
		expect(res.status).toBe(403);
		expect(((await res.json()) as Row).code).toBe("ACCOUNT_NOT_LINKED");
	});

	test("disabled linking is followed", async () => {
		const { handler } = boot({ accountLinking: { enabled: false } }, [
			{ ...victim },
		]);
		mockSigma({ sub: "s1", email: "v@example.com", email_verified: true });
		expect((await handler(request())).status).toBe(403);
	});

	test("the second sign-in finds the person by the linked account", async () => {
		const { handler } = boot();
		mockSigma({ sub: "s1", email: "n@example.com", email_verified: true });
		const first = (await (await handler(request())).json()) as Row;
		mockSigma({
			sub: "s1",
			email: "changed@example.com",
			email_verified: false,
		});
		const second = (await (await handler(request())).json()) as Row;
		expect(second.userId).toBe(first.userId);
		expect(second.isNewUser).toBe(false);
	});

	test("host callbacks see no email unless Sigma verified it", async () => {
		const seen: Row[] = [];
		const { handler } = boot(undefined, [{ ...victim }], {
			findUser: async (_a: unknown, u: Row) => {
				seen.push(u);
				return null;
			},
		});
		mockSigma({ sub: "s1", email: "v@example.com", email_verified: false });
		await handler(request());
		mockSigma({ sub: "s2", email: "v@example.com", email_verified: true });
		await handler(request());
		expect(seen[0]?.email).toBeUndefined();
		expect(seen[0]?.unverified_email).toBe("v@example.com");
		expect(seen[1]?.email).toBe("v@example.com");
		expect(seen[1]?.unverified_email).toBeUndefined();
	});
});
