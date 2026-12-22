import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { PrivateKey } from "@bsv/sdk";
import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { sigmaCallbackPlugin } from "./callback-plugin.js";

type Row = Record<string, unknown>;
const realFetch = globalThis.fetch;
const wif = PrivateKey.fromRandom().toWif();

function boot(
	account?: Record<string, unknown>,
	seed: { user?: Row[]; account?: Row[] } = {},
) {
	const db: Record<string, Row[]> = {
		user: seed.user ?? [],
		account: seed.account ?? [],
		session: [],
		verification: [],
	};
	const auth = betterAuth({
		baseURL: "https://app.test",
		secret: "s".repeat(40),
		database: memoryAdapter(db),
		account,
		plugins: [
			sigmaCallbackPlugin({
				accountPrivateKey: wif,
				clientId: "app.test",
				issuerUrl: "https://sigma.test",
			}),
		],
	});
	return { auth, db };
}

function mockSigma(userinfo: Row) {
	globalThis.fetch = (async (input: unknown) => {
		const url = String(input);
		if (url.endsWith("/oauth2/token")) {
			return Response.json({
				access_token: "at",
				refresh_token: "rt",
				id_token: "it",
				expires_in: 3600,
			});
		}
		if (url.endsWith("/oauth2/userinfo")) return Response.json(userinfo);
		throw new Error(`unexpected fetch ${url}`);
	}) as typeof fetch;
}

const callback = (auth: ReturnType<typeof boot>["auth"]) =>
	(
		auth.api as unknown as {
			sigmaCallback: (o: { body: Row }) => Promise<Row>;
		}
	).sigmaCallback({ body: { code: "c", redirect_uri: "https://app.test/cb" } });

const victim = (over: Row = {}): Row => ({
	id: "victim-1",
	email: "v@example.com",
	emailVerified: true,
	name: "Victim",
	createdAt: new Date(),
	updatedAt: new Date(),
	...over,
});

beforeEach(() => {
	globalThis.fetch = realFetch;
});
afterEach(() => {
	globalThis.fetch = realFetch;
});

describe("sigmaCallbackPlugin user resolution", () => {
	test("unverified address does not sign in as the existing user", async () => {
		for (const email_verified of [false, undefined, "true", 1]) {
			const { auth, db } = boot(undefined, { user: [victim()] });
			mockSigma({ sub: "s1", email: "v@example.com", email_verified });
			const out = await callback(auth);
			expect(out.userId).not.toBe("victim-1");
			expect(out.isNewUser).toBe(true);
			const victimRow = db.user?.find((u) => u.id === "victim-1");
			expect(victimRow?.email).toBe("v@example.com");
			const created = db.user?.find((u) => u.id === out.userId);
			expect(created?.email).not.toBe("v@example.com");
			expect(created?.emailVerified).toBe(false);
		}
	});

	test("an unverified address is never saved as verified on an existing user", async () => {
		const { auth, db } = boot(undefined, {
			user: [victim({ emailVerified: false })],
		});
		mockSigma({ sub: "s1", email: "v@example.com", email_verified: false });
		await callback(auth);
		expect(db.user?.find((u) => u.id === "victim-1")?.emailVerified).toBe(
			false,
		);
	});

	test("the linked Sigma account decides, even with a different address", async () => {
		const { auth } = boot(undefined, {
			user: [victim({ email: "old@example.com" })],
			account: [
				{
					id: "a1",
					providerId: "sigma",
					accountId: "s1",
					userId: "victim-1",
					createdAt: new Date(),
					updatedAt: new Date(),
				},
			],
		});
		mockSigma({ sub: "s1", email: "other@example.com", email_verified: false });
		const out = await callback(auth);
		expect(out.userId).toBe("victim-1");
		expect(out.isNewUser).toBe(false);
	});

	test("a verified address links a verified local user and keeps its email", async () => {
		const { auth, db } = boot(undefined, { user: [victim()] });
		mockSigma({ sub: "s1", email: "v@example.com", email_verified: true });
		const out = await callback(auth);
		expect(out.userId).toBe("victim-1");
		expect(db.account?.some((a) => a.accountId === "s1")).toBe(true);
	});

	test("a verified address does not link when the local email is unverified", async () => {
		const { auth } = boot(undefined, {
			user: [victim({ emailVerified: false })],
		});
		mockSigma({ sub: "s1", email: "v@example.com", email_verified: true });
		await expect(callback(auth)).rejects.toMatchObject({
			status: "FORBIDDEN",
			body: { code: "ACCOUNT_NOT_LINKED" },
		});
	});

	test("Better Auth account linking switches are followed", async () => {
		for (const account of [
			{ accountLinking: { enabled: false } },
			{ accountLinking: { disableImplicitLinking: true } },
		]) {
			const { auth } = boot(account, { user: [victim()] });
			mockSigma({ sub: "s1", email: "v@example.com", email_verified: true });
			await expect(callback(auth)).rejects.toMatchObject({
				status: "FORBIDDEN",
			});
		}
	});

	test("a new person with a verified address is created verified", async () => {
		const { auth, db } = boot();
		mockSigma({ sub: "s1", email: "n@example.com", email_verified: true });
		const out = await callback(auth);
		expect(out.isNewUser).toBe(true);
		const u = db.user?.find((x) => x.id === out.userId);
		expect(u?.email).toBe("n@example.com");
		expect(u?.emailVerified).toBe(true);
	});

	test("a person with no address gets a synthetic unverified one", async () => {
		const { auth, db } = boot();
		mockSigma({ sub: "s1" });
		const out = await callback(auth);
		const u = db.user?.find((x) => x.id === out.userId);
		expect(String(u?.email)).toEndWith("@sigma.local");
		expect(u?.emailVerified).toBe(false);
	});

	test("a user that already has a DIFFERENT Sigma account is not linked by address", async () => {
		const { auth, db } = boot(undefined, {
			user: [victim()],
			account: [
				{
					id: "a1",
					providerId: "sigma",
					accountId: "OTHER",
					userId: "victim-1",
					createdAt: new Date(),
					updatedAt: new Date(),
				},
			],
		});
		mockSigma({ sub: "s1", email: "v@example.com", email_verified: true });
		await expect(callback(auth)).rejects.toMatchObject({
			status: "FORBIDDEN",
		});
		expect(db.account?.some((a) => a.accountId === "s1")).toBe(false);
	});

	test("the same Sigma account found by address is fine", async () => {
		const { auth } = boot(undefined, {
			user: [victim()],
			account: [
				{
					id: "a1",
					providerId: "sigma",
					accountId: "OTHER",
					userId: "victim-1",
					createdAt: new Date(),
					updatedAt: new Date(),
				},
			],
		});
		mockSigma({ sub: "OTHER", email: "v@example.com", email_verified: true });
		expect((await callback(auth)).userId).toBe("victim-1");
	});

	test("an address is lower-cased once, for lookup and for storing", async () => {
		const { auth, db } = boot(undefined, { user: [victim()] });
		mockSigma({ sub: "s1", email: "V@Example.com", email_verified: true });
		expect((await callback(auth)).userId).toBe("victim-1");
		mockSigma({ sub: "s9", email: "New@Person.Test", email_verified: true });
		const out = await callback(auth);
		expect(db.user?.find((u) => u.id === out.userId)?.email).toBe(
			"new@person.test",
		);
	});
});
