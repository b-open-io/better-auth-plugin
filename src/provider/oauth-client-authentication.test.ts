import { describe, expect, test } from "bun:test";
import { mayUseStandardPublicOAuth } from "./oauth-client-authentication.js";

const publicClient = {
	clientId: "fixture-public",
	tokenEndpointAuthMethod: "none",
};
const standard = async () => "standard-public" as const;
describe("server-owned OAuth client policy", () => {
	test("no policy never bypasses signatures", async () => {
		expect(await mayUseStandardPublicOAuth(publicClient)).toBe(false);
	});
	test("explicit standard public mode defers to Better Auth", async () => {
		expect(await mayUseStandardPublicOAuth(publicClient, standard)).toBe(true);
	});
	test("missing classification and signed classification preserve signatures", async () => {
		expect(
			await mayUseStandardPublicOAuth(publicClient, async () => null),
		).toBe(false);
		expect(
			await mayUseStandardPublicOAuth(publicClient, async () => "sigma-signed"),
		).toBe(false);
	});
	for (const fields of [
		{ accountPubkey: "existing-key" },
		{ ownerBapId: "existing-owner" },
		{ disabled: true },
		{ tokenEndpointAuthMethod: "client_secret_basic" },
		{ clientId: "" },
	]) {
		test(`cannot downgrade ${Object.keys(fields)[0]}`, async () => {
			expect(
				await mayUseStandardPublicOAuth(
					{ ...publicClient, ...fields },
					standard,
				),
			).toBe(false);
		});
	}
	test("resolver failure fails closed", async () => {
		await expect(
			mayUseStandardPublicOAuth(publicClient, async () => {
				throw new Error("policy unavailable");
			}),
		).rejects.toThrow("policy unavailable");
	});

	for (const method of [
		undefined,
		null,
		"",
		"NONE",
		"None",
		"private_key_jwt",
		0,
		{},
	]) {
		test(`auth method ${JSON.stringify(method) ?? "missing"} never bypasses`, async () => {
			expect(
				await mayUseStandardPublicOAuth(
					{ clientId: "fixture-public", tokenEndpointAuthMethod: method },
					standard,
				),
			).toBe(false);
		});
	}
	test("a client holding a secret never bypasses", async () => {
		expect(
			await mayUseStandardPublicOAuth(
				{ ...publicClient, clientSecret: "hashed-secret" },
				standard,
			),
		).toBe(false);
	});
	for (const junk of [
		true,
		1,
		"",
		" standard-public",
		"STANDARD-PUBLIC",
		"standard-public ",
		["standard-public"],
		{ mode: "standard-public" },
		undefined,
		null,
	]) {
		test(`resolver returning ${JSON.stringify(junk)} never bypasses`, async () => {
			expect(
				await mayUseStandardPublicOAuth(
					publicClient,
					(async () => junk) as never,
				),
			).toBe(false);
		});
	}
	test("a late resolver is awaited, not skipped", async () => {
		const late = () =>
			new Promise<"standard-public">((done) =>
				setTimeout(() => done("standard-public"), 30),
			);
		expect(await mayUseStandardPublicOAuth(publicClient, late)).toBe(true);
	});
	test("a resolver cannot alter the row it is judging", async () => {
		const row: Record<string, unknown> = { ...publicClient };
		await expect(
			mayUseStandardPublicOAuth(row, async (_id, client) => {
				(client as Record<string, unknown>).accountPubkey = "x";
				return "standard-public";
			}),
		).rejects.toThrow();
		expect(row.accountPubkey).toBeUndefined();
	});
	test("the decision follows the row at each request", async () => {
		const row: Record<string, unknown> = { ...publicClient };
		expect(await mayUseStandardPublicOAuth(row, standard)).toBe(true);
		row.accountPubkey = "now-owned";
		expect(await mayUseStandardPublicOAuth(row, standard)).toBe(false);
		row.accountPubkey = undefined;
		row.disabled = true;
		expect(await mayUseStandardPublicOAuth(row, standard)).toBe(false);
	});
});
