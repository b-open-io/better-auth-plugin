import { describe, expect, test } from "bun:test";
import { PrivateKey } from "@bsv/sdk";
import { getAuthToken } from "bitcoin-auth";
import { type SigmaProviderOptions, sigmaProvider } from "./index.js";

const key = PrivateKey.fromRandom();
const standard = async () => "standard-public" as const;
async function invoke(
	grant: string,
	client: Record<string, unknown>,
	options: SigmaProviderOptions = {},
	signature?: string,
) {
	const body = {
		grant_type: grant,
		client_id: "fixture",
		code: "disposable-code",
		refresh_token: "disposable-refresh",
	};
	const hook = sigmaProvider(options).hooks?.before?.[0];
	if (!hook) throw new Error("Expected Sigma token hook");
	const headers = new Headers(signature ? { "x-auth-token": signature } : {});
	return hook.handler({
		path: "/oauth2/token",
		body,
		headers,
		context: { adapter: { findMany: async () => [client] } },
	} as unknown as Parameters<typeof hook.handler>[0]);
}
for (const grant of ["authorization_code", "refresh_token"]) {
	describe(grant, () => {
		const publicClient = {
			clientId: "fixture",
			tokenEndpointAuthMethod: "none",
		};
		const signedClient = {
			...publicClient,
			accountPubkey: key.toPublicKey().toString(),
			ownerBapId: "fixture-owner",
		};
		test("an unowned public client defers to BA with no resolver", async () => {
			expect(await invoke(grant, publicClient)).toBeUndefined();
		});
		test("a configured resolver that throws fails the request", async () => {
			await expect(
				invoke(grant, publicClient, {
					resolveOAuthClientAuthentication: async () => {
						throw new Error("policy store down");
					},
				}),
			).rejects.toThrow("policy store down");
		});
		for (const junk of [
			null,
			"sigma-signed",
			"better-auth-client",
			"STANDARD-PUBLIC",
		]) {
			test(`a configured resolver returning ${JSON.stringify(junk)} keeps the signature for a public row`, async () => {
				await expect(
					invoke(grant, publicClient, {
						resolveOAuthClientAuthentication: async () => junk as never,
					}),
				).rejects.toMatchObject({
					body: {
						error_description:
							"Missing X-Auth-Token header for client authentication",
					},
				});
			});
		}
		test("a resolver cannot alter the row it judges", async () => {
			const row = { ...publicClient };
			await expect(
				invoke(grant, row, {
					resolveOAuthClientAuthentication: async (_id, client) => {
						(client as Record<string, unknown>).accountPubkey = "x";
						return "standard-public";
					},
				}),
			).rejects.toThrow();
			expect(row).toEqual(publicClient);
		});
		test("a resolver cannot alter nested fields of the row it judges", async () => {
			const row = { ...publicClient, redirectUris: ["https://a.example/cb"] };
			await expect(
				invoke(grant, row, {
					resolveOAuthClientAuthentication: async (_id, client) => {
						(client.redirectUris as string[]).push("https://evil.example");
						return "standard-public";
					},
				}),
			).rejects.toThrow();
			expect(row.redirectUris).toEqual(["https://a.example/cb"]);
		});
		test("a 'none' row holding a secret is never public", async () => {
			await expect(
				invoke(grant, { ...publicClient, clientSecret: "s" }),
			).rejects.toMatchObject({
				body: {
					error_description:
						"Missing X-Auth-Token header for client authentication",
				},
			});
		});
		test("an owned client with no key still needs its signature", async () => {
			await expect(
				invoke(grant, { ...publicClient, ownerBapId: "fixture-owner" }),
			).rejects.toMatchObject({
				body: {
					error_description:
						"Missing X-Auth-Token header for client authentication",
				},
			});
		});
		test("explicit unowned public client defers to BA", async () => {
			expect(
				await invoke(grant, publicClient, {
					resolveOAuthClientAuthentication: standard,
				}),
			).toBeUndefined();
		});
		test("signed client cannot be downgraded", async () => {
			await expect(
				invoke(grant, signedClient, {
					resolveOAuthClientAuthentication: standard,
				}),
			).rejects.toMatchObject({
				body: {
					error_description:
						"Missing X-Auth-Token header for client authentication",
				},
			});
		});
		test("wrong signer remains rejected", async () => {
			const wrong = PrivateKey.fromRandom();
			const signature = getAuthToken({
				body: "irrelevant",
				privateKeyWif: wrong.toWif(),
				requestPath: "/api/auth/oauth2/token",
				scheme: "brc77",
			});
			await expect(
				invoke(
					grant,
					signedClient,
					{ resolveOAuthClientAuthentication: standard },
					signature,
				),
			).rejects.toMatchObject({ body: { error: "invalid_client" } });
		});
		test("correct signature still accepted", async () => {
			const body = {
				grant_type: grant,
				client_id: "fixture",
				code: "disposable-code",
				refresh_token: "disposable-refresh",
			};
			const signature = getAuthToken({
				body: new URLSearchParams(body).toString(),
				privateKeyWif: key.toWif(),
				requestPath: "/api/auth/oauth2/token",
				scheme: "brc77",
			});
			// Accepted means the hook returns nothing: returning a context would
			// overwrite what earlier hooks did to the request.
			expect(await invoke(grant, signedClient, {}, signature)).toBeUndefined();
		});
		test("a signature more than five minutes old is refused", async () => {
			const body = {
				grant_type: grant,
				client_id: "fixture",
				code: "disposable-code",
				refresh_token: "disposable-refresh",
			};
			const signature = getAuthToken({
				body: new URLSearchParams(body).toString(),
				privateKeyWif: key.toWif(),
				requestPath: "/api/auth/oauth2/token",
				scheme: "brc77",
				timestamp: new Date(Date.now() - 6 * 60_000).toISOString(),
			});
			await expect(
				invoke(grant, signedClient, {}, signature),
			).rejects.toMatchObject({ body: { error: "invalid_client" } });
		});
	});
}
