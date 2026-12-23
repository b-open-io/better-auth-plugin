import {
	consumeClientAssertion,
	extendOAuthProvider,
	getOAuthProviderApi,
	type OAuthProviderExtension,
} from "@better-auth/oauth-provider";
import type { BetterAuthPlugin } from "better-auth";
import { APIError } from "better-auth/api";
import {
	BITCOIN_CLIENT_ASSERTION_TYPE,
	verifyBitcoinClientAssertionSignature,
} from "../shared/bitcoin-client-assertion.js";

export {
	BITCOIN_CLIENT_ASSERTION_TYPE,
	createBitcoinClientAssertion,
} from "../shared/bitcoin-client-assertion.js";

function invalidClient(description: string): never {
	throw new APIError("BAD_REQUEST", {
		error: "invalid_client",
		error_description: description,
	});
}

/**
 * The Bitcoin account signature as a Better Auth client authentication
 * method. An app registered with `token_endpoint_auth_method` set to
 * {@link BITCOIN_CLIENT_ASSERTION_TYPE} sends `client_assertion_type` and
 * `client_assertion` like any RFC 7523 client. Better Auth refuses any other
 * method for that app, and asks for an assertion when none is sent.
 */
export const bitcoinClientAuthenticationExtension = {
	clientAuthentication: {
		[BITCOIN_CLIENT_ASSERTION_TYPE]: {
			authenticate: async ({
				ctx,
				opts,
				assertion,
				clientId,
				expectedAudience,
			}) => {
				if (!expectedAudience)
					invalidClient("client assertion has no audience to bind");
				const verified = verifyBitcoinClientAssertionSignature(
					assertion,
					expectedAudience,
				);
				if (!verified)
					invalidClient("client assertion signature verification failed");
				const subject = verified.claims.sub;
				if (clientId !== undefined && clientId !== subject)
					invalidClient("client_id in body does not match assertion sub");
				const client = (await getOAuthProviderApi(ctx, opts).getClient(
					subject,
				)) as Record<string, unknown> | null;
				if (!client) invalidClient("client not found");
				if (client.tokenEndpointAuthMethod !== BITCOIN_CLIENT_ASSERTION_TYPE)
					invalidClient(
						"client is not registered for Bitcoin client assertions",
					);
				if (
					typeof client.accountPubkey !== "string" ||
					client.accountPubkey !== verified.pubkey
				) {
					invalidClient(
						"client assertion key is not the client's registered key",
					);
				}
				await consumeClientAssertion(ctx, opts, {
					namespace: `${BITCOIN_CLIENT_ASSERTION_TYPE}:${subject}`,
					payload: verified.claims,
					expectedAudience,
				});
				return { clientId: subject };
			},
		},
	},
} satisfies OAuthProviderExtension;

/** Companion plugin: add it after `oauthProvider()`. */
export const sigmaBitcoinClientAuthentication = () =>
	({
		id: "sigma-bitcoin-client-authentication",
		init(ctx) {
			extendOAuthProvider(ctx, bitcoinClientAuthenticationExtension);
		},
	}) satisfies BetterAuthPlugin;
