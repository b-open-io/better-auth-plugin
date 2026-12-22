/**
 * The part an agent runs: show its permission to a service.
 *
 * Which key to reveal the permission to is not configured anywhere. It is the
 * service's BRC-103 identity key, which the service proves in the BRC-104
 * handshake at `POST {origin}/.well-known/auth`, and a BRC-103 verifiable
 * certificate carries a keyring for exactly that key. So the agent asks the
 * service, builds the keyring for the key that answered, and sends the request
 * pinned to that key.
 */

import {
	AuthFetch,
	MasterCertificate,
	Peer,
	PrivateKey,
	ProtoWallet,
	SimplifiedFetchTransport,
	type WalletInterface,
} from "@bsv/sdk";

/** The signed delegation certificate, as the owner's wallet issued it. */
export interface AgentPermission {
	type: string;
	serialNumber: string;
	subject: string;
	certifier: string;
	revocationOutpoint: string;
	fields: Record<string, string>;
	signature: string;
}

export interface PresentOptions {
	/** The service action to call, e.g. `https://mintflow.example/api/mint`. */
	url: string;
	/** The agent's own identity private key, 64 hex characters. */
	agentKey: string;
	permission: AgentPermission;
	/**
	 * The owner's field keys, encrypted to the agent's key: the subject keyring
	 * that came with the permission.
	 */
	subjectKeyring: Record<string, string>;
	/** The service's own request members. `delegation` is added to them. */
	body?: Record<string, unknown>;
	method?: string;
}

const PRIVATE_KEY_HEX = /^[0-9a-fA-F]{64}$/;

function asWallet(wallet: ProtoWallet): WalletInterface {
	return wallet as unknown as WalletInterface;
}

/**
 * The BRC-103 identity key of the service at `url`'s origin, proved by its
 * signature in the BRC-104 handshake. This is the key an agent reveals its
 * permission to.
 */
export async function serviceIdentityKey(
	url: string,
	wallet: ProtoWallet,
): Promise<string> {
	const peer = new Peer(
		asWallet(wallet),
		new SimplifiedFetchTransport(new URL(url).origin),
	);
	const session = await peer.getAuthenticatedSession();
	const key = session.peerIdentityKey;
	if (!key) throw new Error("the service did not prove an identity key");
	return key;
}

/**
 * Send `body` plus `delegation` to the service over BRC-104 with the agent's
 * own key: the permission with a keyring for the key the service proved, the
 * request pinned to that key, and no payment made.
 */
export async function presentAgentPermission(
	options: PresentOptions,
): Promise<Response> {
	if (!PRIVATE_KEY_HEX.test(options.agentKey)) {
		throw new TypeError("agentKey must be a private key in 64 hex characters");
	}
	const wallet = new ProtoWallet(PrivateKey.fromHex(options.agentKey));
	const serviceKey = await serviceIdentityKey(options.url, wallet);
	const { permission } = options;
	const keyring = await MasterCertificate.createKeyringForVerifier(
		wallet,
		permission.certifier,
		serviceKey,
		permission.fields,
		Object.keys(permission.fields),
		options.subjectKeyring,
		permission.serialNumber,
	);
	return await new AuthFetch(asWallet(wallet)).fetch(options.url, {
		allowPayments: false,
		body: JSON.stringify({
			...options.body,
			delegation: { ...permission, keyring },
		}),
		expectedIdentityKey: serviceKey,
		headers: { "content-type": "application/json" },
		method: options.method ?? "POST",
	});
}
