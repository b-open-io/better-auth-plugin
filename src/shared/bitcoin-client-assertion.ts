import { getAuthToken, parseAuthToken, verifyAuthToken } from "bitcoin-auth";

/**
 * The token endpoint auth method, and its `client_assertion_type`, for an app
 * that proves itself with its Bitcoin account key. One absolute URI serves as
 * both (RFC 7521 §4.2, RFC 7591 §2): Better Auth uses the method key as the
 * assertion type when none is listed.
 */
export const BITCOIN_CLIENT_ASSERTION_TYPE =
	"urn:sigma-auth:params:oauth:client-assertion-type:bitcoin-signature";

/** The longest an assertion may live, as Better Auth's own default allows. */
export const BITCOIN_CLIENT_ASSERTION_MAX_LIFETIME_SECONDS = 300;

/** The RFC 7523 §3 claims an assertion carries. */
export interface BitcoinClientAssertionClaims {
	iss: string;
	sub: string;
	aud: string;
	iat: number;
	exp: number;
	jti: string;
}

export interface CreateBitcoinClientAssertionOptions {
	clientId: string;
	/** WIF of the account key registered for this app. Server side only. */
	accountPrivateKey: string;
	/** The endpoint the assertion is sent to, e.g. `${issuer}/api/auth/oauth2/token`. */
	audience: string;
	/** Seconds until it expires. At most 300. */
	lifetimeSeconds?: number;
}

function toBase64Url(text: string): string {
	const bytes = new TextEncoder().encode(text);
	let binary = "";
	for (const byte of bytes) binary += String.fromCharCode(byte);
	return btoa(binary)
		.replace(/\+/g, "-")
		.replace(/\//g, "_")
		.replace(/=+$/, "");
}

function fromBase64Url(text: string): string | null {
	if (!/^[A-Za-z0-9_-]+$/.test(text)) return null;
	try {
		const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
		const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
		return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
	} catch {
		return null;
	}
}

function audiencePath(audience: string): string | null {
	try {
		return new URL(audience).pathname;
	} catch {
		return null;
	}
}

/**
 * Builds a client assertion: the base64url claims, a dot, and a bitcoin-auth
 * token whose signed body is exactly those claims and whose path is the
 * audience's. The account key signs; nothing else is needed from the app.
 */
export function createBitcoinClientAssertion(
	options: CreateBitcoinClientAssertionOptions,
): string {
	const lifetime =
		options.lifetimeSeconds ?? BITCOIN_CLIENT_ASSERTION_MAX_LIFETIME_SECONDS;
	if (
		!Number.isInteger(lifetime) ||
		lifetime <= 0 ||
		lifetime > BITCOIN_CLIENT_ASSERTION_MAX_LIFETIME_SECONDS
	) {
		throw new Error(
			`lifetimeSeconds must be 1 to ${BITCOIN_CLIENT_ASSERTION_MAX_LIFETIME_SECONDS}`,
		);
	}
	const path = audiencePath(options.audience);
	if (!path) throw new Error("audience must be an absolute URL");
	const now = Math.floor(Date.now() / 1000);
	const claims: BitcoinClientAssertionClaims = {
		iss: options.clientId,
		sub: options.clientId,
		aud: options.audience,
		iat: now,
		exp: now + lifetime,
		jti: crypto.randomUUID(),
	};
	const claimsText = JSON.stringify(claims);
	const token = getAuthToken({
		privateKeyWif: options.accountPrivateKey,
		requestPath: path,
		body: claimsText,
		scheme: "brc77",
	});
	return `${toBase64Url(claimsText)}.${token}`;
}

export interface VerifiedBitcoinClientAssertion {
	claims: BitcoinClientAssertionClaims;
	/** The signing key, hex compressed. Compare it with the client's registered key. */
	pubkey: string;
}

/**
 * Checks the signature and the claim shapes only. The caller compares the key
 * with the client's registered one, and binds audience, lifetime and `jti`
 * (Better Auth's `consumeClientAssertion`). Returns null on any failure.
 */
export function verifyBitcoinClientAssertionSignature(
	assertion: string,
	expectedAudience: string,
): VerifiedBitcoinClientAssertion | null {
	const dot = assertion.indexOf(".");
	if (dot <= 0) return null;
	const claimsText = fromBase64Url(assertion.slice(0, dot));
	const token = assertion.slice(dot + 1);
	if (!claimsText || !token) return null;
	let claims: unknown;
	try {
		claims = JSON.parse(claimsText);
	} catch {
		return null;
	}
	if (!claims || typeof claims !== "object" || Array.isArray(claims))
		return null;
	const c = claims as Record<string, unknown>;
	if (
		typeof c.sub !== "string" ||
		!c.sub ||
		c.iss !== c.sub ||
		typeof c.aud !== "string" ||
		typeof c.exp !== "number" ||
		typeof c.iat !== "number" ||
		typeof c.jti !== "string" ||
		!c.jti
	) {
		return null;
	}
	// The signed path must be the endpoint this assertion was presented to.
	const path = audiencePath(expectedAudience);
	if (!path || c.aud !== expectedAudience) return null;
	const parsed = parseAuthToken(token);
	// One scheme only: the one createBitcoinClientAssertion signs with.
	if (!parsed?.pubkey || !parsed.timestamp || parsed.scheme !== "brc77")
		return null;
	// The token's own timestamp is the target, so this checks the signature and
	// keeps the timestamp within maxAgeMinutes of now. Expiry and replay come from
	// the claims, through Better Auth's consumeClientAssertion.
	const valid = verifyAuthToken(
		token,
		{ requestPath: path, timestamp: parsed.timestamp, body: claimsText },
		5,
		"utf8",
		{ maxAgeMinutes: BITCOIN_CLIENT_ASSERTION_MAX_LIFETIME_SECONDS / 60 },
	);
	if (!valid) return null;
	return {
		claims: c as unknown as BitcoinClientAssertionClaims,
		pubkey: parsed.pubkey,
	};
}
