import { APIError } from "better-auth/api";

/**
 * Better Auth acts as the client named by an `Authorization: Basic` header
 * before the one in the body. The signature this plugin checks belongs to the
 * body's client, so a Basic header naming a different app would let a valid
 * signature for one app authenticate another app's secret. Refuse unless the
 * header names the same client as the body (or there is no Basic header).
 */
const STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_SAFE =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/** Same base64 reading Better Auth uses: either alphabet, stops at `=`, strict. */
function decodeBase64(data: string): Uint8Array {
	const alphabet = data.includes("-") || data.includes("_") ? URL_SAFE : STD;
	const out: number[] = [];
	let buffer = 0;
	let bits = 0;
	for (const char of data) {
		if (char === "=") break;
		const value = alphabet.indexOf(char);
		if (value < 0) throw new Error("invalid base64");
		buffer = (buffer << 6) | value;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			out.push((buffer >> bits) & 255);
		}
	}
	return Uint8Array.from(out);
}

/**
 * The client id Better Auth reads from a Basic header, decoded the way it does
 * it (`decodeBasicCredentials` in `@better-auth/core/oauth2`): UTF-8 text split
 * on the first `:`, then each half read as one form value, so `+` is a space
 * and `%26` is `&`. Undefined when Better Auth would refuse the header.
 */
export function basicClientId(authorization: string): string | undefined {
	const match = authorization.match(/^Basic +(.*)$/i);
	if (!match) return undefined;
	try {
		const decoded = new TextDecoder().decode(decodeBase64(match[1] ?? ""));
		const separator = decoded.indexOf(":");
		if (separator === -1) return undefined;
		const rawId = decoded.slice(0, separator);
		const rawSecret = decoded.slice(separator + 1);
		if (!rawId || !rawSecret) return undefined;
		return new URLSearchParams(`v=${rawId}`).get("v") ?? undefined;
	} catch {
		return undefined;
	}
}

export function assertBasicHeaderNamesThisClient(
	headers: Headers | undefined | null,
	requestHeaders: Headers | undefined | null,
	clientId: string,
): void {
	for (const source of [headers, requestHeaders]) {
		const value = source?.get("authorization");
		if (value === null || value === undefined) continue;
		if (!/^basic\s/i.test(value)) continue;
		const named = basicClientId(value);
		if (named !== clientId) {
			throw new APIError("UNAUTHORIZED", {
				error: "invalid_client",
				error_description:
					"The Authorization header names a different client than client_id",
			});
		}
	}
}

const CLIENT_ASSERTION_TYPE =
	"urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/** The client a signed assertion claims to be, read as Better Auth reads it (`sub`, else `iss`). Unverified. */
function assertionClientId(assertion: string): string | undefined {
	const payload = assertion.split(".")[1];
	if (!payload) return undefined;
	try {
		const claims = JSON.parse(
			new TextDecoder().decode(decodeBase64(payload)),
		) as Record<string, unknown>;
		const named = claims.sub ?? claims.iss;
		return typeof named === "string" && named ? named : undefined;
	} catch {
		return undefined;
	}
}

/**
 * The client a token request names through its credentials when its body has
 * no client_id: the Basic header (RFC 6749 2.3.1), else a jwt-bearer client
 * assertion (RFC 7523 3). Unverified: it only chooses the row to judge, and
 * Better Auth then authenticates that client. Undefined when the two header
 * sources disagree, when neither credential names a client, or when a Basic
 * header and an assertion are both sent (a request must use one method).
 */
export function credentialClientId(
	fields: Record<string, unknown>,
	headers: Headers | undefined | null,
	requestHeaders: Headers | undefined | null,
): string | undefined {
	const basic = new Set<string | undefined>();
	for (const source of [headers, requestHeaders]) {
		const value = source?.get("authorization");
		if (value === null || value === undefined) continue;
		basic.add(/^basic\s/i.test(value) ? basicClientId(value) : undefined);
	}
	const hasAssertion = fields.client_assertion !== undefined;
	if (basic.size > 0) {
		if (basic.size !== 1 || hasAssertion) return undefined;
		return [...basic][0];
	}
	if (
		fields.client_assertion_type !== CLIENT_ASSERTION_TYPE ||
		typeof fields.client_assertion !== "string"
	)
		return undefined;
	return assertionClientId(fields.client_assertion);
}
