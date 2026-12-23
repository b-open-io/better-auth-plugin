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

/**
 * The client every Authorization Basic header on the request names, when they
 * all decode and agree. Undefined when there is none, or any is unreadable or
 * names another client.
 */
export function basicHeaderClientId(
	headers: Headers | undefined | null,
	requestHeaders: Headers | undefined | null,
): string | undefined {
	let named: string | undefined;
	for (const source of [headers, requestHeaders]) {
		const value = source?.get("authorization");
		if (value === null || value === undefined) continue;
		if (!/^basic\s/i.test(value)) return undefined;
		const id = basicClientId(value);
		if (!id || (named !== undefined && named !== id)) return undefined;
		named = id;
	}
	return named;
}
