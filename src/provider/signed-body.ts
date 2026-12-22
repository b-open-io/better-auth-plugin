import { verifyAuthToken } from "bitcoin-auth";

/** A signed request older or newer than this, by its own timestamp, is refused. */
export const SIGNED_REQUEST_MAX_AGE_MINUTES = 5;

/** The parts of a hook context the signed-text check reads. */
export interface SignedBodyView {
	body?: unknown;
	request?: Request | null;
}

/**
 * The text the client signed, rebuilt from the parsed body. A repeated field
 * (an array) is written once per value, the way a form carries it.
 */
function rebuild(body: Record<string, unknown>): string {
	const params = new URLSearchParams();
	for (const [key, value] of Object.entries(body)) {
		if (value === undefined || value === null) continue;
		if (Array.isArray(value)) {
			for (const item of value) params.append(key, String(item));
		} else {
			params.set(key, String(value));
		}
	}
	return params.toString();
}

function pairs(text: string): string {
	return JSON.stringify(
		[...new URLSearchParams(text)]
			.map(([key, value]) => `${key}\u0000${value}`)
			.sort(),
	);
}

/**
 * The texts a valid signature may cover, best first.
 *
 * Better Auth reads this request from the raw form when it is urlencoded
 * (repeated `resource` values, `client_id`), so the exact bytes received are
 * the primary candidate: a signature over them covers every field the library
 * will read. The text rebuilt from the parsed body is also accepted, but only
 * when it carries exactly the same field/value pairs as the raw form (order
 * may differ), which keeps every signature that verified before and cannot
 * let a field differ from what was signed. Without a raw request (a direct
 * server call, or a non-form body) only the rebuilt text exists.
 * Returns [] when the raw body cannot be read, so nothing verifies.
 */
export async function signedBodyCandidates(
	view: SignedBodyView,
): Promise<string[]> {
	const body = view.body;
	if (!body || typeof body !== "object" || Array.isArray(body)) return [];
	const rebuilt = rebuild(body as Record<string, unknown>);
	const request = view.request;
	const type = request?.headers.get("content-type")?.toLowerCase() ?? "";
	if (!(request && type.includes("application/x-www-form-urlencoded"))) {
		return [rebuilt];
	}
	let raw: string;
	try {
		raw = await request.clone().text();
	} catch {
		return [];
	}
	return pairs(raw) === pairs(rebuilt) && raw !== rebuilt
		? [raw, rebuilt]
		: [raw];
}

/** True when the token verifies over any text a valid signature may cover. */
export async function verifySignedRequest(
	authToken: string,
	timestamp: string,
	view: SignedBodyView,
): Promise<boolean> {
	for (const text of await signedBodyCandidates(view)) {
		if (
			verifyAuthToken(
				authToken,
				{ requestPath: "/api/auth/oauth2/token", timestamp, body: text },
				5,
				"utf8",
				{ maxAgeMinutes: SIGNED_REQUEST_MAX_AGE_MINUTES },
			)
		) {
			return true;
		}
	}
	return false;
}
