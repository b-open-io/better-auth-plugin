import { basicClientId } from "./basic-header-client.js";

/** Trusted server policy. Never return this mode from request-controlled metadata. */
export type ResolveOAuthClientAuthentication = (
	clientId: string,
	client: Readonly<Record<string, unknown>>,
) => Promise<"sigma-signed" | "standard-public" | "better-auth-client" | null>;

/** The parts of a hook context the request check reads. */
export interface TokenRequestView {
	body?: unknown;
	headers?: Headers | null;
	query?: unknown;
	request?: Request | null;
}

const OTHER_CLIENT_AUTHENTICATION_FIELDS = [
	"client_secret",
	"client_assertion",
	"client_assertion_type",
] as const;

/**
 * True only when the request names exactly one client, in the body, and carries
 * no other client authentication, so the client judged here is the one Better
 * Auth's token endpoint will act as. Better Auth takes its client from an
 * Authorization header, client_secret, client_assertion(_type) or the raw form
 * before the body, and refuses a repeated client_id only when it parses the raw
 * form. Any such extra, or a read failure, returns false.
 */
export async function requestNamesOnlyThisClient(
	view: TokenRequestView,
	clientId: string,
): Promise<boolean> {
	try {
		const body = view.body;
		if (!body || typeof body !== "object" || Array.isArray(body)) return false;
		const fields = body as Record<string, unknown>;
		if (fields.client_id !== clientId) return false;
		for (const field of OTHER_CLIENT_AUTHENTICATION_FIELDS) {
			if (Object.hasOwn(fields, field) && fields[field] !== undefined)
				return false;
		}
		for (const headers of [view.request?.headers, view.headers]) {
			if (headers?.get("authorization") != null) return false;
		}
		const query = view.query;
		if (query && typeof query === "object") {
			const q = query as Record<string, unknown>;
			if (Object.hasOwn(q, "client_id")) return false;
			for (const field of OTHER_CLIENT_AUTHENTICATION_FIELDS) {
				if (Object.hasOwn(q, field)) return false;
			}
		}
		if (view.request) {
			const url = new URL(view.request.url);
			if (url.searchParams.has("client_id")) return false;
			for (const field of OTHER_CLIENT_AUTHENTICATION_FIELDS) {
				if (url.searchParams.has(field)) return false;
			}
			const type =
				view.request.headers.get("content-type")?.toLowerCase() ?? "";
			if (type.includes("application/x-www-form-urlencoded")) {
				const params = new URLSearchParams(await view.request.clone().text());
				const ids = params.getAll("client_id");
				if (ids.length !== 1 || ids[0] !== clientId) return false;
				for (const field of OTHER_CLIENT_AUTHENTICATION_FIELDS) {
					if (params.has(field)) return false;
				}
			}
		}
		return true;
	} catch {
		return false;
	}
}

/** The client a signed JWT claims to be (unverified; only used to refuse a mismatch). */
function assertionNamesOnly(assertion: string, clientId: string): boolean {
	const payload = assertion.split(".")[1];
	if (!payload) return false;
	try {
		const claims = JSON.parse(
			Buffer.from(payload, "base64url").toString("utf8"),
		) as Record<string, unknown>;
		const named = [claims.iss, claims.sub].filter((v) => v !== undefined);
		return named.length > 0 && named.every((v) => v === clientId);
	} catch {
		return false;
	}
}

/**
 * True only when every place Better Auth reads the acting client from names
 * `clientId`: the body, a Basic header (decoded as the library does), a
 * client_assertion's iss/sub, and the raw urlencoded form (exactly one
 * client_id). A client secret may be present; it is what Better Auth checks.
 */
export async function requestActsOnlyAsClient(
	view: TokenRequestView,
	clientId: string,
): Promise<boolean> {
	try {
		const body = view.body;
		if (!body || typeof body !== "object" || Array.isArray(body)) return false;
		const fields = body as Record<string, unknown>;
		// The body names this client, or names none and a Basic header does.
		const bodyNamesNone =
			fields.client_id === undefined || fields.client_id === "";
		if (!bodyNamesNone && fields.client_id !== clientId) return false;
		let basicNamesIt = false;
		for (const headers of [view.request?.headers, view.headers]) {
			const authorization = headers?.get("authorization");
			if (authorization == null) continue;
			if (basicClientId(authorization) !== clientId) return false;
			basicNamesIt = true;
		}
		if (bodyNamesNone && !basicNamesIt) return false;
		const query = view.query;
		if (query && typeof query === "object") {
			const q = query as Record<string, unknown>;
			for (const field of [
				"client_id",
				...OTHER_CLIENT_AUTHENTICATION_FIELDS,
			]) {
				if (Object.hasOwn(q, field)) return false;
			}
		}
		const assertions: string[] = [];
		if (typeof fields.client_assertion === "string")
			assertions.push(fields.client_assertion);
		else if (fields.client_assertion !== undefined) return false;
		if (view.request) {
			const url = new URL(view.request.url);
			if (url.searchParams.has("client_id")) return false;
			for (const field of OTHER_CLIENT_AUTHENTICATION_FIELDS) {
				if (url.searchParams.has(field)) return false;
			}
			const type =
				view.request.headers.get("content-type")?.toLowerCase() ?? "";
			if (type.includes("application/x-www-form-urlencoded")) {
				const params = new URLSearchParams(await view.request.clone().text());
				const ids = params.getAll("client_id");
				if (
					bodyNamesNone
						? ids.length !== 0
						: ids.length !== 1 || ids[0] !== clientId
				)
					return false;
				const raw = params.getAll("client_assertion");
				if (raw.length > 1) return false;
				assertions.push(...raw);
			}
		}
		return assertions.every((a) => assertionNamesOnly(a, clientId));
	} catch {
		return false;
	}
}

/**
 * The client an assertion names, unverified: its `iss` and `sub`, which must be
 * equal. JWT bearer assertions carry the claims in the second segment, the
 * Bitcoin assertion in the first. Undefined when unreadable or they differ.
 */
export function assertedClientId(
	assertionType: string,
	assertion: string,
): string | undefined {
	const segment =
		assertionType === "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
			? assertion.split(".")[1]
			: assertion.split(".")[0];
	if (!segment) return undefined;
	try {
		const claims = JSON.parse(
			Buffer.from(segment, "base64url").toString("utf8"),
		) as Record<string, unknown>;
		if (typeof claims.iss !== "string" || !claims.iss) return undefined;
		return claims.iss === claims.sub ? claims.iss : undefined;
	} catch {
		return undefined;
	}
}
