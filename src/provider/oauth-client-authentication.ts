import { basicClientId } from "./basic-header-client.js";

/** Trusted server policy. Never return this mode from request-controlled metadata. */
export type ResolveOAuthClientAuthentication = (
	clientId: string,
	client: Readonly<Record<string, unknown>>,
) => Promise<"sigma-signed" | "standard-public" | "better-auth-client" | null>;

/** Fail closed: only explicitly classified, unowned public clients may defer to BA. */
export async function mayUseStandardPublicOAuth(
	value: unknown,
	resolve?: ResolveOAuthClientAuthentication,
): Promise<boolean> {
	if (!value || typeof value !== "object") return false;
	const client = value as Record<string, unknown>;
	if (!resolve || typeof client.clientId !== "string" || !client.clientId)
		return false;
	if (client.disabled || client.tokenEndpointAuthMethod !== "none")
		return false;
	// A signed/owned client cannot be downgraded even by a mistaken resolver.
	if (client.accountPubkey || client.ownerBapId || client.clientSecret)
		return false;
	// The resolver gets a frozen copy: it cannot alter the row this decision is about.
	return (
		(await resolve(client.clientId, Object.freeze({ ...client }))) ===
		"standard-public"
	);
}

/**
 * Fail closed: only an enabled client with no Bitcoin key and no owner, that
 * Better Auth can authenticate itself (a client secret or its own registered
 * key set, and a token endpoint method other than "none"), and that the server
 * explicitly classified as "better-auth-client". Such an app can never sign
 * with a Bitcoin key, so it leaves client authentication to Better Auth.
 */
export async function mayLeaveClientAuthenticationToBetterAuth(
	value: unknown,
	resolve?: ResolveOAuthClientAuthentication,
): Promise<boolean> {
	if (!value || typeof value !== "object") return false;
	const client = value as Record<string, unknown>;
	if (!resolve || typeof client.clientId !== "string" || !client.clientId)
		return false;
	if (client.disabled) return false;
	const method = client.tokenEndpointAuthMethod;
	if (typeof method !== "string" || method === "none") return false;
	if (client.accountPubkey || client.ownerBapId) return false;
	if (!client.clientSecret && !client.jwks && !client.jwksUri) return false;
	return (
		(await resolve(client.clientId, Object.freeze({ ...client }))) ===
		"better-auth-client"
	);
}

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

/**
 * The one decision both grants use to skip the Bitcoin signature: the option is
 * set, the request names only the client judged, the stored row is exactly that
 * client, and the row is an explicitly classified unowned public client. With
 * no resolver nothing here is read, so behaviour without the option is unchanged.
 */
export async function standardPublicMayProceed(
	view: TokenRequestView,
	row: unknown,
	resolve?: ResolveOAuthClientAuthentication,
): Promise<boolean> {
	if (!resolve || !row || typeof row !== "object") return false;
	const clientId = (row as Record<string, unknown>).clientId;
	if (typeof clientId !== "string" || !clientId) return false;
	if (!(await requestNamesOnlyThisClient(view, clientId))) return false;
	return mayUseStandardPublicOAuth(row, resolve);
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
		// The body names this client, or names none and a credential does
		// (a Basic header or a client assertion, each checked below).
		const namedInBody = fields.client_id !== undefined;
		if (namedInBody && fields.client_id !== clientId) return false;
		let namedByCredential = false;
		for (const headers of [view.request?.headers, view.headers]) {
			const authorization = headers?.get("authorization");
			if (authorization == null) continue;
			if (basicClientId(authorization) !== clientId) return false;
			namedByCredential = true;
		}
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
				if (ids.length !== (namedInBody ? 1 : 0)) return false;
				if (namedInBody && ids[0] !== clientId) return false;
				const raw = params.getAll("client_assertion");
				if (raw.length > 1) return false;
				assertions.push(...raw);
			}
		}
		if (assertions.length > 0) namedByCredential = true;
		if (!(namedInBody || namedByCredential)) return false;
		return assertions.every((a) => assertionNamesOnly(a, clientId));
	} catch {
		return false;
	}
}

/** The decision for an app the server classified "better-auth-client". */
export async function betterAuthClientMayProceed(
	view: TokenRequestView,
	row: unknown,
	resolve?: ResolveOAuthClientAuthentication,
): Promise<boolean> {
	if (!resolve || !row || typeof row !== "object") return false;
	const clientId = (row as Record<string, unknown>).clientId;
	if (typeof clientId !== "string" || !clientId) return false;
	if (!(await requestActsOnlyAsClient(view, clientId))) return false;
	return mayLeaveClientAuthenticationToBetterAuth(row, resolve);
}
