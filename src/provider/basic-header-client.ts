import { APIError } from "better-auth/api";

/**
 * Better Auth acts as the client named by an `Authorization: Basic` header
 * before the one in the body. The signature this plugin checks belongs to the
 * body's client, so a Basic header naming a different app would let a valid
 * signature for one app authenticate another app's secret. Refuse unless the
 * header names the same client as the body (or there is no Basic header).
 */
export function assertBasicHeaderNamesThisClient(
	headers: Headers | undefined | null,
	requestHeaders: Headers | undefined | null,
	clientId: string,
): void {
	for (const source of [headers, requestHeaders]) {
		const value = source?.get("authorization");
		if (value === null || value === undefined) continue;
		if (!/^basic\s/i.test(value)) continue;
		let named: string | undefined;
		try {
			const decoded = atob(value.replace(/^basic\s+/i, "").trim());
			const separator = decoded.indexOf(":");
			named = decodeURIComponent(
				separator < 0 ? decoded : decoded.slice(0, separator),
			);
		} catch {
			named = undefined;
		}
		if (named !== clientId) {
			throw new APIError("UNAUTHORIZED", {
				error: "invalid_client",
				error_description:
					"The Authorization header names a different client than client_id",
			});
		}
	}
}
