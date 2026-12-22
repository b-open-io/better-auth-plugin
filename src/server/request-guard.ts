/**
 * Guards for the callback routes, which turn a posted authorization code into
 * a signed-in session. A page on another site must not be able to post a code
 * it obtained for ITS OWN Sigma account and sign the visitor into it.
 *
 * - The body must be JSON. A cross-site form or `text/plain` post (a "simple"
 *   request, sent without a preflight) is refused.
 * - A browser always sends `Origin` on a POST. If it is present it must be the
 *   app's own origin.
 */

interface HeaderSource {
	headers: { get(name: string): string | null };
}

function originOf(value: string): string | null {
	try {
		const origin = new URL(value).origin;
		return origin === "null" ? null : origin;
	} catch {
		return null;
	}
}

/** A refusal Response, or null when the request may proceed. */
export function refuseNonJson(request: HeaderSource): Response | null {
	const type = request.headers.get("content-type")?.toLowerCase() ?? "";
	if (type.split(";")[0]?.trim() === "application/json") return null;
	return Response.json(
		{
			error: "Unsupported media type",
			message: "Send the callback as application/json",
		},
		{ status: 415 },
	);
}

/**
 * Refuse a request whose `Origin` is not one of the app's own origins.
 * `ownOrigins` are the origins the handler already derives for the redirect URI.
 */
export function refuseForeignOrigin(
	request: HeaderSource,
	ownOrigins: readonly string[],
): Response | null {
	const sent = request.headers.get("origin");
	if (sent === null) return null;
	const sentOrigin = originOf(sent);
	const allowed = ownOrigins
		.map(originOf)
		.filter((o): o is string => o !== null);
	if (sentOrigin && allowed.includes(sentOrigin)) return null;
	return Response.json(
		{
			error: "Forbidden",
			message: "The callback was posted from another origin",
		},
		{ status: 403 },
	);
}
