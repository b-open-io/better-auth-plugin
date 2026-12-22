/** Trusted server policy. Never return this mode from request-controlled metadata. */
export type ResolveOAuthClientAuthentication = (
	clientId: string,
	client: Readonly<Record<string, unknown>>,
) => Promise<"sigma-signed" | "standard-public" | null>;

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
