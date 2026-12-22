import { SIGMA_PROVIDER_ID } from "./account-record.js";

/** Better Auth's account-linking switches that decide an implicit link. */
export interface LinkingRules {
	enabled?: boolean;
	disableImplicitLinking?: boolean;
	requireLocalEmailVerified?: boolean;
}

/** The claims a callback may use to find a person. */
export interface SigmaIdentityClaims {
	sub: string;
	email?: string | null;
	email_verified?: unknown;
}

export interface ResolvableUser {
	id: string;
	emailVerified?: boolean | null;
}

export interface ResolutionDeps<U extends ResolvableUser> {
	/** The user that owns the Sigma account row for this subject, if any. */
	findByAccount(accountId: string): Promise<U | null>;
	findByEmail(email: string): Promise<U | null>;
	/**
	 * The placeholder address earlier releases stored for a person Sigma had no
	 * address for. Looked up last, under the same linking rules as any address,
	 * so people created by an earlier release are found again.
	 */
	syntheticEmail?: string;
	linking?: LinkingRules;
}

/** A user with this address exists but Better Auth's rules do not allow linking it. */
export class SigmaAccountNotLinkedError extends Error {
	override readonly name = "SigmaAccountNotLinkedError";
	readonly code = "ACCOUNT_NOT_LINKED";
	constructor() {
		super(
			"A user with this email exists but the Sigma account is not linked to it",
		);
	}
}

/**
 * The address Sigma vouches for: present, shaped like an address, and
 * `email_verified` strictly `true`. Anything else is not an identifier.
 */
export function verifiedEmail(claims: SigmaIdentityClaims): string | null {
	const email = claims.email;
	if (
		claims.email_verified !== true ||
		typeof email !== "string" ||
		!email.includes("@")
	) {
		return null;
	}
	return email;
}

/**
 * Find the user for a Sigma sign-in. The linked Sigma account decides first.
 * An address is used only when Sigma says it is verified, and a user found that
 * way is linked only when Better Auth's own rules allow an implicit link
 * (linking enabled, implicit linking not disabled, local email verified unless
 * the host turned that requirement off). Otherwise it throws
 * SigmaAccountNotLinkedError instead of attaching to someone else's account.
 */
export async function resolveSigmaUser<U extends ResolvableUser>(
	deps: ResolutionDeps<U>,
	claims: SigmaIdentityClaims,
): Promise<{ user: U | null; matchedBy: "account" | "email" | null }> {
	const owner = await deps.findByAccount(claims.sub);
	if (owner) return { user: owner, matchedBy: "account" };

	const email = verifiedEmail(claims);
	let byEmail = email ? await deps.findByEmail(email) : null;
	if (!byEmail && deps.syntheticEmail) {
		byEmail = await deps.findByEmail(deps.syntheticEmail);
	}
	if (!byEmail) return { user: null, matchedBy: null };

	const rules = deps.linking ?? {};
	const requireLocal = rules.requireLocalEmailVerified ?? true;
	if (
		rules.enabled === false ||
		rules.disableImplicitLinking === true ||
		(requireLocal && byEmail.emailVerified !== true)
	) {
		throw new SigmaAccountNotLinkedError();
	}
	return { user: byEmail, matchedBy: "email" };
}

/**
 * The address to store on a user this callback creates: the verified address,
 * else a synthetic one. An address Sigma did not verify is never stored, so it
 * can neither squat another person's email nor be mistaken for verified.
 */
export function addressForNewUser(
	claims: SigmaIdentityClaims,
	synthetic: string,
): { email: string; emailVerified: boolean } {
	const email = verifiedEmail(claims);
	return email
		? { email, emailVerified: true }
		: { email: synthetic, emailVerified: false };
}

export { SIGMA_PROVIDER_ID };

/**
 * The claims handed to host callbacks. `email` is set only for a verified
 * address; an unverified one is moved to `unverified_email`, so a callback that
 * looks a person up by `email` finds nobody instead of the wrong person.
 */
export function claimsForHost<C extends SigmaIdentityClaims>(
	claims: C,
): Omit<C, "email"> & { email?: string; unverified_email?: string } {
	const { email, ...rest } = claims;
	const verified = verifiedEmail(claims);
	if (verified) return { ...rest, email: verified };
	return typeof email === "string" && email
		? { ...rest, unverified_email: email }
		: { ...rest };
}
