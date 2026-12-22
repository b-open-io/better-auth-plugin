import { describe, expect, test } from "bun:test";
import {
	addressForNewUser,
	claimsForHost,
	type LinkingRules,
	type ResolvableUser,
	resolveSigmaUser,
	SigmaAccountNotLinkedError,
	verifiedEmail,
} from "./user-resolution.js";

const local = (emailVerified: boolean | null): ResolvableUser => ({
	id: "local-1",
	emailVerified,
});

function deps(opts: {
	owner?: ResolvableUser | null;
	byEmail?: ResolvableUser | null;
	linking?: LinkingRules;
	/** The Sigma account id the user found by address already has. */
	theirs?: string | null;
}) {
	const calls: string[] = [];
	return {
		calls,
		deps: {
			findByAccount: async () => {
				calls.push("account");
				return opts.owner ?? null;
			},
			findByEmail: async () => {
				calls.push("email");
				return opts.byEmail ?? null;
			},
			sigmaAccountOf: async () => {
				calls.push("theirs");
				return opts.theirs ?? null;
			},
			linking: opts.linking,
		},
	};
}

describe("verifiedEmail", () => {
	test("only a strict true counts", () => {
		const base = { sub: "s", email: "a@b.co" };
		expect(verifiedEmail({ ...base, email_verified: true })).toBe("a@b.co");
		for (const v of [false, undefined, null, "true", 1, "yes", {}, []]) {
			expect(verifiedEmail({ ...base, email_verified: v })).toBeNull();
		}
	});
	test("missing or malformed address is no identifier", () => {
		for (const email of [undefined, null, "", "nope"]) {
			expect(
				verifiedEmail({
					sub: "s",
					email: email as never,
					email_verified: true,
				}),
			).toBeNull();
		}
	});
});

describe("resolveSigmaUser", () => {
	test("the linked account decides first and email is not consulted", async () => {
		const { deps: d, calls } = deps({
			owner: { id: "owner", emailVerified: true },
			byEmail: local(true),
		});
		const r = await resolveSigmaUser(d, {
			sub: "s",
			email: "a@b.co",
			email_verified: true,
		});
		expect(r.user?.id).toBe("owner");
		expect(r.matchedBy).toBe("account");
		expect(calls).toEqual(["account"]);
	});

	test("an unverified address never finds a user", async () => {
		for (const v of [false, undefined, "true", 1]) {
			const { deps: d, calls } = deps({ byEmail: local(true) });
			const r = await resolveSigmaUser(d, {
				sub: "s",
				email: "a@b.co",
				email_verified: v,
			});
			expect(r.user).toBeNull();
			expect(calls).toEqual(["account"]);
		}
	});

	test("a verified address links a verified local user", async () => {
		const { deps: d } = deps({ byEmail: local(true) });
		const r = await resolveSigmaUser(d, {
			sub: "s",
			email: "a@b.co",
			email_verified: true,
		});
		expect(r.user?.id).toBe("local-1");
		expect(r.matchedBy).toBe("email");
	});

	test("Better Auth linking rules are followed", async () => {
		const claims = { sub: "s", email: "a@b.co", email_verified: true };
		const blocked: Array<[LinkingRules, ResolvableUser]> = [
			[{ enabled: false }, local(true)],
			[{ disableImplicitLinking: true }, local(true)],
			[{}, local(false)],
			[{}, local(null)],
			[{ requireLocalEmailVerified: true }, local(false)],
		];
		for (const [linking, user] of blocked) {
			const { deps: d } = deps({ byEmail: user, linking });
			await expect(resolveSigmaUser(d, claims)).rejects.toBeInstanceOf(
				SigmaAccountNotLinkedError,
			);
		}
		const { deps: ok } = deps({
			byEmail: local(false),
			linking: { requireLocalEmailVerified: false },
		});
		expect((await resolveSigmaUser(ok, claims)).user?.id).toBe("local-1");
	});

	test("no match at all is a new user", async () => {
		const { deps: d } = deps({});
		const r = await resolveSigmaUser(d, {
			sub: "s",
			email: "a@b.co",
			email_verified: true,
		});
		expect(r).toEqual({ user: null, matchedBy: null });
	});
});

describe("addressForNewUser", () => {
	test("verified address is stored as verified", () => {
		expect(
			addressForNewUser(
				{ sub: "s", email: "a@b.co", email_verified: true },
				"s@sigma.local",
			),
		).toEqual({ email: "a@b.co", emailVerified: true });
	});
	test("anything else gets the synthetic address, unverified", () => {
		for (const claims of [
			{ sub: "s", email: "a@b.co", email_verified: false },
			{ sub: "s", email: "a@b.co" },
			{ sub: "s" },
		]) {
			expect(addressForNewUser(claims, "s@sigma.local")).toEqual({
				email: "s@sigma.local",
				emailVerified: false,
			});
		}
	});

	test("a user that already has a different Sigma account is never linked by address", async () => {
		const user = { id: "u1", emailVerified: true };
		const mine = deps({ byEmail: user, theirs: "mine" });
		expect(
			(
				await resolveSigmaUser(mine.deps, {
					sub: "mine",
					email: "a@b.co",
					email_verified: true,
				})
			).user,
		).toEqual(user);
		const other = deps({ byEmail: user, theirs: "someone-else" });
		await expect(
			resolveSigmaUser(other.deps, {
				sub: "mine",
				email: "a@b.co",
				email_verified: true,
			}),
		).rejects.toBeInstanceOf(SigmaAccountNotLinkedError);
	});

	test("a verified address is lower-cased once", () => {
		expect(
			verifiedEmail({ sub: "s", email: "A@B.Co", email_verified: true }),
		).toBe("a@b.co");
	});

	test("host claims always carry a string email; the raw unverified one is separate", () => {
		const raw = { sub: "s", email: "A@b.co", email_verified: false };
		const out = claimsForHost(raw, "s@sigma.identity");
		expect(out).toMatchObject({
			email: "s@sigma.identity",
			email_verified: false,
			unverified_email: "A@b.co",
		});
		expect(claimsForHost({ sub: "s" }, "s@sigma.identity").email).toBe(
			"s@sigma.identity",
		);
		expect(
			claimsForHost({ sub: "s", email: "A@b.co", email_verified: true }, "p"),
		).toMatchObject({
			email: "a@b.co",
			email_verified: true,
		});
	});
});
