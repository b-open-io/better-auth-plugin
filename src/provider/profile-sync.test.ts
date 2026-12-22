import { beforeEach, describe, expect, test } from "bun:test";
import {
	resetProfileSchemaVerification,
	type SigmaProviderOptions,
	sigmaProvider,
} from "./index.js";

const REQUIRED = [
	"bap_id",
	"user_id",
	"name",
	"image",
	"account_pubkey",
	"is_primary",
];

function setup(options: Partial<SigmaProviderOptions>) {
	const queries: string[] = [];
	const updates: Record<string, unknown>[] = [];
	const pool = {
		query: async (sql: string) => {
			queries.push(sql);
			if (sql.includes("information_schema")) {
				return { rows: REQUIRED.map((column_name) => ({ column_name })) };
			}
			return {
				rows: [
					{
						bap_id: "bap-a",
						name: "Identity A",
						image: "https://img.example/a.png",
						account_pubkey: null,
					},
				],
			};
		},
	};
	const plugin = sigmaProvider({
		getPool: () => pool as never,
		...options,
	});
	const hook = plugin.hooks?.after?.find((h) =>
		h.matcher({ path: "/oauth2/token" } as never),
	);
	if (!hook) throw new Error("expected the token after hook");
	const run = () =>
		hook.handler({
			path: "/oauth2/token",
			body: { grant_type: "authorization_code" },
			context: {
				returned: { access_token: "token-a" },
				adapter: {
					findMany: async () => [
						{ userId: "user-1", referenceId: "bap-a", clientId: "app" },
					],
					update: async (input: { update: Record<string, unknown> }) => {
						updates.push(input.update);
						return null;
					},
				},
			},
		} as never);
	return { run, queries, updates };
}

describe("profile copy onto the user row", () => {
	beforeEach(resetProfileSchemaVerification);

	test("by default the identity's name and image are copied, as in every earlier release", async () => {
		const { run, updates } = setup({});
		await run();
		expect(updates).toHaveLength(1);
		expect(updates[0]).toMatchObject({
			name: "Identity A",
			image: "https://img.example/a.png",
		});
	});

	test("syncProfileToUser: false writes nothing to the user row and reads no profile", async () => {
		const { run, updates, queries } = setup({ syncProfileToUser: false });
		await run();
		expect(updates).toEqual([]);
		expect(queries).toEqual([]);
	});

	test("syncProfileToUser: true behaves as the default", async () => {
		const { run, updates } = setup({ syncProfileToUser: true });
		await run();
		expect(updates).toHaveLength(1);
	});
});
