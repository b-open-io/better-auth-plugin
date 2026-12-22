import { describe, expect, test } from "bun:test";
import { decodeBasicCredentials } from "@better-auth/core/oauth2";
import {
	assertBasicHeaderNamesThisClient,
	basicClientId,
} from "./basic-header-client.js";

const header = (text: string) =>
	`Basic ${Buffer.from(text, "utf8").toString("base64")}`;

describe("basicClientId reads the header the way Better Auth does", () => {
	test("plus, ampersand, percent and UTF-8 differ from naive decoding", () => {
		// An unescaped "&" ends the value: the library authenticates this as "victim".
		expect(basicClientId(header("victim&x:s"))).toBe("victim");
		expect(basicClientId(header("victim%26x:s"))).toBe("victim&x");
		expect(basicClientId(header("a+b:s"))).toBe("a b");
		expect(basicClientId(header("a%2Bb:s"))).toBe("a+b");
		expect(basicClientId(header("caf\u00e9:s"))).toBe("caf\u00e9");
		expect(basicClientId(header("id:se:cret"))).toBe("id");
	});

	test("what Better Auth refuses is undefined", () => {
		for (const bad of [
			header("nocolon"),
			header(":secret"),
			header("id:"),
			"Basic !!!",
			"Bearer x",
		]) {
			expect(basicClientId(bad)).toBeUndefined();
		}
	});

	test("random headers decode to the same client id as the library", () => {
		const alphabet = "abcXYZ019 +&%=:;/?#@!'()*~\u00e9\u4e2d\ud83d\ude00-_.";
		let seed = 12345;
		const rand = () => {
			seed = (seed * 1103515245 + 12345) & 0x7fffffff;
			return seed;
		};
		const chunk = (n: number) =>
			Array.from(
				{ length: n },
				() => [...alphabet][rand() % [...alphabet].length],
			).join("");
		let compared = 0;
		for (let i = 0; i < 3000; i++) {
			const text = `${chunk(rand() % 8)}${rand() % 3 ? ":" : ""}${chunk(rand() % 8)}`;
			const value = header(text);
			let library: string | undefined;
			try {
				library = decodeBasicCredentials(value).clientId;
			} catch {
				library = undefined;
			}
			expect(basicClientId(value)).toBe(library);
			compared++;
		}
		expect(compared).toBe(3000);
	});
});

describe("assertBasicHeaderNamesThisClient", () => {
	const named = (value: string) => new Headers({ authorization: value });
	test("a header naming another app is refused, including by ampersand", () => {
		expect(() =>
			assertBasicHeaderNamesThisClient(
				named(header("victim&x:s")),
				null,
				"victim&x",
			),
		).toThrow();
		expect(() =>
			assertBasicHeaderNamesThisClient(
				named(header("victim:s")),
				null,
				"victim&x",
			),
		).toThrow();
	});
	test("a header naming this app passes, and no header passes", () => {
		assertBasicHeaderNamesThisClient(
			named(header("victim%26x:s")),
			null,
			"victim&x",
		);
		assertBasicHeaderNamesThisClient(named(header("a%2Bb:s")), null, "a+b");
		assertBasicHeaderNamesThisClient(null, null, "victim");
	});
});
