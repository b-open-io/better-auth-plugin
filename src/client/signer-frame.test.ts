import { afterEach, describe, expect, test } from "bun:test";
import { SigmaIframeSigner } from "./signer";

const g = globalThis as Record<string, unknown>;

afterEach(() => {
	g.window = undefined;
	g.document = undefined;
});

describe("signer iframe", () => {
	test("names Sigma's origin for passkeys and storage access, and sets no sandbox", async () => {
		const frame: Record<string, unknown> = {
			style: {},
			addEventListener: (type: string, fn: () => void) => {
				if (type === "load") queueMicrotask(fn);
			},
		};
		g.window = { addEventListener: () => undefined };
		g.document = {
			createElement: () => frame,
			body: { appendChild: () => undefined },
		};
		const signer = new SigmaIframeSigner("https://auth.example.test");
		await signer.init();
		expect(frame.src).toBe("https://auth.example.test/signer");
		expect(frame.allow).toBe(
			[
				"publickey-credentials-get https://auth.example.test",
				"publickey-credentials-create https://auth.example.test",
				"storage-access https://auth.example.test",
			].join("; "),
		);
		expect(frame.sandbox).toBeUndefined();
	});
});
