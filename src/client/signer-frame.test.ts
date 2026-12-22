import { afterEach, describe, expect, test } from "bun:test";
import { SigmaIframeSigner } from "./signer";
import { signerFrameAllow } from "./signer-frame";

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

	test("the default CWI signer gets the same allow value", async () => {
		const frame: Record<string, unknown> = {
			style: {},
			setAttribute: () => undefined,
			addEventListener: () => undefined,
		};
		g.window = { addEventListener: () => undefined };
		g.document = {
			createElement: () => frame,
			body: { appendChild: () => undefined },
		};
		const { SigmaCWISigner } = await import("./sigma-cwi");
		const signer = new SigmaCWISigner("https://auth.example.test");
		void signer.init().catch(() => undefined);
		expect(frame.allow).toBe(signerFrameAllow("https://auth.example.test"));
		expect(frame.sandbox).toBeUndefined();
	});
});
