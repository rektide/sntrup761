import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

// The Node entry (pkg/node.js) auto-initializes the web glue's wasm via
// initSync + node:fs at import, so no init() is needed for these tests. It's
// pure ESM — the package ships no CommonJS.
const here = dirname(fileURLToPath(import.meta.url));
const glue = resolve(here, "..", "pkg", "node.js");
const {
	sizes,
	generateKey,
	encapsulate,
	decapsulate,
	// The default export (`init`): the nodejs glue auto-initializes, so this is
	// a callable no-op in Node. Importing it as a named property because the glue
	// normalizer makes module.exports callable (the function itself carries the
	// named exports as own properties). Locks in the portability contract:
	// `import init, { generateKey }; await init(); generateKey()` works everywhere.
	default: init,
} = await import(glue);

const S = sizes();

/** Load a KAT hex file as a Uint8Array. */
function hex(name: string): Uint8Array {
	const h = readFileSync(resolve(here, "data", name), "utf8").replace(/\s/g, "");
	return new Uint8Array(Buffer.from(h, "hex"));
}

// ---------------------------------------------------------------------------
// KAT decapsulation (IETF draft-josefsson-ntruprime-streamlined-00)
// ---------------------------------------------------------------------------

describe("KAT decapsulation", () => {
	for (const n of [0, 1] as const) {
		it(`kat${n}: decapsulate(sk, ct) === ss`, () => {
			const sk = hex(`kat${n}_sk.hex`);
			const ct = hex(`kat${n}_ct.hex`);
			const ss = hex(`kat${n}_ss.hex`);
			expect(sk.length).toBe(S.secretKey);
			expect(ct.length).toBe(S.ciphertext);
			expect(ss.length).toBe(S.sharedSecret);
			expect(decapsulate(sk, ct)).toEqual(ss);
		});
	}
});

// ---------------------------------------------------------------------------
// Round-trip and KEM properties (mirrors upstream tests/mod.rs)
// ---------------------------------------------------------------------------

describe("keygen / encapsulate / decapsulate round-trip", () => {
	it("shared secrets match", () => {
		const { publicKey, secretKey } = generateKey();
		const { ciphertext, sharedSecret } = encapsulate(publicKey);
		expect(decapsulate(secretKey, ciphertext)).toEqual(sharedSecret);
	});
});

describe("implicit rejection (IND-CCA2)", () => {
	it("corrupted ciphertext yields a different but valid key", () => {
		const { publicKey, secretKey } = generateKey();
		const { ciphertext, sharedSecret } = encapsulate(publicKey);
		const bad = new Uint8Array(ciphertext);
		bad[0] ^= 0xff;
		bad[100] ^= 0x42;
		const ss = decapsulate(secretKey, bad);
		expect(ss.length).toBe(S.sharedSecret);
		expect(ss).not.toEqual(sharedSecret);
		// deterministic for the same corrupted ct + sk
		expect(decapsulate(secretKey, bad)).toEqual(ss);
	});
});

describe("wrong secret key", () => {
	it("produces a different shared secret", () => {
		const { publicKey: pk1 } = generateKey();
		const { secretKey: sk2 } = generateKey();
		const { ciphertext, sharedSecret } = encapsulate(pk1);
		expect(decapsulate(sk2, ciphertext)).not.toEqual(sharedSecret);
	});
});

describe("constant-time decapsulation", () => {
	it("always returns SHARED_SECRET_SIZE bytes, even for garbage", () => {
		const { publicKey, secretKey } = generateKey();
		const { ciphertext } = encapsulate(publicKey);
		expect(decapsulate(secretKey, ciphertext).length).toBe(S.sharedSecret);
		const garbage = new Uint8Array(S.ciphertext).fill(0xab);
		expect(decapsulate(secretKey, garbage).length).toBe(S.sharedSecret);
	});
});

describe("sizes", () => {
	it("reports the canonical byte sizes", () => {
		expect(S).toEqual({
			publicKey: 1158,
			secretKey: 1763,
			ciphertext: 1039,
			sharedSecret: 32,
			compressedSecretKey: 32,
		});
	});
});

describe("init (portability contract)", () => {
	it("default export is a callable no-op; functions work after await init()", async () => {
		expect(typeof init).toBe("function");
		await expect(init()).resolves.toBeUndefined();
		const { publicKey } = generateKey();
		expect(publicKey.length).toBe(S.publicKey);
	});
});
