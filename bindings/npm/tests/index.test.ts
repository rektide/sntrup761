import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

// The Node entry (pkg/node.js) asynchronously reads the wasm and auto-initializes
// the web glue at import, so no init() is needed for these tests. It's
// pure ESM — the package ships no CommonJS.
const here = dirname(fileURLToPath(import.meta.url));
const glue = resolve(here, "..", "pkg", "node.js");
const {
	sizes,
	generateKey,
	generateKeyFromSeed,
	derivePublicKey,
	generateCompressedSecretKey,
	expandCompressedSecretKey,
	encapsulate,
	encapsulateDeterministic,
	decapsulate,
	decapsulateCompressed,
	// The default export (`init`): the nodejs glue auto-initializes, so this is
	// a callable no-op in Node. Importing it as a named property because the glue
	// normalizer makes module.exports callable (the function itself carries the
	// named exports as own properties). Locks in the portability contract:
	// `import init, { generateKey }; await init(); generateKey()` works everywhere.
	default: init,
	WasmKeyPair,
	WasmEncapsulation,
} = await import(glue);

const S = sizes();

/** Load a KAT hex file as a Uint8Array. */
function hex(name: string): Uint8Array {
	const h = readFileSync(resolve(here, "../../../tests/data", name), "utf8").replace(
		/\s/g,
		"",
	);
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

	it("returns generated result records", () => {
		const keyPair = generateKey();
		expect(keyPair).toBeInstanceOf(WasmKeyPair);
		expect(keyPair.publicKey).toBe(keyPair.publicKey);

		const result = encapsulate(keyPair.publicKey);
		expect(result).toBeInstanceOf(WasmEncapsulation);
		expect(result.sharedSecret).toBe(result.sharedSecret);
	});

	it("keeps extracted arrays usable after explicit disposal", () => {
		const keyPair = generateKey();
		const { publicKey, secretKey } = keyPair;
		keyPair.free();
		expect(publicKey.length).toBe(S.publicKey);
		expect(secretKey.length).toBe(S.secretKey);

		const result = encapsulate(publicKey);
		const { ciphertext, sharedSecret } = result;
		result.free();
		expect(ciphertext.length).toBe(S.ciphertext);
		expect(sharedSecret.length).toBe(S.sharedSecret);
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

describe("deterministic key generation", () => {
	it("same seed yields same keypair; different seed yields different pk", () => {
		const seedA = new Uint8Array(32).fill(0xab);
		const seedB = new Uint8Array(32).fill(0xcd);
		const a = generateKeyFromSeed(seedA);
		const b = generateKeyFromSeed(seedA);
		expect(a.publicKey).toEqual(b.publicKey);
		expect(a.secretKey).toEqual(b.secretKey);
		const c = generateKeyFromSeed(seedB);
		expect(a.publicKey).not.toEqual(c.publicKey);
	});
});

describe("derivePublicKey", () => {
	it("extracts the pk embedded in the sk", () => {
		const { publicKey, secretKey } = generateKey();
		expect(derivePublicKey(secretKey)).toEqual(publicKey);
	});

	it("the derived pk round-trips through encapsulate/decapsulate", () => {
		const { publicKey, secretKey } = generateKey();
		const pk = derivePublicKey(secretKey);
		const { ciphertext, sharedSecret } = encapsulate(pk);
		expect(decapsulate(secretKey, ciphertext)).toEqual(sharedSecret);
	});
});

describe("deterministic encapsulation", () => {
	it("same pk + seed yield same ciphertext and shared secret", () => {
		const { publicKey } = generateKey();
		const seed = new Uint8Array(32).fill(0x42);
		const a = encapsulateDeterministic(publicKey, seed);
		const b = encapsulateDeterministic(publicKey, seed);
		expect(a.ciphertext).toEqual(b.ciphertext);
		expect(a.sharedSecret).toEqual(b.sharedSecret);
		expect(decapsulate(generateKeyFromSeed(seed).secretKey, a.ciphertext)).not.toEqual(
			a.sharedSecret,
		);
	});
});

describe("compressed decapsulation key", () => {
	it("expand -> encapsulate -> decapsulate matches", () => {
		const csk = generateCompressedSecretKey();
		expect(csk.length).toBe(S.compressedSecretKey);
		const { publicKey, secretKey } = expandCompressedSecretKey(csk);
		const { ciphertext, sharedSecret } = encapsulate(publicKey);
		expect(decapsulate(secretKey, ciphertext)).toEqual(sharedSecret);
		expect(decapsulateCompressed(csk, ciphertext)).toEqual(sharedSecret);
	});

	it("expand is deterministic", () => {
		const csk = generateCompressedSecretKey();
		const a = expandCompressedSecretKey(csk);
		const b = expandCompressedSecretKey(csk);
		expect(a.publicKey).toEqual(b.publicKey);
		expect(a.secretKey).toEqual(b.secretKey);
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
