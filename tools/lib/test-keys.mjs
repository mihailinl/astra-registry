// The TEST-ONLY keys under tools/testkeys/, derived from their seed phrases.
//
// THESE ARE NOT PRODUCTION KEYS. Their private halves are committed on
// purpose (tools/testkeys/README.md), and a release build of the daemon cannot
// trust them.
//
// One module of its own, and not tools/testkeys/regenerate.mjs where they were
// written first, because three signers load a TEST key for `--test-key`
// (tools/signer/run.mjs, bot/sign-index.mjs, tools/sign-revocations.mjs) and
// the first runs in the job that holds the index signing key. Whatever that
// job imports is TRUST-31's trust root, and a change to it waits for an
// operator; the signed-set vector generator is not signing code and has no
// business there. regenerate.mjs re-exports all of this for its readers.
//
// Nothing here reads the environment, a file or the network: a key is
// SHA-256(phrase), wrapped as PKCS#8.

import crypto from "node:crypto";

/** The two roots `astra-daemon` compiles in under `insecure-test-trust-roots`. */
export const TEST_ROOTS = [
  {
    key_id: "TEST-ONLY-DO-NOT-TRUST-root-a",
    role: "active",
    seed_phrase: "astra-registry TEST-ONLY root key A - NOT FOR PRODUCTION",
  },
  {
    key_id: "TEST-ONLY-DO-NOT-TRUST-root-b",
    role: "reserve",
    seed_phrase:
      "astra-registry TEST-ONLY root key B (reserve) - NOT FOR PRODUCTION",
  },
];

/**
 * Everything else the fixtures need. **None of these is a root** — the daemon
 * has never heard of them.
 *
 * - the two `index` keys are what a root-signed `trust.json` delegates index
 *   signing to, with a deliberate 30-day overlap so the rotation window itself
 *   is exercised (3.2 consumes them);
 * - `stranger` is a well-formed Ed25519 key that signs a syntactically perfect
 *   `trust.json` which must still be rejected, because rejection has to come
 *   from *whose* key it is and nothing else.
 */
export const TEST_OTHER_KEYS = [
  {
    key_id: "TEST-ONLY-DO-NOT-TRUST-index-2026a",
    role: "index",
    seed_phrase: "astra-registry TEST-ONLY index key 2026a - NOT FOR PRODUCTION",
  },
  {
    key_id: "TEST-ONLY-DO-NOT-TRUST-index-2026b",
    role: "index",
    seed_phrase: "astra-registry TEST-ONLY index key 2026b - NOT FOR PRODUCTION",
  },
  {
    key_id: "TEST-ONLY-DO-NOT-TRUST-stranger",
    role: "not-a-root",
    seed_phrase: "astra-registry TEST-ONLY stranger key - NOT A ROOT",
  },
];

export const TEST_KEYS = [...TEST_ROOTS, ...TEST_OTHER_KEYS];

// PKCS#8 prefix for a raw Ed25519 seed: SEQUENCE { 0, AlgId(1.3.101.112),
// OCTET STRING { OCTET STRING (32) } }. Node has no "import a raw Ed25519 seed"
// API, so we wrap it ourselves rather than take a dependency.
const PKCS8_ED25519_PREFIX = Buffer.from(
  "302e020100300506032b657004220420",
  "hex",
);

/** @param {string} phrase */
export function deriveTestRoot(phrase) {
  const seed = crypto.createHash("sha256").update(phrase, "utf8").digest();
  const privateKey = crypto.createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
  const spki = crypto
    .createPublicKey(privateKey)
    .export({ format: "der", type: "spki" });
  const publicRaw = spki.subarray(spki.length - 32);
  return {
    seed,
    privateKey,
    publicRaw,
    publicKeyB64: publicRaw.toString("base64"),
    fingerprint: crypto.createHash("sha256").update(publicRaw).digest("hex"),
  };
}

/** Load one test key's signing key: its spec and its derived halves. */
export function loadTestRoot(keyId) {
  const spec = TEST_KEYS.find((r) => r.key_id === keyId);
  if (!spec) {
    throw new Error(
      `unknown test key ${JSON.stringify(keyId)}; known: ${TEST_KEYS.map((r) => r.key_id).join(", ")}`,
    );
  }
  return { ...spec, ...deriveTestRoot(spec.seed_phrase) };
}

