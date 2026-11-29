import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "..");

const PUBLIC_KEY_JSON_PATH = path.join(ROOT_DIR, "OFFICIAL_SIGNING_PUBLIC_KEY.json");
const MANIFEST_PATH = path.join(ROOT_DIR, "manifest.json");
const SIGNATURE_PATH = path.join(ROOT_DIR, "plugin-signature.json");

const REQUIRED_FILES = [
  "manifest.json",
  "dist/plugin-entry.js",
  "src/forms-engine.ts",
  "src/plugin-entry.ts",
];

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function decodeBase58(str) {
  let num = 0n;
  for (const ch of str) {
    const idx = BASE58_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new Error(`Carácter Base58 inválido en did:key: "${ch}"`);
    }
    num = num * 58n + BigInt(idx);
  }
  const bytes = [];
  while (num > 0n) {
    bytes.unshift(Number(num & 0xffn));
    num >>= 8n;
  }
  for (const ch of str) {
    if (ch === "1") bytes.unshift(0);
    else break;
  }
  return Buffer.from(bytes);
}

function didKeyToRawEd25519(did) {
  if (typeof did !== "string" || !did.startsWith("did:key:z")) {
    throw new Error(`Formato did:key inválido: "${did}"`);
  }
  const decoded = decodeBase58(did.slice("did:key:z".length));
  if (decoded.length !== 34 || decoded[0] !== 0xed || decoded[1] !== 0x01) {
    throw new Error("El did:key no corresponde a una clave pública Ed25519 (multicodec 0xed01).");
  }
  return decoded.subarray(2);
}

function sha256File(relPath) {
  const absPath = path.join(ROOT_DIR, relPath);
  if (!fs.existsSync(absPath)) {
    throw new Error(`Archivo firmado faltante: ${relPath}`);
  }
  const bytes = fs.readFileSync(absPath);
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

function canonicalStringify(value) {
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalStringify(item)).join(",")}]`;
  }
  if (value !== null && typeof value === "object") {
    const keys = Object.keys(value).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

export function verifyPluginSignature(rootDir = ROOT_DIR) {
  const pubDoc = JSON.parse(
    fs.readFileSync(path.join(rootDir, "OFFICIAL_SIGNING_PUBLIC_KEY.json"), "utf8")
  );
  const manifest = JSON.parse(
    fs.readFileSync(path.join(rootDir, "manifest.json"), "utf8")
  );
  const sigDoc = JSON.parse(
    fs.readFileSync(path.join(rootDir, "plugin-signature.json"), "utf8")
  );

  if (sigDoc.algorithm !== "Ed25519" || pubDoc.algorithm !== "Ed25519") {
    throw new Error("Algoritmo de firma no soportado (se requiere Ed25519).");
  }

  const publicKey = crypto.createPublicKey(pubDoc.publicKeyPem);
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  if (
    spkiDer.length !== 44 ||
    !spkiDer.subarray(0, 12).equals(ED25519_SPKI_PREFIX)
  ) {
    throw new Error("Clave pública PEM inválida para Ed25519.");
  }

  const rawFromPem = spkiDer.subarray(12);
  const rawFromDid = didKeyToRawEd25519(pubDoc.did);
  if (!rawFromPem.equals(rawFromDid)) {
    throw new Error("El did:key de OFFICIAL_SIGNING_PUBLIC_KEY.json no coincide con publicKeyPem.");
  }

  if (manifest.publisher?.did !== pubDoc.did) {
    throw new Error(
      `publisher.did (${manifest.publisher?.did}) no coincide con la clave oficial (${pubDoc.did}).`
    );
  }
  if (sigDoc.signerDid !== pubDoc.did) {
    throw new Error(
      `signerDid (${sigDoc.signerDid}) no coincide con la clave oficial (${pubDoc.did}).`
    );
  }

  if (
    sigDoc.plugin?.name !== manifest.name ||
    sigDoc.plugin?.version !== manifest.version ||
    sigDoc.plugin?.trustTier !== manifest.trustTier ||
    sigDoc.plugin?.publisherDid !== manifest.publisher?.did
  ) {
    throw new Error("Los metadatos del manifiesto (incluyendo trustTier) no coinciden con la firma.");
  }

  for (const relPath of REQUIRED_FILES) {
    const expectedHash = sigDoc.files?.[relPath];
    if (!expectedHash) {
      throw new Error(`Falta digest en plugin-signature.json para ${relPath}`);
    }
    const absPath = path.join(rootDir, relPath);
    if (!fs.existsSync(absPath)) {
      throw new Error(`Archivo firmado faltante: ${relPath}`);
    }
    const actualHash = crypto
      .createHash("sha256")
      .update(fs.readFileSync(absPath))
      .digest("hex");
    if (actualHash !== expectedHash) {
      throw new Error(`Hash SHA-256 inválido para ${relPath}: esperado ${expectedHash}, actual ${actualHash}`);
    }
  }

  const payload = {
    version: sigDoc.version,
    algorithm: sigDoc.algorithm,
    signerDid: sigDoc.signerDid,
    signedAt: sigDoc.signedAt,
    plugin: sigDoc.plugin,
    files: sigDoc.files,
  };
  const canonical = canonicalStringify(payload);
  const signatureBytes = Buffer.from(sigDoc.signature, "base64");

  const valid = crypto.verify(
    null,
    Buffer.from(canonical, "utf8"),
    publicKey,
    signatureBytes
  );
  if (!valid) {
    throw new Error("Firma criptográfica Ed25519 inválida.");
  }

  return {
    valid: true,
    did: pubDoc.did,
    trustTier: manifest.trustTier,
    filesVerified: REQUIRED_FILES.length,
  };
}

const isDirectRun =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectRun) {
  try {
    const result = verifyPluginSignature(ROOT_DIR);
    console.log(
      `[verify-signature] OK: ${result.filesVerified} archivos verificados con ${result.did} (trustTier=${result.trustTier})`
    );
  } catch (err) {
    console.error(`[verify-signature] ERROR: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
