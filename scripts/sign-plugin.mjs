import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "..");

const KEY_DIR = path.join(os.homedir(), ".config", "portaless");
const PRIVATE_KEY_PATH = path.join(KEY_DIR, "official-plugin-signing.key.pem");
const PUBLIC_KEY_JSON_PATH = path.join(ROOT_DIR, "OFFICIAL_SIGNING_PUBLIC_KEY.json");
const MANIFEST_PATH = path.join(ROOT_DIR, "manifest.json");
const SIGNATURE_PATH = path.join(ROOT_DIR, "plugin-signature.json");

const SIGNED_FILES = [
  "manifest.json",
  "dist/plugin-entry.js",
  "src/forms-engine.ts",
  "src/plugin-entry.ts",
];

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function encodeBase58(bytes) {
  let num = 0n;
  for (const byte of bytes) {
    num = (num << 8n) + BigInt(byte);
  }
  let encoded = "";
  while (num > 0n) {
    const rem = Number(num % 58n);
    num = num / 58n;
    encoded = BASE58_ALPHABET[rem] + encoded;
  }
  for (const byte of bytes) {
    if (byte === 0) encoded = "1" + encoded;
    else break;
  }
  return encoded;
}

function spkiToDidKey(publicKey) {
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  if (
    spkiDer.length !== 44 ||
    !spkiDer.subarray(0, 12).equals(ED25519_SPKI_PREFIX)
  ) {
    throw new Error("La clave pública no es Ed25519 SPKI válida.");
  }
  const rawPubKey = spkiDer.subarray(12);
  const multicodec = Buffer.concat([Buffer.from([0xed, 0x01]), rawPubKey]);
  const multibase = `z${encodeBase58(multicodec)}`;
  return {
    did: `did:key:${multibase}`,
    multibase,
  };
}

function loadOrCreatePrivateKey() {
  if (fs.existsSync(PRIVATE_KEY_PATH)) {
    const pem = fs.readFileSync(PRIVATE_KEY_PATH, "utf8");
    return crypto.createPrivateKey(pem);
  }

  fs.mkdirSync(KEY_DIR, { recursive: true, mode: 0o700 });
  const { privateKey } = crypto.generateKeyPairSync("ed25519");
  const privatePem = privateKey.export({ type: "pkcs8", format: "pem" });
  fs.writeFileSync(PRIVATE_KEY_PATH, privatePem, { mode: 0o600 });
  fs.chmodSync(PRIVATE_KEY_PATH, 0o600);
  console.log(`[sign-plugin] Nueva clave privada oficial generada en ${PRIVATE_KEY_PATH} (0600)`);
  return privateKey;
}

function sha256File(relPath) {
  const absPath = path.join(ROOT_DIR, relPath);
  if (!fs.existsSync(absPath)) {
    throw new Error(`Falta el archivo requerido para firmar: ${relPath} (ejecuta "npm run build" primero).`);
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

function main() {
  const privateKey = loadOrCreatePrivateKey();
  const publicKey = crypto.createPublicKey(privateKey);
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" });
  const { did, multibase } = spkiToDidKey(publicKey);

  const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, "utf8"));
  if (!manifest.publisher || typeof manifest.publisher !== "object") {
    manifest.publisher = { name: "Portaless Official", did };
  } else {
    manifest.publisher.did = did;
  }
  fs.writeFileSync(MANIFEST_PATH, `${JSON.stringify(manifest, null, 2)}\n`, "utf8");

  const nowIso = new Date().toISOString();
  const publicKeyDoc = {
    algorithm: "Ed25519",
    did,
    publicKeyMultibase: multibase,
    publicKeyPem,
    createdAt: nowIso,
  };
  fs.writeFileSync(PUBLIC_KEY_JSON_PATH, `${JSON.stringify(publicKeyDoc, null, 2)}\n`, "utf8");

  const files = {};
  for (const relPath of SIGNED_FILES) {
    files[relPath] = sha256File(relPath);
  }

  const payload = {
    version: 1,
    algorithm: "Ed25519",
    signerDid: did,
    signedAt: nowIso,
    plugin: {
      name: manifest.name,
      version: manifest.version,
      trustTier: manifest.trustTier,
      publisherDid: manifest.publisher.did,
    },
    files,
  };

  const canonical = canonicalStringify(payload);
  const signature = crypto
    .sign(null, Buffer.from(canonical, "utf8"), privateKey)
    .toString("base64");

  const signatureDoc = {
    ...payload,
    signature,
  };
  fs.writeFileSync(SIGNATURE_PATH, `${JSON.stringify(signatureDoc, null, 2)}\n`, "utf8");

  console.log(`[sign-plugin] Firmado ${manifest.name}@${manifest.version} (trustTier=${manifest.trustTier})`);
  console.log(`[sign-plugin] Signer DID: ${did}`);
  console.log(`[sign-plugin] Archivos firmados: ${SIGNED_FILES.join(", ")}`);
}

main();
