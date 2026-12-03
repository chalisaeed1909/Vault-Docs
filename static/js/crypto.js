/* Client-side Web Crypto API E2EE module matching app/client_crypto.py byte-for-byte. */

const PBKDF2_ITERATIONS = 310000;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function bytesToBase64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < arr.length; i += chunkSize) {
    binary += String.fromCharCode(...arr.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

function base64ToBytes(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToBytes(b64url) {
  let b64 = b64url.replace(/-/g, "+").replace(/_/g, "/");
  while (b64.length % 4 !== 0) b64 += "=";
  return base64ToBytes(b64);
}

function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function randomBytes(len) {
  const buf = new Uint8Array(len);
  crypto.getRandomValues(buf);
  return buf;
}

async function deriveClientSecrets(password, kdfSaltB64) {
  const saltRaw = base64ToBytes(kdfSaltB64);
  const pwKey = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const authSalt = concatBytes(saltRaw, encoder.encode(":vaultdocs-auth-v1"));
  const authBits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: authSalt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    pwKey,
    256
  );
  const authDigest = await crypto.subtle.digest("SHA-256", authBits);
  const authSecret = bytesToBase64(new Uint8Array(authDigest));

  const kekSalt = concatBytes(saltRaw, encoder.encode(":vaultdocs-kek-v1"));
  const kekBits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: kekSalt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    pwKey,
    256
  );
  const kek = await crypto.subtle.importKey(
    "raw",
    kekBits,
    { name: "AES-GCM" },
    false,
    ["encrypt", "decrypt"]
  );

  return { authSecret, kek };
}

async function generateRegistrationMaterial(username, password) {
  const kdfSaltB64 = bytesToBase64(randomBytes(16));
  const { authSecret, kek } = await deriveClientSecrets(password, kdfSaltB64);

  const encPair = await crypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["encrypt", "decrypt"]
  );

  const signPair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );

  const encPubJwk = await crypto.subtle.exportKey("jwk", encPair.publicKey);
  const signPubJwk = await crypto.subtle.exportKey("jwk", signPair.publicKey);

  const encPrivDer = new Uint8Array(await crypto.subtle.exportKey("pkcs8", encPair.privateKey));
  const signPrivDer = new Uint8Array(await crypto.subtle.exportKey("pkcs8", signPair.privateKey));

  const encryptedBundle = await encryptPrivateBundle(username, kek, encPrivDer, signPrivDer);

  return {
    kdf_salt_b64: kdfSaltB64,
    auth_secret: authSecret,
    public_enc_key_jwk: JSON.stringify(encPubJwk),
    public_sign_key_jwk: JSON.stringify(signPubJwk),
    encrypted_private_bundle: encryptedBundle,
  };
}

async function encryptPrivateBundle(username, kek, encPrivDer, signPrivDer) {
  const bundleJson = JSON.stringify({
    enc_priv_pkcs8_b64: bytesToBase64(encPrivDer),
    sign_priv_pkcs8_b64: bytesToBase64(signPrivDer),
  });
  const iv = randomBytes(12);
  const aad = encoder.encode(`vaultdocs-keybundle:${username}`);
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      kek,
      encoder.encode(bundleJson)
    )
  );
  return bytesToBase64(concatBytes(iv, ct));
}

async function unlockPrivateBundle(username, kek, encryptedBundleB64) {
  const raw = base64ToBytes(encryptedBundleB64);
  const iv = raw.slice(0, 12);
  const ct = raw.slice(12);
  const aad = encoder.encode(`vaultdocs-keybundle:${username}`);
  const plainBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: aad },
    kek,
    ct
  );
  const parsed = JSON.parse(decoder.decode(plainBuf));
  const encPrivDer = base64ToBytes(parsed.enc_priv_pkcs8_b64);
  const signPrivDer = base64ToBytes(parsed.sign_priv_pkcs8_b64);

  const encPrivKey = await crypto.subtle.importKey(
    "pkcs8",
    encPrivDer,
    { name: "RSA-OAEP", hash: "SHA-256" },
    true,
    ["decrypt"]
  );
  const signPrivKey = await crypto.subtle.importKey(
    "pkcs8",
    signPrivDer,
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign"]
  );

  return { encPrivKey, signPrivKey, encPrivDer, signPrivDer };
}

async function wrapDekForPublicKey(recipientPubJwkStr, dekBytes) {
  const jwk = JSON.parse(recipientPubJwkStr);
  const pubKey = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "RSA-OAEP", hash: "SHA-256" },
    true,
    ["encrypt"]
  );
  const wrapped = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, pubKey, dekBytes);
  return bytesToBase64(new Uint8Array(wrapped));
}

async function unwrapDekWithPrivateKey(encPrivKey, wrappedDekB64) {
  const wrapped = base64ToBytes(wrappedDekB64);
  const rawDek = await crypto.subtle.decrypt({ name: "RSA-OAEP" }, encPrivKey, wrapped);
  return new Uint8Array(rawDek);
}

async function encryptDocumentPayload({
  docId,
  version,
  title,
  filename,
  mimeType,
  notes,
  plaintextBytes,
  ownerPubEncJwk,
  signerPrivKey,
  existingDekBytes = null,
}) {
  const id = docId || crypto.randomUUID();
  const dekBytes = existingDekBytes || randomBytes(32);
  const aesKey = await crypto.subtle.importKey(
    "raw",
    dekBytes,
    { name: "AES-GCM" },
    false,
    ["encrypt"]
  );

  const ivDoc = randomBytes(12);
  const aadDoc = encoder.encode(`${id}:${version}`);
  const ctDoc = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: ivDoc, additionalData: aadDoc },
      aesKey,
      plaintextBytes
    )
  );
  const blobBytes = concatBytes(ivDoc, ctDoc);

  const metaJson = JSON.stringify({ title, filename, mime_type: mimeType, notes });
  const ivMeta = randomBytes(12);
  const aadMeta = encoder.encode(`${id}:meta:${version}`);
  const ctMeta = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: ivMeta, additionalData: aadMeta },
      aesKey,
      encoder.encode(metaJson)
    )
  );
  const encryptedMetadata = bytesToBase64(concatBytes(ivMeta, ctMeta));

  const ciphertextSha256 = await sha256Hex(blobBytes);
  const metadataSha256 = await sha256Hex(encoder.encode(encryptedMetadata));
  const canonical = encoder.encode(
    `VAULTDOCS:v1:${id}:${version}:${ciphertextSha256}:${metadataSha256}`
  );
  const sigBuf = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    signerPrivKey,
    canonical
  );
  const signatureB64 = bytesToBase64(new Uint8Array(sigBuf));
  const wrappedDekB64 = await wrapDekForPublicKey(ownerPubEncJwk, dekBytes);

  return {
    dekBytes,
    payload: {
      doc_id: id,
      version,
      encrypted_metadata: encryptedMetadata,
      wrapped_dek_b64: wrappedDekB64,
      ciphertext_b64: bytesToBase64(blobBytes),
      ciphertext_sha256: ciphertextSha256,
      metadata_sha256: metadataSha256,
      signature_b64: signatureB64,
    },
  };
}

async function decryptMetadata(dekBytes, docId, version, encryptedMetadataB64) {
  const raw = base64ToBytes(encryptedMetadataB64);
  const iv = raw.slice(0, 12);
  const ct = raw.slice(12);
  const aesKey = await crypto.subtle.importKey("raw", dekBytes, { name: "AES-GCM" }, false, ["decrypt"]);
  const plainBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: encoder.encode(`${docId}:meta:${version}`) },
    aesKey,
    ct
  );
  return JSON.parse(decoder.decode(plainBuf));
}

async function decryptBlobBytes(dekBytes, docId, version, blobBytes) {
  const iv = blobBytes.slice(0, 12);
  const ct = blobBytes.slice(12);
  const aesKey = await crypto.subtle.importKey("raw", dekBytes, { name: "AES-GCM" }, false, ["decrypt"]);
  const plainBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: encoder.encode(`${docId}:${version}`) },
    aesKey,
    ct
  );
  return new Uint8Array(plainBuf);
}

async function verifyDocumentSignatureClient(
  signerPubJwkStr,
  docId,
  version,
  ciphertextSha256,
  metadataSha256,
  signatureB64
) {
  const jwk = JSON.parse(signerPubJwkStr);
  const pubKey = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["verify"]
  );
  const canonical = encoder.encode(
    `VAULTDOCS:v1:${docId}:${version}:${ciphertextSha256}:${metadataSha256}`
  );
  return crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    pubKey,
    base64ToBytes(signatureB64),
    canonical
  );
}

async function wrapDekForShareLink(dekBytes) {
  const linkKeyBytes = randomBytes(32);
  const linkKey = await crypto.subtle.importKey(
    "raw",
    linkKeyBytes,
    { name: "AES-GCM" },
    false,
    ["encrypt"]
  );
  const iv = randomBytes(12);
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: encoder.encode("vaultdocs-sharelink-v1") },
      linkKey,
      dekBytes
    )
  );
  return {
    linkKeyB64Url: bytesToBase64Url(linkKeyBytes),
    wrappedDekByLink: bytesToBase64(concatBytes(iv, ct)),
  };
}

async function unwrapDekFromShareLink(linkKeyB64Url, wrappedDekByLinkB64) {
  const linkKeyBytes = base64UrlToBytes(linkKeyB64Url);
  const linkKey = await crypto.subtle.importKey(
    "raw",
    linkKeyBytes,
    { name: "AES-GCM" },
    false,
    ["decrypt"]
  );
  const raw = base64ToBytes(wrappedDekByLinkB64);
  const iv = raw.slice(0, 12);
  const ct = raw.slice(12);
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: encoder.encode("vaultdocs-sharelink-v1") },
    linkKey,
    ct
  );
  return new Uint8Array(plain);
}

window.VaultCrypto = {
  encoder,
  decoder,
  bytesToBase64,
  base64ToBytes,
  bytesToBase64Url,
  base64UrlToBytes,
  sha256Hex,
  randomBytes,
  deriveClientSecrets,
  generateRegistrationMaterial,
  encryptPrivateBundle,
  unlockPrivateBundle,
  wrapDekForPublicKey,
  unwrapDekWithPrivateKey,
  encryptDocumentPayload,
  decryptMetadata,
  decryptBlobBytes,
  verifyDocumentSignatureClient,
  wrapDekForShareLink,
  unwrapDekFromShareLink,
};
