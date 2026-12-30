async (inputBase64) => {
  if (!globalThis.crypto?.subtle) {
    throw new Error("Web Crypto is unavailable; a supported secure context is required.");
  }
  const input = Uint8Array.from(atob(inputBase64), character => character.charCodeAt(0));
  const toBase64 = buffer => {
    const bytes = new Uint8Array(buffer);
    let text = "";
    for (let offset = 0; offset < bytes.length; offset += 32768) {
      text += String.fromCharCode(...bytes.subarray(offset, offset + 32768));
    }
    return btoa(text);
  };
  const equal = (first, second) => {
    const a = new Uint8Array(first), b = new Uint8Array(second);
    return a.length === b.length && a.every((value, index) => value === b[index]);
  };
  const require = (condition, message) => {
    if (!condition) throw new Error(message);
  };
  const rejected = async action => {
    try {
      await action();
    } catch (error) {
      if (error.name !== "OperationError") throw error;
      return true;
    }
    throw new Error("Unauthenticated plaintext was returned!");
  };
  // The non-extractable key stays inside this runtime and is never returned.
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const aad = new TextEncoder().encode("local-webcrypto:file:v1");
  const parameters = { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 };
  const ciphertext = await crypto.subtle.encrypt(parameters, key, input);
  const recovered = await crypto.subtle.decrypt(parameters, key, ciphertext);
  require(equal(input, recovered), "File did not round-trip");
  const altered = new Uint8Array(ciphertext.slice(0));
  altered[altered.length - 1] ^= 1;
  await rejected(() => crypto.subtle.decrypt(parameters, key, altered));
  const otherKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  await rejected(() => crypto.subtle.decrypt(parameters, otherKey, ciphertext));
  await rejected(() => crypto.subtle.decrypt({ ...parameters, additionalData: new Uint8Array([1]) }, key, ciphertext));
  const secondNonce = crypto.getRandomValues(new Uint8Array(12));
  require(!equal(nonce, secondNonce), "Repeated nonce in this run");
  const second = await crypto.subtle.encrypt({ ...parameters, iv: secondNonce }, key, input);
  require(!equal(ciphertext, second), "Repeated ciphertext despite a fresh nonce");
  return {
    algorithm: "AES-256-GCM",
    input_b64: inputBase64,
    nonce_b64: toBase64(nonce),
    ciphertext_and_tag_b64: toBase64(ciphertext),
    decrypted_b64: toBase64(recovered),
    verified: ["round-trip", "modified ciphertext rejected", "unrelated key rejected", "wrong AAD rejected", "fresh nonce"],
  };
}
