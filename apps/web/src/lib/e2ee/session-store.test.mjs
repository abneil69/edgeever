import { describe, expect, test } from "bun:test";
import { parseEncryptedNoteEnvelope, webCryptoE2eeProvider } from "@edgeever/shared";
import { E2eeSessionManager } from "./session-store.ts";

const createMemoryStorage = () => {
  const data = new Map();
  return {
    data,
    getItem: (key) => data.get(key) ?? null,
    setItem: (key, value) => {
      data.set(key, String(value));
    },
    removeItem: (key) => {
      data.delete(key);
    },
  };
};

describe("E2eeSessionManager", () => {
  test("initializes, unlocks, encrypts with fresh IVs, rotates passphrase keeping keyId, and never persists key material", async () => {
    const storage = createMemoryStorage();
    let clock = 1_000_000;
    const manager = new E2eeSessionManager({ storage, now: () => clock });
    manager.setScope("https://example.com|user-1");

    let storedKeyring = null;
    const putKeyring = async (payload) => {
      const nowIso = new Date(clock).toISOString();
      storedKeyring = {
        keyId: payload.keyId,
        kdfAlgorithm: payload.kdfAlgorithm,
        kdfSalt: payload.kdfSalt,
        kdfIterations: payload.kdfIterations,
        wrappedMasterKey: payload.wrappedMasterKey,
        masterKeyIv: payload.masterKeyIv,
        revision: (storedKeyring?.revision ?? 0) + 1,
        createdAt: storedKeyring?.createdAt ?? nowIso,
        updatedAt: nowIso,
      };
      return { configured: true, keyring: storedKeyring };
    };

    const initialized = await manager.initializePassphrase("correct horse battery staple", putKeyring);
    expect(manager.getSnapshot().configured).toBe(true);
    expect(manager.getSnapshot().unlocked).toBe(true);
    expect(manager.getSnapshot().keyId).toBe(initialized.keyId);

    const exported = manager.exportMasterKeyBase64ForBiometric();
    expect(exported.keyId).toBe(initialized.keyId);

    // Ensure localStorage only holds public keyring metadata and never raw WMK/DEK.
    const serializedStorage = JSON.stringify([...storage.data.entries()]);
    expect(serializedStorage).not.toContain(exported.masterKeyBase64);
    expect(serializedStorage).not.toContain("correct horse battery staple");

    // Encrypt twice and verify fresh random IV per save while reusing DEK envelope binding.
    const firstSealed = await manager.encryptMemo("memo-1", "Secret note v1");
    const secondSealed = await manager.encryptMemo("memo-1", "Secret note v2");
    const firstEnv = parseEncryptedNoteEnvelope(firstSealed.markdown);
    const secondEnv = parseEncryptedNoteEnvelope(secondSealed.markdown);
    expect(firstEnv).not.toBeNull();
    expect(secondEnv).not.toBeNull();
    expect(firstEnv.iv).not.toBe(secondEnv.iv);
    expect(firstEnv.wrappedDek).toBe(secondEnv.wrappedDek);
    expect(firstEnv.dekIv).toBe(secondEnv.dekIv);

    // Capture DEK buffer reference to verify zeroization on lock.
    const dekBuffer = secondSealed.noteKey.dek;
    expect(dekBuffer.some((byte) => byte !== 0)).toBe(true);

    // Rotate passphrase: keyId stays identical, old encrypted notes stay decryptable.
    const rotated = await manager.rotatePassphrase(
      "correct horse battery staple",
      "new strong passphrase 2026!",
      putKeyring,
    );
    expect(rotated.keyId).toBe(initialized.keyId);
    expect(rotated.revision).toBe(2);
    expect(rotated.kdfSalt).not.toBe(initialized.kdfSalt);
    expect(rotated.masterKeyIv).not.toBe(initialized.masterKeyIv);

    // Old DEK buffer from before rotation was zeroized during key reload.
    expect(dekBuffer.every((byte) => byte === 0)).toBe(true);

    const decryptedAfterRotate = await manager.decryptMemo("memo-1", secondSealed.markdown);
    expect(decryptedAfterRotate.plaintextMarkdown).toBe("Secret note v2");

    // Lock manually: triggers before-lock flush first, then zeroizes all keys.
    const flushEvents = [];
    const unregisterFlush = manager.registerBeforeLockFlush(async (reason) => {
      flushEvents.push({ reason, unlockedDuringFlush: manager.getSnapshot().unlocked });
    });
    const activeDek = decryptedAfterRotate.noteKey.dek;
    expect(activeDek.some((byte) => byte !== 0)).toBe(true);

    await manager.lock("manual");
    unregisterFlush();

    expect(flushEvents).toEqual([{ reason: "manual", unlockedDuringFlush: true }]);
    expect(manager.getSnapshot().unlocked).toBe(false);
    expect(manager.getSnapshot().lastLockReason).toBe("manual");
    expect(activeDek.every((byte) => byte === 0)).toBe(true);
    await expect(manager.decryptMemo("memo-1", secondSealed.markdown)).rejects.toThrow("locked");

    // Unlock again using the rotated passphrase (old passphrase must fail).
    await expect(manager.unlockWithPassphrase("correct horse battery staple")).rejects.toThrow();
    await manager.unlockWithPassphrase("new strong passphrase 2026!");
    expect((await manager.decryptMemo("memo-1", firstSealed.markdown)).plaintextMarkdown).toBe("Secret note v1");

    // Unlock via biometric master key Base64 works and rejects mismatched keyId.
    await manager.lock("lock-screen");
    expect(() => manager.unlockWithMasterKeyBase64("ek_wrong_key", exported.masterKeyBase64)).toThrow();
    manager.unlockWithMasterKeyBase64(exported.keyId, exported.masterKeyBase64);
    expect(manager.getSnapshot().unlocked).toBe(true);
    expect((await manager.decryptMemo("memo-1", secondSealed.markdown)).plaintextMarkdown).toBe("Secret note v2");

    // Idle auto-lock timeout locks after configured minutes.
    manager.setAutoLockMinutes(5);
    clock += 4 * 60 * 1_000;
    expect(await manager.checkIdleTimeout()).toBe(false);
    expect(manager.getSnapshot().unlocked).toBe(true);
    clock += 2 * 60 * 1_000;
    expect(await manager.checkIdleTimeout()).toBe(true);
    expect(manager.getSnapshot().unlocked).toBe(false);
    expect(manager.getSnapshot().lastLockReason).toBe("idle");

    // Logout lock skips flush handlers and clears keys; scope switch clears keys.
    manager.unlockWithMasterKeyBase64(exported.keyId, exported.masterKeyBase64);
    const logoutFlushCalls = [];
    manager.registerBeforeLockFlush(() => {
      logoutFlushCalls.push("called");
    });
    await manager.lock("logout");
    expect(logoutFlushCalls).toEqual([]);
    expect(manager.getSnapshot().unlocked).toBe(false);

    manager.unlockWithMasterKeyBase64(exported.keyId, exported.masterKeyBase64);
    manager.setScope("https://example.com|user-2");
    expect(manager.getSnapshot().unlocked).toBe(false);
    expect(manager.getSnapshot().configured).toBe(false);
    expect(manager.getSnapshot().lastLockReason).toBe("account-changed");
  });

  test("lock waits for in-flight encryptMemo and concurrent decryptMemo never corrupts cached DEK", async () => {
    const storage = createMemoryStorage();
    const delayedProvider = {
      randomBytes: (len) =>
        new Promise((resolve) => {
          setTimeout(() => resolve(webCryptoE2eeProvider.randomBytes(len)), 15);
        }),
      pbkdf2Sha256: (...args) => webCryptoE2eeProvider.pbkdf2Sha256(...args),
      aesGcmEncrypt: (...args) => webCryptoE2eeProvider.aesGcmEncrypt(...args),
      aesGcmDecrypt: (...args) => webCryptoE2eeProvider.aesGcmDecrypt(...args),
    };
    const manager = new E2eeSessionManager({ storage, provider: delayedProvider });
    manager.setScope("https://example.com|race-user");

    let storedKeyring = null;
    await manager.initializePassphrase("race-session-passphrase", async (payload) => {
      storedKeyring = {
        ...payload,
        revision: 1,
        createdAt: "2026-11-26T00:00:00.000Z",
        updatedAt: "2026-11-26T00:00:00.000Z",
      };
      return { configured: true, keyring: storedKeyring };
    });

    const first = await manager.encryptMemo("memo-race", "Body v1");
    const cachedDekRef = first.noteKey.dek;

    // Concurrent decryptMemo (replaces cache entry) + encryptMemo + lock("logout") while randomBytes is pending.
    const pendingEncrypt = manager.encryptMemo("memo-race", "Body v2 saved during lock");
    const pendingDecrypt = manager.decryptMemo("memo-race", first.markdown);
    const pendingLock = manager.lock("logout");

    // Snapshot locks immediately to hide plaintext in UI.
    expect(manager.getSnapshot().unlocked).toBe(false);

    const [second, decFirst] = await Promise.all([pendingEncrypt, pendingDecrypt]);
    await pendingLock;
    expect(decFirst.plaintextMarkdown).toBe("Body v1");
    expect(cachedDekRef.every((byte) => byte === 0)).toBe(true);

    // Re-unlock and verify the ciphertext produced during concurrent lock/decrypt decrypts cleanly.
    await manager.unlockWithPassphrase("race-session-passphrase");
    const verified = await manager.decryptMemo("memo-race", second.markdown);
    expect(verified.plaintextMarkdown).toBe("Body v2 saved during lock");
  });
});

for (const operation of ["initialize", "unlock", "rotate"]) {
  for (const cancel of ["lock", "scope"]) {
    for (const stage of operation === "unlock" ? ["kdf"] : ["kdf", "write"]) {
      test(`E2EE ${operation} cancels and zeroizes on ${cancel} during ${stage}`, async () => {
        const storage = createMemoryStorage();
        let tracking = false;
        let paused = false;
        let enter;
        let release;
        const entered = new Promise((resolve) => { enter = resolve; });
        const gate = new Promise((resolve) => { release = resolve; });
        const keys = [];
        const provider = {
          ...webCryptoE2eeProvider,
          randomBytes: async (length) => {
            const bytes = await webCryptoE2eeProvider.randomBytes(length);
            if (tracking && length === 32) keys.push(bytes);
            return bytes;
          },
          pbkdf2Sha256: async (passphrase, salt, iterations, length) => {
            if (tracking && stage === "kdf" && !paused) {
              paused = true;
              enter();
              await gate;
            }
            return webCryptoE2eeProvider.pbkdf2Sha256(passphrase, salt, iterations, length);
          },
          aesGcmDecrypt: async (key, iv, ciphertext, aad) => {
            const bytes = await webCryptoE2eeProvider.aesGcmDecrypt(key, iv, ciphertext, aad);
            if (tracking && bytes.length === 32) keys.push(bytes);
            return bytes;
          },
        };
        const manager = new E2eeSessionManager({ storage, provider });
        await manager.setScope("account-a");
        const putKeyring = async (payload) => {
          if (tracking && stage === "write") { enter(); await gate; }
          return { configured: true, keyring: { ...payload, revision: 1, createdAt: "2026-11-29T00:00:00.000Z", updatedAt: "2026-11-29T00:00:00.000Z" } };
        };
        if (operation !== "initialize") {
          await manager.initializePassphrase("race-password", putKeyring);
          if (operation === "unlock") await manager.lock("manual");
        }
        const cachedBefore = JSON.stringify([...storage.data]);
        tracking = true;
        let pending;
        if (operation === "initialize") pending = manager.initializePassphrase("race-password", putKeyring);
        else if (operation === "unlock") pending = manager.unlockWithPassphrase("race-password");
        else pending = manager.rotatePassphrase("race-password", "next-password", putKeyring);
        await entered;
        const cancelled = pending.catch((error) => error);
        if (cancel === "lock") await manager.lock("lock-screen");
        else await manager.setScope("account-b");
        release();
        expect(await cancelled).toMatchObject({ code: "e2ee_session_cancelled" });
        expect(manager.getSnapshot().unlocked).toBe(false);
        if (cancel === "scope") expect(manager.getSnapshot().keyring).toBeNull();
        expect(keys.length).toBeGreaterThan(0);
        expect(keys.every((key) => key.every((byte) => byte === 0))).toBe(true);
        expect(JSON.stringify([...storage.data])).toBe(cachedBefore);
        expect(() => manager.exportMasterKeyBase64ForBiometric()).toThrow("Unlock");
      });
    }
  }
}
