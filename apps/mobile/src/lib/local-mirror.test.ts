import { expect, mock, test } from "bun:test";
import { Database, type SQLQueryBindings } from "bun:sqlite";
import { createEdgeEverClient } from "@edgeever/client";
import {
  assertMemoEncryptionTransition,
  emptyDoc,
  encryptNoteContent,
  type MemoDetail,
  hasSyncCursorRewound,
  hasSyncIdentityChanged,
  isSyncMetadataInitialized,
  splitSyncBootstrapWriteBatches,
} from "@edgeever/shared";

test("rebuilds the mobile mirror when the server change cursor rewinds", () => {
  expect(hasSyncCursorRewound(42, 7)).toBe(true);
  expect(hasSyncCursorRewound(42, 42)).toBe(false);
  expect(hasSyncCursorRewound(42, 64)).toBe(false);
});

test("keeps compatibility with servers that do not report their current cursor", () => {
  expect(hasSyncCursorRewound(42)).toBe(false);
});

test("rebuilds the mobile mirror when the server data identity changes", () => {
  expect(hasSyncIdentityChanged("workspace-created-at-a", "workspace-created-at-b")).toBe(true);
  expect(hasSyncIdentityChanged("workspace-created-at-a", "workspace-created-at-a")).toBe(false);
});

test("keeps compatibility with servers that do not report a data identity", () => {
  expect(hasSyncIdentityChanged("legacy")).toBe(false);
});

test("waits for a complete local mirror before rendering an empty notebook", () => {
  expect(isSyncMetadataInitialized("42", "workspace-a")).toBe(true);
  expect(isSyncMetadataInitialized(null, "workspace-a")).toBe(false);
  expect(isSyncMetadataInitialized("42", null)).toBe(false);
  expect(isSyncMetadataInitialized("not-a-number", "workspace-a")).toBe(false);
});

test("splits the initial mirror into progressive write batches", () => {
  const items = Array.from({ length: 123 }, (_, index) => index);
  expect(splitSyncBootstrapWriteBatches(items, 50).map((batch) => batch.length)).toEqual([50, 50, 23]);
  expect(splitSyncBootstrapWriteBatches([], 50)).toEqual([[]]);
});


test("encrypted mobile cache writes and sync remove plaintext drafts outside SQLite transactions", async () => {
  const sqlite = new Database(":memory:");
  const drafts = new Map<string, string>();
  let inTransaction = false;
  let failDraftRemoval = false;
  const statements = {
    runAsync: async (sql: string, ...values: SQLQueryBindings[]) => sqlite.query(sql).run(...values),
    getFirstAsync: async (sql: string, ...values: SQLQueryBindings[]) => sqlite.query(sql).get(...values),
    getAllAsync: async (sql: string, ...values: SQLQueryBindings[]) => sqlite.query(sql).all(...values),
  };
  const database = {
    ...statements,
    execAsync: async (sql: string) => { sqlite.exec(sql); },
    withExclusiveTransactionAsync: async (operation: (tx: typeof statements) => Promise<void>) => {
      sqlite.exec("BEGIN");
      inTransaction = true;
      try {
        await operation(statements);
        sqlite.exec("COMMIT");
      } catch (error) {
        sqlite.exec("ROLLBACK");
        throw error;
      } finally {
        inTransaction = false;
      }
    },
  };
  mock.module("expo-sqlite", () => ({ openDatabaseAsync: async () => database }));
  mock.module("@react-native-async-storage/async-storage", () => ({
    default: {
      getItem: async (key: string) => drafts.get(key) ?? null,
      setItem: async (key: string, value: string) => { drafts.set(key, value); },
      removeItem: async (key: string) => {
        expect(inTransaction).toBe(false);
        if (failDraftRemoval) throw new Error("draft storage failed");
        drafts.delete(key);
      },
    },
  }));
  // Other test files mock the public mirror module; load this implementation independently.
  const mirror: typeof import("./local-mirror") = await import(`./local-mirror.ts?draft-cleanup-regression`);
  const { writeMobileMemoDraft, readMobileMemoDraft } = await import("./mobile-drafts");
  const now = "2026-11-29T00:00:00.000Z";
  const plain: MemoDetail = {
    id: "memo-mobile-cached", notebookId: "nb-mobile", title: "Cached", excerpt: "MOBILE_DRAFT_SECRET",
    tags: [], isPinned: false, isArchived: false, isDeleted: false, revision: 3,
    createdAt: now, updatedAt: now, deletedAt: null, contentJson: emptyDoc(),
    contentMarkdown: "MOBILE_DRAFT_SECRET", contentText: "MOBILE_DRAFT_SECRET", contentHash: "plain-hash",
    sourceMemoIds: [], mergeSourceCount: 0, mergedIntoMemoId: null,
  };
  const sealed = await encryptNoteContent({
    memoId: plain.id, keyId: "ek_mobile_fixture", masterKey: new Uint8Array(32).fill(7),
    plaintextMarkdown: plain.contentMarkdown,
  });
  const encrypted = { ...plain, revision: 4, contentMarkdown: sealed.markdown };
  const saveDraft = (memoId = plain.id) => writeMobileMemoDraft({
    memoId, expectedRevision: 3, title: plain.title ?? "", contentMarkdown: "MOBILE_DRAFT_SECRET",
    notebookId: plain.notebookId, tagsText: "", updatedAt: now,
  });
  const notebook = { id: "nb-mobile", parentId: null, name: "Mobile", slug: "mobile", sortOrder: 0, memoCount: 1, lastMemoUpdatedAt: now, createdAt: now, updatedAt: now };
  let snapshot = plain;
  let changes: MemoDetail[] = [];
  let cursor = 10;
  const client = createEdgeEverClient({
    baseUrl: "https://mobile-cleanup.test",
    fetch: (async (input: RequestInfo | URL) => {
      const url = new URL(String(input));
      if (url.pathname.endsWith("/bootstrap")) return Response.json({
        memos: [snapshot], notebooks: [notebook], totalCount: 1, snapshotCursor: cursor,
        nextAfterId: null, syncIdentity: "fixture",
      });
      return Response.json({
        changes: changes.map((memo) => ({ entityType: "memo", operation: "upsert", entityId: memo.id, memo })),
        cursor, serverCursor: cursor, hasMore: false, syncIdentity: "fixture",
      });
    }) as typeof fetch,
  });
  try {
    await mirror.upsertLocalMemo("direct", plain);
    await saveDraft();
    await saveDraft("ordinary-note");
    await mirror.upsertLocalMemo("direct", encrypted);
    expect(await readMobileMemoDraft(plain.id)).toBeNull();
    expect((await mirror.getLocalMemo("direct", plain.id))?.contentText).toBe("");
    expect(await readMobileMemoDraft("ordinary-note")).not.toBeNull();

    await saveDraft();
    await mirror.replaceLocalMemoId("direct", "local:placeholder", encrypted);
    expect(await readMobileMemoDraft(plain.id)).toBeNull();

    snapshot = encrypted;
    await saveDraft();
    await mirror.syncMobileLocalMirror(client, "bootstrap");
    expect(await readMobileMemoDraft(plain.id)).toBeNull();

    snapshot = plain;
    await mirror.syncMobileLocalMirror(client, "incremental");
    await saveDraft();
    changes = [encrypted];
    cursor = 11;
    failDraftRemoval = true;
    await expect(mirror.syncMobileLocalMirror(client, "incremental")).rejects.toThrow("draft storage failed");
    const storedCursor = sqlite.query("SELECT value FROM mobile_sync_meta WHERE scope = ? AND key = 'cursor'").get("incremental") as { value: string };
    expect(storedCursor.value).toBe("10");
    expect(await readMobileMemoDraft(plain.id)).not.toBeNull();
    failDraftRemoval = false;
    await mirror.syncMobileLocalMirror(client, "incremental");
    expect(await readMobileMemoDraft(plain.id)).toBeNull();
    expect(await readMobileMemoDraft("ordinary-note")).not.toBeNull();
    expect((await mirror.getLocalMemo("incremental", plain.id))?.contentMarkdown).toBe(sealed.markdown);

    // Exercise the actual online creation helper and its SQLite cache write.
    mock.module("expo", () => ({ requireOptionalNativeModule: () => null }));
    mock.module("expo-secure-store", () => ({
      canUseBiometricAuthentication: () => false, getItemAsync: async () => null,
      setItemAsync: async () => {}, deleteItemAsync: async () => {},
    }));
    mock.module("./local-mirror", () => mirror);
    const { createEncryptedMobileMemoOnline, mobileE2eeSession } = await import("./e2ee/index");
    const { queueMobileMemoUpdate, listMobileSyncQueueItems } = await import("./sync-queue");
    await mobileE2eeSession.setScope("new-mobile-helper");
    await mobileE2eeSession.initializePassphrase("mobile-helper-password", async (payload) => ({
      configured: true, keyring: { ...payload, revision: 1, createdAt: now, updatedAt: now },
    }));
    let remote: MemoDetail = { ...plain, id: "memo-new-mobile", revision: 0, contentMarkdown: "", contentText: "", contentJson: emptyDoc() };
    const requests: { method: string; path: string; body: unknown }[] = [];
    const creationClient = createEdgeEverClient({ baseUrl: "https://mobile-create.test", fetch: (async (input, init) => {
      const request = new Request(input, init);
      const body = await request.json();
      const path = new URL(request.url).pathname;
      requests.push({ method: request.method, path, body });
      if (path.endsWith("/edit-sessions")) return Response.json({ editSession: { id: "edit-mobile", baseRevision: remote.revision, baseContentHash: remote.contentHash } });
      if (request.method === "PATCH") remote = { ...remote, ...body, revision: remote.revision + 1, encrypted: true };
      return Response.json({ memo: remote });
    }) as typeof fetch });
    const created = await createEncryptedMobileMemoOnline({ client: creationClient, dataScope: "new-mobile-helper", notebookId: plain.notebookId });
    expect(requests[0].body).toMatchObject({ contentMarkdown: "", contentJson: emptyDoc() });
    expect(requests.map((request) => request.method)).toEqual(["POST", "POST", "PATCH"]);
    expect((await mobileE2eeSession.decryptMemo(created.id, created.contentMarkdown)).plaintextMarkdown).toBe("");
    expect((await mirror.getLocalMemo("new-mobile-helper", created.id))?.contentMarkdown).toBe(created.contentMarkdown);
    const editedCipher = await mobileE2eeSession.encryptMemo(created.id, "Mobile encrypted edit");
    assertMemoEncryptionTransition(created.contentMarkdown, editedCipher.markdown);
    const queuePayload = { memoId: created.id, expectedRevision: created.revision, expectedContentHash: created.contentHash,
      title: "Neutral", contentMarkdown: editedCipher.markdown, notebookId: plain.notebookId, tags: [] };
    await queueMobileMemoUpdate("new-mobile-helper", queuePayload);
    await mirror.upsertLocalMemo("new-mobile-helper", { ...created, contentMarkdown: editedCipher.markdown });
    await mobileE2eeSession.lock("manual");
    await mobileE2eeSession.unlockWithPassphrase("mobile-helper-password");
    const decrypted = await mobileE2eeSession.decryptMemo(created.id, editedCipher.markdown);
    expect(decrypted.plaintextMarkdown).toBe("Mobile encrypted edit");
    assertMemoEncryptionTransition(editedCipher.markdown, decrypted.plaintextMarkdown);
    await queueMobileMemoUpdate("new-mobile-helper", { ...queuePayload, contentMarkdown: decrypted.plaintextMarkdown, e2eeTransition: "decrypt" });
    await mirror.upsertLocalMemo("new-mobile-helper", { ...created, contentMarkdown: decrypted.plaintextMarkdown, contentText: decrypted.plaintextMarkdown });
    expect((await mirror.getLocalMemo("new-mobile-helper", created.id))?.encrypted).toBeUndefined();
    expect((await listMobileSyncQueueItems("new-mobile-helper"))[0].payload).toMatchObject({ contentMarkdown: "Mobile encrypted edit", e2eeTransition: "decrypt" });
    expect(() => assertMemoEncryptionTransition(decrypted.plaintextMarkdown, editedCipher.markdown))
      .toThrow(expect.objectContaining({ code: "encrypted_memo_conversion_forbidden" }));
    await mobileE2eeSession.lock("logout");
  } finally {
    sqlite.close();
  }
});
