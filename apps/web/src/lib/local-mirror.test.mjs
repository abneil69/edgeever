import { afterEach, describe, expect, test } from "bun:test";
import { NotebookNotEmptyError } from "./notebook-delete.ts";
import { IDBIndex, IDBKeyRange, indexedDB } from "fake-indexeddb";

globalThis.indexedDB = indexedDB;
globalThis.IDBKeyRange = IDBKeyRange;

const { localDb } = await import("./local-db.ts");
const {
  createLocalDataScope,
  clearLocalScope,
  createLocalMemo,
  getLocalMemo,
  listLocalTemplates,
  listLocalTags,
  listLocalMemos,
  putLocalTemplate,
  putLocalMemo,
  putLocalMemoUpdate,
  applyLocalTagRename,
  applyLocalMemoMove,
  applyLocalMemoPin,
  applyLocalMemoDeleteBatch,
  applyLocalEmptyTrash,
  updateLocalNotebook,
  getLocalNotebook,
  deleteLocalNotebook,
  deleteLocalNotebookTree,
  putLocalNotebook,
  reconcileLocalNotebooks,
  mergeLocalMemos,
  putLocalMemoRevisions,
  listLocalMemoRevisions,
  getLocalMemoRevision,
  putLocalResource,
  createLocalResource,
  listLocalResources,
  listLocalMemoIdMappings,
  observeLocalMemoIdMappings,
  replaceLocalResources,
  remapLocalDraftMemoId,
  replaceLocalMemoId,
  hasLocalSyncCursorRewound,
  syncLocalMirror,
} = await import("./local-mirror.ts");
const { api } = await import("./api.ts");
const { getCachedLocalResourceBytes } = await import("./local-resource-cache.ts");

afterEach(async () => {
  await localDb.transaction(
    "rw",
    [localDb.drafts, localDb.syncQueue, localDb.notebooks, localDb.memos, localDb.templates, localDb.revisions, localDb.resources, localDb.syncMeta, localDb.idMappings],
    async () => {
      await Promise.all([
        localDb.drafts.clear(),
        localDb.syncQueue.clear(),
        localDb.notebooks.clear(),
        localDb.memos.clear(),
        localDb.templates.clear(),
        localDb.revisions.clear(),
        localDb.resources.clear(),
        localDb.syncMeta.clear(),
        localDb.idMappings.clear(),
      ]);
    },
  );
});

describe("local mirror", () => {
  test("records a durable mapping when a new memo receives its remote id", async () => {
    const scope = createLocalDataScope("https://notes.example.org", "user-1");
    const localMemo = await createLocalMemo(scope, { notebookId: "inbox", title: "New note" });
    const remoteMemo = {
      ...localMemo,
      id: "memo-remote",
      revision: 1,
      contentHash: "remote-hash",
    };

    await replaceLocalMemoId(scope, localMemo.id, remoteMemo);

    expect(await listLocalMemoIdMappings(scope)).toEqual(new Map([[localMemo.id, remoteMemo.id]]));
  });

  test("observes a new memo id mapping so another live workspace can recover", async () => {
    const scope = createLocalDataScope("https://notes.example.org", "user-1");
    const localMemo = await createLocalMemo(scope, { notebookId: "inbox", title: "New note" });
    const remoteMemo = {
      ...localMemo,
      id: "memo-remote",
      revision: 1,
      contentHash: "remote-hash",
    };
    const observedMapping = new Promise((resolve) => {
      const unsubscribe = observeLocalMemoIdMappings(scope, (mappings) => {
        if (mappings.get(localMemo.id) !== remoteMemo.id) return;
        unsubscribe();
        resolve(mappings);
      });
    });

    await replaceLocalMemoId(scope, localMemo.id, remoteMemo);

    expect(await observedMapping).toEqual(new Map([[localMemo.id, remoteMemo.id]]));
  });

  test("clears cached data, drafts, and pending changes for a reset scope", async () => {
    const scope = createLocalDataScope("https://demo.edgeever.org", "user-1");
    const otherScope = createLocalDataScope("https://notes.example.org", "user-2");
    const scopedMemo = await createLocalMemo(scope, { notebookId: "demo-notebook", title: "Changed demo note" });
    const otherMemo = await createLocalMemo(otherScope, { notebookId: "private-notebook", title: "Keep me" });
    await localDb.drafts.bulkPut([
      { memoId: scopedMemo.id, title: "Demo draft", contentJson: { type: "doc", content: [] }, tagsText: "", updatedAt: "2026-01-01T00:00:00.000Z" },
      { memoId: otherMemo.id, title: "Private draft", contentJson: { type: "doc", content: [] }, tagsText: "", updatedAt: "2026-01-01T00:00:00.000Z" },
    ]);
    await localDb.syncQueue.bulkPut([
      {
        id: `memo.update:${scopedMemo.id}`,
        kind: "memo.update",
        scope,
        memoId: scopedMemo.id,
        status: "pending",
        payload: {},
        attemptCount: 0,
        lastError: null,
        nextAttemptAt: null,
        claimId: null,
        createdAt: "2026-01-01T00:00:00.000Z",
        updatedAt: "2026-01-01T00:00:00.000Z",
      },
      {
        id: `memo.update:${otherMemo.id}`,
        kind: "memo.update",
        scope: otherScope,
        memoId: otherMemo.id,
        status: "pending",
        payload: {},
        attemptCount: 0,
        lastError: null,
        nextAttemptAt: null,
        claimId: null,
        createdAt: "2026-01-01T00:00:00.000Z",
        updatedAt: "2026-01-01T00:00:00.000Z",
      },
    ]);

    await clearLocalScope(scope);

    expect(await getLocalMemo(scope, scopedMemo.id)).toBeNull();
    expect(await localDb.drafts.get(scopedMemo.id)).toBeUndefined();
    expect(await localDb.syncQueue.get(`memo.update:${scopedMemo.id}`)).toBeUndefined();
    expect(await getLocalMemo(otherScope, otherMemo.id)).not.toBeNull();
    expect(await localDb.drafts.get(otherMemo.id)).toBeDefined();
    expect(await localDb.syncQueue.get(`memo.update:${otherMemo.id}`)).toBeDefined();
  });

  test("rebuilds the browser mirror when the server change cursor rewinds", () => {
    expect(hasLocalSyncCursorRewound(42, 7)).toBe(true);
    expect(hasLocalSyncCursorRewound(42, 42)).toBe(false);
    expect(hasLocalSyncCursorRewound(42, 64)).toBe(false);
    expect(hasLocalSyncCursorRewound(42)).toBe(false);
  });

  test("replaces stale IndexedDB data after the server change log is reset", async () => {
    const scope = createLocalDataScope("https://demo.edgeever.org", "user-1");
    await createLocalMemo(scope, { notebookId: "old-notebook", title: "Stale cached note" });
    await localDb.syncMeta.bulkPut([
      { scope, key: "cursor", value: "42", updatedAt: "2026-01-01T00:00:00.000Z" },
      { scope, key: "identity", value: "same-workspace", updatedAt: "2026-01-01T00:00:00.000Z" },
    ]);
    const originalSyncChanges = api.syncChanges;
    const originalSyncBootstrap = api.syncBootstrap;
    api.syncChanges = async () => ({
      changes: [],
      cursor: 42,
      hasMore: false,
      serverCursor: 7,
      syncIdentity: "same-workspace",
    });
    api.syncBootstrap = async () => ({
      notebooks: [],
      memos: [],
      snapshotCursor: 7,
      syncIdentity: "same-workspace",
      totalCount: 0,
      nextAfterId: null,
    });

    try {
      expect(await syncLocalMirror(scope)).toEqual({ bootstrapped: true, changed: 0 });
      expect((await listLocalMemos(scope, {})).totalCount).toBe(0);
      expect((await localDb.syncMeta.get([scope, "cursor"]))?.value).toBe("7");
    } finally {
      api.syncChanges = originalSyncChanges;
      api.syncBootstrap = originalSyncBootstrap;
    }
  });

  test("keeps the newest draft when memo ids are remapped more than once", async () => {
    await localDb.drafts.put({
      memoId: "local-memo",
      title: "Older draft",
      tagsText: "",
      contentJson: { type: "doc", content: [] },
      updatedAt: "2026-01-01T00:00:00.000Z",
    });
    await localDb.drafts.put({
      memoId: "remote-memo",
      title: "Newer draft",
      tagsText: "",
      contentJson: { type: "doc", content: [] },
      updatedAt: "2026-01-02T00:00:00.000Z",
    });

    await remapLocalDraftMemoId("local-memo", "remote-memo");

    expect(await localDb.drafts.get("local-memo")).toBeUndefined();
    expect(await localDb.drafts.get("remote-memo")).toMatchObject({ title: "Newer draft" });
  });

  test("creates and lists a memo without a network request", async () => {
    const scope = createLocalDataScope("https://demo.edgeever.org", "user-1");
    const memo = await createLocalMemo(scope, {
      notebookId: "nb-inbox",
      title: "Local note",
      contentMarkdown: "Hello local first",
      tags: ["draft"],
    });

    const result = await listLocalMemos(scope, { notebookId: "nb-inbox" });
    expect(result.totalCount).toBe(1);
    expect(result.memos[0]?.id).toBe(memo.id);
    expect(result.memos[0]?.excerpt).toContain("Hello local first");
  });

  test("filters local memos by an exact tag across notebooks", async () => {
    const scope = createLocalDataScope("https://demo.edgeever.org", "user-1");
    const expected = await createLocalMemo(scope, { notebookId: "nb-a", tags: ["Demo"] });
    await createLocalMemo(scope, { notebookId: "nb-b", tags: ["demo-extra"] });
    await createLocalMemo(scope, { notebookId: "nb-b", title: "Demo without tag" });

    const result = await listLocalMemos(scope, { tag: "demo" });

    expect(result.totalCount).toBe(1);
    expect(result.memos.map((memo) => memo.id)).toEqual([expected.id]);
  });

  test("puts pinned notes first before paginating each active list sort", async () => {
    const scope = createLocalDataScope("https://notes.example.org", "user-1");
    const pinned = await createLocalMemo(scope, { notebookId: "nb-inbox", title: "Middle" });
    await putLocalMemo(scope, { ...pinned, createdAt: "2020-01-01T00:00:00.000Z" });
    const alpha = await createLocalMemo(scope, { notebookId: "nb-inbox", title: "Alpha" });
    const zulu = await createLocalMemo(scope, { notebookId: "nb-inbox", title: "Zulu" });
    await applyLocalMemoPin(scope, [pinned.id], true);

    for (const sort of ["updated-desc", "created-desc", "title-asc", "title-desc"]) {
      const first = await listLocalMemos(scope, { sort, limit: 1 });
      expect(first.memos.map((memo) => memo.id)).toEqual([pinned.id]);
      expect(first.nextCursor).toBe("1");
      const rest = await listLocalMemos(scope, { sort, offset: Number(first.nextCursor) });
      const restIds = rest.memos.map((memo) => memo.id);
      if (sort === "title-asc") expect(restIds).toEqual([alpha.id, zulu.id]);
      else if (sort === "title-desc") expect(restIds).toEqual([zulu.id, alpha.id]);
      else expect(restIds.sort()).toEqual([alpha.id, zulu.id].sort());
    }
  });

  test("updates local content and preserves the memo identity", async () => {
    const scope = createLocalDataScope("https://demo.edgeever.org", "user-1");
    const memo = await createLocalMemo(scope, { notebookId: "nb-inbox" });
    const updated = await putLocalMemoUpdate(scope, memo, {
      title: "Updated locally",
      contentJson: { type: "doc", content: [{ type: "paragraph", content: [{ type: "text", text: "Changed" }] }] },
      tags: ["updated"],
    });

    expect(updated.id).toBe(memo.id);
    expect((await getLocalMemo(scope, memo.id))?.title).toBe("Updated locally");
    expect((await getLocalMemo(scope, memo.id))?.tags).toEqual(["updated"]);
    expect((await getLocalMemo(scope, memo.id))?.contentMarkdown).toContain("Changed");
  });

  test("caches templates inside the same local data scope", async () => {
    const scope = createLocalDataScope("https://demo.edgeever.org", "user-1");
    await putLocalTemplate(scope, {
      id: "template-1",
      name: "Daily note",
      description: null,
      title: "Daily",
      contentJson: { type: "doc", content: [] },
      contentMarkdown: "# Daily",
      tags: ["journal"],
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
    });

    expect((await listLocalTemplates(scope)).templates[0]?.id).toBe("template-1");
  });

  test("derives tags from the local memo mirror", async () => {
    const scope = createLocalDataScope("https://demo.edgeever.org", "user-1");
    await createLocalMemo(scope, { notebookId: "nb-inbox", tags: ["offline", "offline"] });
    expect((await listLocalTags(scope)).tags).toEqual([{ name: "offline", memoCount: 1, updatedAt: expect.any(String) }]);
  });

  test("applies batch mutations to the local mirror immediately", async () => {
    const scope = createLocalDataScope("https://demo.edgeever.org", "user-1");
    const first = await createLocalMemo(scope, { notebookId: "inbox", tags: ["old"] });
    const second = await createLocalMemo(scope, { notebookId: "inbox" });
    expect(await applyLocalTagRename(scope, "old", "new")).toBe(1);
    expect(await applyLocalMemoMove(scope, [first.id, second.id], "archive")).toBe(2);
    expect(await applyLocalMemoPin(scope, [first.id], true)).toBe(1);
    expect((await getLocalMemo(scope, first.id))?.tags).toEqual(["new"]);
    expect((await getLocalMemo(scope, first.id))?.notebookId).toBe("archive");
    expect((await getLocalMemo(scope, first.id))?.isPinned).toBe(true);
  });

  test("deletes and empties trash locally without waiting for the API", async () => {
    const scope = createLocalDataScope("https://demo.edgeever.org", "user-1");
    const activeMemo = await createLocalMemo(scope, { notebookId: "inbox", title: "Keep me" });
    const trashedMemo = await createLocalMemo(scope, { notebookId: "inbox", title: "Delete me" });
    expect(await applyLocalMemoDeleteBatch(scope, [trashedMemo.id])).toBe(1);
    expect((await getLocalMemo(scope, trashedMemo.id))?.isDeleted).toBe(true);
    expect(await applyLocalEmptyTrash(scope)).toBe(1);
    expect(await getLocalMemo(scope, trashedMemo.id)).toBeNull();
    expect(await applyLocalEmptyTrash(scope)).toBe(0);
    expect((await getLocalMemo(scope, activeMemo.id))?.title).toBe("Keep me");
  });

  test("treats empty batch selections as no-ops", async () => {
    const scope = createLocalDataScope("https://demo.edgeever.org", "user-1");
    const memo = await createLocalMemo(scope, { notebookId: "inbox", title: "Keep me", tags: ["old"] });

    expect(await applyLocalMemoMove(scope, [], "archive")).toBe(0);
    expect(await applyLocalMemoPin(scope, [], true)).toBe(0);
    expect(await applyLocalMemoDeleteBatch(scope, [])).toBe(0);
    expect(await applyLocalMemoDeleteBatch(scope, [], true)).toBe(0);
    expect(await applyLocalTagRename(scope, "missing", "new")).toBe(0);

    expect(await getLocalMemo(scope, memo.id)).toMatchObject({
      notebookId: "inbox",
      isPinned: false,
      isDeleted: false,
      tags: ["old"],
    });
  });

  test("updates and removes notebooks in the local mirror immediately", async () => {
    const scope = createLocalDataScope("https://demo.edgeever.org", "user-1");
    await putLocalNotebook(scope, {
      id: "notebook-1",
      parentId: null,
      name: "Inbox",
      slug: "inbox",
      icon: null,
      color: null,
      sortOrder: 0,
      memoCount: 0,
      lastMemoUpdatedAt: null,
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
    });
    expect((await updateLocalNotebook(scope, "notebook-1", { name: "Archive" }))?.name).toBe("Archive");
    expect((await getLocalNotebook(scope, "notebook-1"))?.name).toBe("Archive");
    expect(await deleteLocalNotebook(scope, "notebook-1")).toBe(true);
    expect(await getLocalNotebook(scope, "notebook-1")).toBeNull();
  });

  test("deletes an empty notebook subtree and refuses one that still has notes", async () => {
    const scope = createLocalDataScope("https://demo.edgeever.org", "user-1");
    const notebook = (id, parentId, name) => putLocalNotebook(scope, {
      id,
      parentId,
      name,
      slug: null,
      icon: null,
      color: null,
      sortOrder: 0,
      memoCount: 0,
      lastMemoUpdatedAt: null,
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
    });
    await notebook("exam", null, "注册考试");
    await notebook("law", "exam", "法律法规");
    await notebook("history", "exam", "建筑史");
    await notebook("games", null, "游戏");

    const deletedIds = await deleteLocalNotebookTree(scope, "exam");
    expect(new Set(deletedIds)).toEqual(new Set(["law", "history", "exam"]));
    expect(deletedIds.at(-1)).toBe("exam");
    expect(await getLocalNotebook(scope, "exam")).toBeNull();
    expect(await getLocalNotebook(scope, "law")).toBeNull();
    expect(await getLocalNotebook(scope, "history")).toBeNull();
    expect(await getLocalNotebook(scope, "games")).not.toBeNull();

    await notebook("blocked", null, "仍有笔记");
    await notebook("blocked-child", "blocked", "子笔记本");
    await createLocalMemo(scope, { notebookId: "blocked-child", title: "还在", tags: [] });
    await expect(deleteLocalNotebookTree(scope, "blocked")).rejects.toBeInstanceOf(NotebookNotEmptyError);
    expect(await getLocalNotebook(scope, "blocked")).not.toBeNull();
    expect(await getLocalNotebook(scope, "blocked-child")).not.toBeNull();
  });

  test("does not restore a notebook that is waiting to be deleted", async () => {
    const scope = createLocalDataScope("https://demo.edgeever.org", "user-1");
    const notebook = (id, parentId, name) => ({
      id,
      parentId,
      name,
      slug: null,
      icon: null,
      color: null,
      sortOrder: 0,
      memoCount: 0,
      lastMemoUpdatedAt: null,
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
    });
    await putLocalNotebook(scope, notebook("exam", null, "注册考试"));
    await putLocalNotebook(scope, notebook("law", "exam", "法律法规"));
    await putLocalNotebook(scope, notebook("local_new", null, "未同步"));

    await reconcileLocalNotebooks(
      scope,
      [notebook("exam", null, "注册考试"), notebook("law", "exam", "法律法规"), notebook("games", null, "游戏")],
      new Set(["exam", "law"]),
      new Set(["local_new"]),
      new Set(),
    );

    expect(await getLocalNotebook(scope, "exam")).toBeNull();
    expect(await getLocalNotebook(scope, "law")).toBeNull();
    expect(await getLocalNotebook(scope, "local_new")).not.toBeNull();
    expect((await getLocalNotebook(scope, "games"))?.name).toBe("游戏");
  });

  test("merges memos locally and marks source notes as deleted", async () => {
    const scope = createLocalDataScope("https://demo.edgeever.org", "user-1");
    const first = await createLocalMemo(scope, { notebookId: "inbox", title: "First", contentMarkdown: "one", tags: ["a"] });
    const second = await createLocalMemo(scope, { notebookId: "inbox", title: "Second", contentMarkdown: "two", tags: ["b"] });
    const merged = await mergeLocalMemos(scope, { memoIds: [first.id, second.id], title: "Merged" });
    expect(merged?.title).toBe("Merged");
    expect(merged?.contentMarkdown).toContain("one");
    expect(merged?.contentMarkdown).toContain("two");
    expect(merged?.contentMarkdown).toContain("edgeever:merge-divider");
    expect(merged?.contentJson?.content?.some((node) => node.type === "edgeeverMergeDivider")).toBe(true);
    expect(merged?.sourceMemoIds).toEqual([first.id, second.id]);
    expect((await getLocalMemo(scope, first.id))?.isDeleted).toBe(true);
    expect((await getLocalMemo(scope, second.id))?.mergedIntoMemoId).toBe(merged?.id);
  });

  test("uses a custom source title when the first merged memo is untitled", async () => {
    const scope = createLocalDataScope("https://demo.edgeever.org", "user-1");
    const untitled = await createLocalMemo(scope, { notebookId: "inbox", title: "无标题笔记", contentMarkdown: "one" });
    const titled = await createLocalMemo(scope, { notebookId: "inbox", title: "手动设置的标题", contentMarkdown: "two" });

    const merged = await mergeLocalMemos(scope, { memoIds: [untitled.id, titled.id] });

    expect(merged?.title).toBe("手动设置的标题");
  });

  test("recovers rich content when source Markdown copies are empty", async () => {
    const scope = createLocalDataScope("https://demo.edgeever.org", "user-1");
    const first = await createLocalMemo(scope, { notebookId: "inbox", title: "First" });
    const second = await createLocalMemo(scope, { notebookId: "inbox", title: "Second" });
    first.contentJson = { type: "doc", content: [{ type: "paragraph", content: [{ type: "text", text: "第一篇真实正文" }] }] };
    first.contentText = "第一篇真实正文";
    second.contentJson = { type: "doc", content: [{ type: "paragraph", content: [{ type: "text", text: "第二篇真实正文" }] }] };
    second.contentText = "第二篇真实正文";
    await putLocalMemo(scope, first);
    await putLocalMemo(scope, second);

    const merged = await mergeLocalMemos(scope, { memoIds: [first.id, second.id] });

    expect(merged?.contentMarkdown).toContain("第一篇真实正文");
    expect(merged?.contentMarkdown).toContain("第二篇真实正文");
    expect(merged?.contentText).toContain("第一篇真实正文");
    expect((await getLocalMemo(scope, first.id))?.isDeleted).toBe(true);
  });

  test("cancels a merge before deleting sources when cached content is inconsistent", async () => {
    const scope = createLocalDataScope("https://demo.edgeever.org", "user-1");
    const unsafe = await createLocalMemo(scope, { notebookId: "inbox", title: "Unsafe" });
    const second = await createLocalMemo(scope, { notebookId: "inbox", title: "Second", contentMarkdown: "正常正文" });
    unsafe.contentText = "缓存声称这里有正文";
    await putLocalMemo(scope, unsafe);

    await expect(mergeLocalMemos(scope, { memoIds: [unsafe.id, second.id] }))
      .rejects.toThrow("Merge was cancelled");
    expect((await getLocalMemo(scope, unsafe.id))?.isDeleted).toBe(false);
    expect((await getLocalMemo(scope, second.id))?.isDeleted).toBe(false);
  });

  test("caches memo revisions by account scope", async () => {
    const scope = createLocalDataScope("https://demo.edgeever.org", "user-1");
    const memo = await createLocalMemo(scope, { notebookId: "inbox" });
    const revision = {
      id: "revision-local-1",
      memoId: memo.id,
      revision: 1,
      title: "Old title",
      tags: ["old"],
      contentMarkdown: "old body",
      contentText: "old body",
      contentHash: "hash",
      createdBy: "user-1",
      createdAt: "2026-01-01T00:00:00.000Z",
    };
    await putLocalMemoRevisions(scope, [revision]);
    expect((await listLocalMemoRevisions(scope, memo.id)).revisions[0]?.id).toBe(revision.id);
    expect((await getLocalMemoRevision(scope, memo.id, revision.id))?.contentMarkdown).toBe("old body");
  });

  test("caches resource metadata without storing resource bytes", async () => {
    const scope = createLocalDataScope("https://demo.edgeever.org", "user-1");
    await putLocalResource(scope, {
      id: "resource-1",
      memoId: "memo-1",
      originalMemoId: null,
      kind: "attachment",
      mimeType: "text/plain",
      filename: "readme.txt",
      byteSize: 12,
      sha256: "hash",
      width: null,
      height: null,
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
      url: "/api/v1/resources/resource-1/blob",
      memoTitle: "Memo",
      memoExcerpt: "Excerpt",
      memoDeleted: false,
    });
    const result = await listLocalResources(scope);
    expect(result.resources[0]?.filename).toBe("readme.txt");
    expect(result.summary).toEqual({ totalCount: 1, totalBytes: 12, imageCount: 0, attachmentCount: 1 });
  });

  test("stages resource bytes for offline upload", async () => {
    const previousCaches = globalThis.caches;
    const entries = new Map();
    globalThis.caches = {
      open: async () => ({
        put: async (key, response) => entries.set(key, response),
        match: async (key) => entries.get(key) ?? undefined,
        delete: async (key) => entries.delete(key),
      }),
    };
    try {
      const scope = createLocalDataScope("https://demo.edgeever.org", "user-1");
      const resource = await createLocalResource(scope, "memo-1", new File(["offline bytes"], "offline.txt", { type: "text/plain" }));
      const cached = await getCachedLocalResourceBytes(resource.url);
      expect(resource.id).toStartWith("local_resource_");
      expect(await cached?.text()).toBe("offline bytes");
      expect((await listLocalResources(scope)).resources[0]?.url).toBe(resource.url);
      await replaceLocalResources(scope, []);
      expect((await listLocalResources(scope)).resources[0]?.id).toBe(resource.id);
    } finally {
      globalThis.caches = previousCaches;
    }
  });

  test("local updates reject plaintext conversion, while received ciphertext cleanup and explicit decryption remain available", async () => {
    const scope = createLocalDataScope("https://demo.edgeever.org", "user-e2ee");
    const encryptedEnvelope = "```edgeever-encrypted-note\n{\"v\":1,\"alg\":\"A256GCM\",\"keyId\":\"ek_test1234\",\"wrappedDek\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"dekIv\":\"AAAAAAAAAAAAAAAA\",\"iv\":\"AAAAAAAAAAAAAAAA\",\"ciphertext\":\"AAAAAAAAAAAAAAAAAAAAAA==\"}\n```";
    const memo = {
      id: "memo-e2ee-rev-1",
      notebookId: "nb-1",
      title: "Vault",
      excerpt: "Plain excerpt",
      tags: ["vault"],
      isPinned: false,
      isArchived: false,
      isDeleted: false,
      revision: 3,
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-03T00:00:00.000Z",
      deletedAt: null,
      contentJson: { type: "doc", content: [{ type: "paragraph", content: [{ type: "text", text: "Plain now" }] }] },
      contentMarkdown: "Plain now",
      contentText: "Plain now",
      contentHash: "hash-plain",
      sourceMemoIds: [],
      mergeSourceCount: 0,
      mergedIntoMemoId: null,
    };
    await putLocalMemo(scope, memo);
    await putLocalMemoRevisions(scope, [
      {
        id: "rev-enc-old",
        memoId: memo.id,
        revision: 1,
        title: "Vault",
        contentJson: { type: "doc", content: [{ type: "paragraph" }] },
        contentMarkdown: encryptedEnvelope,
        contentText: "",
        tags: ["vault"],
        actor: "user:test",
        createdAt: "2026-01-01T00:00:00.000Z",
      },
      {
        id: "rev-plain-mid",
        memoId: memo.id,
        revision: 2,
        title: "Vault",
        contentJson: { type: "doc", content: [{ type: "paragraph", content: [{ type: "text", text: "Intermediate plain" }] }] },
        contentMarkdown: "Intermediate plain",
        contentText: "Intermediate plain",
        tags: ["vault"],
        actor: "user:test",
        createdAt: "2026-01-02T00:00:00.000Z",
      },
    ]);

    await expect(putLocalMemoUpdate(scope, memo, {
      title: "Vault", contentJson: { type: "doc", content: [{ type: "paragraph" }] },
      contentMarkdown: encryptedEnvelope, tags: ["vault"],
    })).rejects.toMatchObject({ code: "encrypted_memo_conversion_forbidden" });
    expect(await getLocalMemo(scope, memo.id)).toEqual(memo);
    expect((await listLocalMemoRevisions(scope, memo.id)).revisions).toHaveLength(2);

    // Remote ciphertext acceptance is distinct from a local conversion request.
    await putLocalMemo(scope, { ...memo, contentMarkdown: encryptedEnvelope });
    const updated = await getLocalMemo(scope, memo.id);
    expect(updated.encrypted).toBe(true);
    expect(updated.excerpt).toBe("");
    expect(updated.contentText).toBe("");
    expect(updated.contentJson).toEqual({ type: "doc", content: [{ type: "paragraph" }] });

    const remaining = await listLocalMemoRevisions(scope, memo.id);
    expect(remaining.revisions.map((rev) => rev.id)).toEqual(["rev-enc-old"]);

    // Decrypting without explicit e2eeTransition is rejected locally; explicit intent succeeds.
    await expect(
      putLocalMemoUpdate(scope, updated, {
        title: "Vault",
        contentJson: { type: "doc", content: [{ type: "paragraph", content: [{ type: "text", text: "Silent plain" }] }] },
        contentMarkdown: "Silent plain",
        tags: ["vault"],
      }),
    ).rejects.toThrow("encrypted_memo_decrypt_requires_intent");

    const decrypted = await putLocalMemoUpdate(scope, updated, {
      title: "Vault",
      contentJson: { type: "doc", content: [{ type: "paragraph", content: [{ type: "text", text: "Explicit plain" }] }] },
      contentMarkdown: "Explicit plain",
      tags: ["vault"],
      e2eeTransition: "decrypt",
    });
    expect(decrypted.encrypted).toBeUndefined();
    expect(decrypted.contentMarkdown).toBe("Explicit plain");
    expect(decrypted.excerpt).toBe("Explicit plain");
    await expect(putLocalMemoUpdate(scope, decrypted, {
      title: "Vault", contentJson: { type: "doc", content: [{ type: "paragraph" }] },
      contentMarkdown: encryptedEnvelope, tags: ["vault"],
    })).rejects.toMatchObject({ code: "encrypted_memo_conversion_forbidden" });
  });
});


test("encrypted writes reject temporary, revision-zero, and pending-create notes without changing storage", async () => {
  const { encryptNoteContent, emptyDoc } = await import("@edgeever/shared");
  const { createWebRepository } = await import("./repository.ts");
  const { queueMemoCreate, queueMemoUpdate } = await import("./sync-queue.ts");
  const scope = "encryption-guard";
  const original = await createLocalMemo(scope, { notebookId: "nb-guard", contentMarkdown: "plain body" });
  for (const [id, revision, pendingCreate] of [["local_guard", 2, false], ["memo_local_guard", 2, false], ["local:guard", 2, false], ["memo-zero", 0, false], ["memo-pending", 2, true]]) {
    const memo = { ...original, id, revision };
    await putLocalMemo(scope, memo);
    if (pendingCreate) await queueMemoCreate(scope, { temporaryId: id, notebookId: memo.notebookId, title: "", contentMarkdown: "plain body", tags: [], createdAt: memo.createdAt, updatedAt: memo.updatedAt });
    const sealed = await encryptNoteContent({ memoId: id, keyId: "ek_guard12345678", masterKey: new Uint8Array(32).fill(7), plaintextMarkdown: "plain body" });
    const payload = { title: "", tags: [], contentJson: emptyDoc(), contentMarkdown: sealed.markdown, expectedRevision: revision, expectedContentHash: memo.contentHash };
    const beforeQueue = await localDb.syncQueue.toArray();
    for (const write of [() => putLocalMemoUpdate(scope, memo, payload), () => createWebRepository(scope).updateMemo(memo, payload), () => queueMemoUpdate({ ...payload, memoId: id }, scope)]) {
      await expect(write()).rejects.toMatchObject({ code: "e2ee_memo_not_synced" });
      expect(await getLocalMemo(scope, id)).toEqual(memo);
      expect(await localDb.syncQueue.toArray()).toEqual(beforeQueue);
    }
  }
  const sealed = await encryptNoteContent({ memoId: "memo-synced", keyId: "ek_guard12345678", masterKey: new Uint8Array(32).fill(7), plaintextMarkdown: "synced body" });
  const memo = { ...original, id: "memo-synced", revision: 2, contentMarkdown: sealed.markdown };
  await putLocalMemo(scope, memo);
  const input = { title: "", tags: [], contentJson: emptyDoc(), contentMarkdown: sealed.markdown };
  await putLocalMemoUpdate(scope, memo, input);
  await queueMemoUpdate({ ...input, memoId: memo.id, expectedRevision: memo.revision, expectedContentHash: memo.contentHash }, scope);
  expect((await getLocalMemo(scope, memo.id)).contentMarkdown).toBe(sealed.markdown);
  expect((await localDb.syncQueue.get(`memo.update:${memo.id}`)).payload.contentMarkdown).toBe(sealed.markdown);
});

test("remote detail and incremental encryption clear plaintext history, drafts, and emergency copies", async () => {
  const { encryptNoteContent, emptyDoc } = await import("@edgeever/shared");
  const { createWebRepository } = await import("./repository.ts");
  const { persistEmergencyDraft, readEmergencyDraft } = await import("./emergency-draft.ts");
  const { writeOutlineSnapshot, readOutlineSnapshot } = await import("./editor-outline-state.ts");
  const originalWindow = globalThis.window;
  const originalGetMemo = api.getMemo;
  const originalChanges = api.syncChanges;
  const values = new Map();
  globalThis.window = { ...originalWindow, localStorage: { getItem: (key) => values.get(key) ?? null, setItem: (key, value) => values.set(key, value), removeItem: (key) => values.delete(key) }, dispatchEvent: () => {}, setTimeout };
  try {
    const scope = "remote-encryption-cleanup";
    const base = await createLocalMemo(scope, { notebookId: "nb-1", title: "Neutral", contentMarkdown: "old plain secret" });
    const memo = { ...base, id: "memo-ready", revision: 1 };
    await putLocalMemo(scope, memo);
    const draft = { memoId: memo.id, title: "Neutral", tagsText: "", contentJson: memo.contentJson, updatedAt: memo.updatedAt };
    await localDb.drafts.put(draft);
    persistEmergencyDraft(draft);
    const revision = { id: "rev-plain", memoId: memo.id, revision: 0, title: "Neutral", tags: [], contentMarkdown: "old plain secret", contentText: "old plain secret", contentHash: "plain", createdBy: "test", createdAt: memo.createdAt };
    const sealed = await encryptNoteContent({ memoId: memo.id, keyId: "ek_guard12345678", masterKey: new Uint8Array(32).fill(7), plaintextMarkdown: "old plain secret" });
    await putLocalMemoRevisions(scope, [revision, { ...revision, id: "rev-encrypted", contentMarkdown: sealed.markdown }]);
    await putLocalMemoRevisions("other-account", [revision]);
    const cipher = { ...memo, revision: 2, contentHash: "cipher-hash", contentMarkdown: sealed.markdown, contentJson: emptyDoc(), contentText: "", excerpt: "", encrypted: true };
    writeOutlineSnapshot(memo.id, { items: [{ level: 1, pos: 0, text: "Secret heading" }], collapsed: [] });
    await expect((async () => {
      await localDb.transaction("rw", [localDb.memos, localDb.revisions, localDb.drafts], async () => {
        await putLocalMemo(scope, cipher);
        throw new Error("forced rollback");
      });
    })()).rejects.toThrow("forced rollback");
    expect((await getLocalMemo(scope, memo.id)).contentMarkdown).toBe(memo.contentMarkdown);
    expect(await localDb.drafts.get(memo.id)).toBeDefined();
    expect(readEmergencyDraft(memo.id)).not.toBeNull();
    expect(readOutlineSnapshot(memo.id)).not.toBeNull();
    expect((await listLocalMemoRevisions(scope, memo.id)).revisions).toHaveLength(2);
    api.getMemo = async () => ({ memo: cipher });
    await createWebRepository(scope).getMemo(memo.id);
    for (let attempt = 0; attempt < 50; attempt += 1) {
      if ((await getLocalMemo(scope, memo.id))?.encrypted) break;
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    await localDb.syncMeta.bulkPut([{ scope, key: "cursor", value: "1", updatedAt: memo.updatedAt }, { scope, key: "identity", value: "audit", updatedAt: memo.updatedAt }]);
    api.syncChanges = async () => ({ changes: [{ entityType: "memo", operation: "upsert", entityId: memo.id, memo: cipher }], cursor: 2, hasMore: false, syncIdentity: "audit" });
    await syncLocalMirror(scope);
    expect(await localDb.drafts.get(memo.id)).toBeUndefined();
    expect(readEmergencyDraft(memo.id)).toBeNull();
    expect(readOutlineSnapshot(memo.id)).toBeNull();
    expect((await listLocalMemoRevisions(scope, memo.id)).revisions.map((row) => row.id)).toEqual(["rev-encrypted"]);
    expect((await listLocalMemoRevisions("other-account", memo.id)).revisions).toHaveLength(1);
    await localDb.drafts.put({ ...draft, memoId: base.id });
    await putLocalMemo(scope, base);
    expect(await localDb.drafts.get(base.id)).toBeDefined();
  } finally {
    api.getMemo = originalGetMemo;
    api.syncChanges = originalChanges;
    if (originalWindow === undefined) delete globalThis.window;
    else globalThis.window = originalWindow;
  }
});


test("desktop encryption readiness checks the target memo's native outbox", async () => {
  const { assertLocalMemoReadyForEncryption } = await import("./e2ee/memo-encryption-guard.ts");
  const originalWindow = globalThis.window;
  const calls = [];
  let items = [{ kind: "memo.create", entityId: "memo-target", status: "conflict" }];
  globalThis.window = { edgeeverDesktop: { isAvailable: true, sidecarRequest: async (method, params) => {
    calls.push({ method, params });
    return { items };
  } } };
  try {
    await expect(assertLocalMemoReadyForEncryption("memo-target", 1)).rejects.toMatchObject({ code: "e2ee_memo_not_synced" });
    expect(calls).toEqual([{ method: "sync.outbox.list", params: { memoId: "memo-target", includeConflicts: true, limit: 200 } }]);
    items = [{ kind: "memo.update", entityId: "memo-target", status: "pending" }];
    await assertLocalMemoReadyForEncryption("memo-target", 1);
  } finally {
    if (originalWindow === undefined) delete globalThis.window;
    else globalThis.window = originalWindow;
  }
});


test("encrypted cache cleanup reads revisions for the target memo rather than the whole account", async () => {
  const { encryptNoteContent } = await import("@edgeever/shared");
  const scope = "cleanup-read-budget";
  const memo = await createLocalMemo(scope, { notebookId: "nb-1", title: "Neutral", contentMarkdown: "body" });
  const revision = { id: "target-revision", memoId: memo.id, revision: 1, title: "Neutral", tags: [], contentMarkdown: "body", contentText: "body", createdAt: memo.createdAt, actor: "user:test" };
  await putLocalMemoRevisions(scope, [revision, ...Array.from({ length: 200 }, (_, index) => ({
    ...revision, id: `unrelated-${index}`, memoId: `memo-unrelated-${index}`,
  }))]);
  const sealed = await encryptNoteContent({ memoId: memo.id, keyId: "ek_guard12345678", masterKey: new Uint8Array(32).fill(7), plaintextMarkdown: "body" });
  const originalOpenCursor = IDBIndex.prototype.openCursor;
  let revisionsRead = 0;
  IDBIndex.prototype.openCursor = function (...args) {
    const request = originalOpenCursor.apply(this, args);
    if (this.objectStore.name === "revisions") request.addEventListener("success", () => {
      if (request.result) revisionsRead += 1;
    });
    return request;
  };
  try {
    await putLocalMemo(scope, { ...memo, contentMarkdown: sealed.markdown });
    expect(revisionsRead).toBe(1);
  } finally {
    IDBIndex.prototype.openCursor = originalOpenCursor;
  }
  expect((await listLocalMemoRevisions(scope, memo.id)).revisions).toHaveLength(0);
  expect(await localDb.revisions.where("scope").equals(scope).count()).toBe(200);
});
