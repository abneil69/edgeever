import { assertMemoReadyForEncryption, type DesktopRpcResponses } from "@edgeever/shared";
import { localDb } from "../local-db";
import { isNativeDesktopRuntime } from "../runtime";

export const assertLocalMemoReadyForEncryption = async (memoId: string, revision: number): Promise<void> => {
  assertMemoReadyForEncryption(memoId, revision);

  if (isNativeDesktopRuntime() && window.edgeeverDesktop?.sidecarRequest) {
    const { items } = await window.edgeeverDesktop.sidecarRequest<DesktopRpcResponses["sync.outbox.list"]>("sync.outbox.list", {
      memoId,
      includeConflicts: true,
      limit: 200,
    });
    assertMemoReadyForEncryption(memoId, revision, items.some((item) => item.kind === "memo.create"));
    return;
  }

  const pendingCreate = await localDb.syncQueue.get(`memo.create:${memoId}`);
  assertMemoReadyForEncryption(memoId, revision, pendingCreate?.kind === "memo.create");
};
