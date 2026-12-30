import { create } from 'zustand';
import { api, buildWsUrl, ensureFreshSessionForUpload, fetchWithAuth } from '../api/client';
import type { TransferHostResult, TransferJob } from '../types';
import { filterReadableFiles, getFileRelativePath, refreshFileHandle } from '../utils/fileUpload';
import { recordActiveUploadProgress } from '../utils/sessionActivity';
import { toast } from './feedbackStore';

export interface StartResumableUploadParams {
  hostIds: string[];
  files: File[];
  targetDir: string;
  conflictPolicy?: 'overwrite' | 'skip';
  fileMode?: string;
  postCommand?: string;
  postUseSudo?: boolean;
  concurrency?: number;
  relayMode?: 'relay' | 'direct';
  relayHostId?: string;
}

interface ClientUploadRuntime {
  files: File[];
  chunkSize: number;
  abort?: AbortController;
  pausing?: boolean;
  stopping?: boolean;
  uploading: boolean;
}

// Keep non-serializable File handles, AbortControllers, and WebSockets outside Zustand state.
const runtimes = new Map<string, ClientUploadRuntime>();
const sockets = new Map<string, WebSocket>();

interface TransferState {
  jobs: TransferJob[];
  activeJobId: string | null;
  clientSpeedBps: Record<string, number>;
  clientError: Record<string, string>;
  loadingHistory: boolean;

  setActiveJobId: (id: string | null) => void;
  fetchJobs: () => Promise<void>;
  subscribeJobWS: (jobId: string) => void;
  startResumableUpload: (params: StartResumableUploadParams) => Promise<TransferJob>;
  pauseJob: (jobId: string) => Promise<void>;
  resumeJob: (
    jobId: string,
    reselectedFiles?: File[]
  ) => Promise<{ needReselectFiles?: boolean }>;
  stopJob: (jobId: string) => Promise<void>;
  retryJob: (jobId: string) => Promise<void>;
  deleteJob: (jobId: string) => Promise<void>;
  hasLocalFiles: (jobId: string) => boolean;
}

function upsertJob(list: TransferJob[], job: TransferJob): TransferJob[] {
  const idx = list.findIndex((j) => j.id === job.id);
  if (idx >= 0) {
    const next = [...list];
    next[idx] = job;
    return next;
  }
  return [job, ...list];
}

function closeSocket(jobId: string) {
  const ws = sockets.get(jobId);
  if (ws) {
    sockets.delete(jobId);
    try {
      ws.close();
    } catch {
      // ignore
    }
  }
}

export const useTransferStore = create<TransferState>((set, get) => {
  const patchJob = (jobId: string, updater: (job: TransferJob) => TransferJob) => {
    set((state) => ({
      jobs: state.jobs.map((j) => (j.id === jobId ? updater(j) : j)),
    }));
  };

  const pendingSockets = new Set<string>();

  const subscribeJobWS = (jobId: string) => {
    if (sockets.has(jobId) || pendingSockets.has(jobId)) return;
    pendingSockets.add(jobId);
    void buildWsUrl(`/api/ws/transfers/${jobId}`)
      .then((wsUrl) => {
        pendingSockets.delete(jobId);
        if (sockets.has(jobId)) return;
        const ws = new WebSocket(wsUrl);
        sockets.set(jobId, ws);

        ws.onmessage = (ev) => {
          try {
            const msg = JSON.parse(ev.data);
            if (msg.type === 'snapshot' && msg.job) {
              set((s) => ({ jobs: upsertJob(s.jobs, msg.job) }));
            } else if (msg.type === 'host_progress' && msg.hostResult) {
              const hr: TransferHostResult = msg.hostResult;
              patchJob(jobId, (prev) => {
                const list = [...(prev.hostResults || [])];
                const idx = list.findIndex((x) => x.hostId === hr.hostId);
                if (idx >= 0) list[idx] = hr;
                else list.push(hr);
                return { ...prev, hostResults: list };
              });
            } else if (msg.type === 'job_status') {
              patchJob(jobId, (prev) => ({
                ...prev,
                status: msg.jobStatus || prev.status,
                uploadedBytes:
                  typeof msg.uploadedBytes === 'number' && msg.uploadedBytes > 0
                    ? msg.uploadedBytes
                    : prev.uploadedBytes,
                relayHostId: msg.relayHostId || prev.relayHostId,
                relayHostName: msg.relayHostName || prev.relayHostName,
              }));
            } else if (msg.type === 'job_done') {
              patchJob(jobId, (prev) => ({ ...prev, status: msg.jobStatus || prev.status }));
              closeSocket(jobId);
              void get().fetchJobs();
            }
          } catch {
            // ignore
          }
        };

        ws.onclose = () => {
          if (sockets.get(jobId) === ws) {
            sockets.delete(jobId);
          }
        };
      })
      .catch(() => {
        pendingSockets.delete(jobId);
      });
  };

  const pumpClientChunks = async (jobId: string) => {
    const rt = runtimes.get(jobId);
    if (!rt || rt.uploading) return;
    rt.uploading = true;
    rt.pausing = false;
    rt.stopping = false;
    const abort = new AbortController();
    rt.abort = abort;

    set((s) => {
      const nextErr = { ...s.clientError };
      delete nextErr[jobId];
      return { clientError: nextErr };
    });

    try {
      await ensureFreshSessionForUpload(true);
      // Query exact on-disk upload offsets so pause/resume or reconnect never duplicates bytes.
      const stateRes = await api.get<{ job: TransferJob; complete: boolean; chunkSize: number }>(
        `/api/transfers/${jobId}/upload-state`
      );
      const serverJob = stateRes.job;
      const chunkSize = stateRes.chunkSize || rt.chunkSize || 4 * 1024 * 1024;
      set((s) => ({ jobs: upsertJob(s.jobs, serverJob) }));

      if (!stateRes.complete) {
        const startTs = performance.now();
        let newlySent = 0;
        // Start at 4 MiB and dynamically scale chunk size (256 KiB .. 16 MiB) based on real throughput:
        // - Fast links scale up (4 MiB -> 8 MiB -> 16 MiB) to minimize HTTP RTT overhead
        // - Slow links proactively scale down when a chunk takes >12s to avoid gateway timeouts
        // - 413 Payload Too Large caps maxSafeChunkSize below the rejected size (e.g. 768 KiB for Nginx default 1m)
        const MIN_CHUNK_SIZE = 256 * 1024;
        const MAX_CHUNK_SIZE = 16 * 1024 * 1024;
        let maxSafeChunkSize = MAX_CHUNK_SIZE;
        let curChunkSize = Math.min(Math.max(chunkSize, 4 * 1024 * 1024), MAX_CHUNK_SIZE);

        for (let fi = 0; fi < rt.files.length; fi++) {
          let file = rt.files[fi];
          let offset = serverJob.files[fi]?.uploadedBytes || 0;
          if (offset > file.size) offset = file.size;

          // Handle zero-byte files cleanly with one empty chunk write.
          if (file.size === 0 && offset === 0) {
            const res = await fetchWithAuth(
              `/api/transfers/${jobId}/chunk?fileIndex=${fi}&offset=0`,
              {
                method: 'PUT',
                body: new Uint8Array(0),
                signal: abort.signal,
              }
            );
            if (!res.ok) {
              throw new Error(`Chunk upload failed for ${getFileRelativePath(file)} (${res.status})`);
            }
            continue;
          }

          while (offset < file.size) {
            if (abort.signal.aborted) {
              return;
            }

            // Read the chunk into an in-memory ArrayBuffer BEFORE calling fetch().
            // Passing a File-backed Blob directly to fetch() uses Chromium's UploadFileElementReader,
            // which fails with net::ERR_UPLOAD_FILE_CHANGED whenever OS/Finder/build metadata changes
            // or a drag-and-drop FileEntry snapshot drifts across retries.
            const readEnd = Math.min(file.size, offset + curChunkSize);
            let chunkBuf: ArrayBuffer;
            try {
              chunkBuf = await file.slice(offset, readEnd).arrayBuffer();
            } catch (readErr: any) {
              const refreshed = await refreshFileHandle(file);
              if (refreshed && refreshed.size === file.size) {
                file = refreshed;
                rt.files[fi] = refreshed;
                chunkBuf = await file.slice(offset, readEnd).arrayBuffer();
              } else {
                const fileLabel = getFileRelativePath(file);
                throw new Error(
                  `${fileLabel}: Local file changed or became unreadable during upload (${readErr?.message || 'NotReadableError'}). Please re-select or drop the file again.`
                );
              }
            }

            let respData: {
              uploadedBytes: number;
              totalUploadedBytes: number;
              totalBytes: number;
            } | null = null;
            let lastErr: any = null;
            let sentLen = 0;
            let lastChunkElapsedMs = 0;

            for (let attempt = 0; attempt < 5; attempt++) {
              const attemptLen = Math.min(chunkBuf.byteLength, curChunkSize);
              const payload = attemptLen === chunkBuf.byteLength ? chunkBuf : chunkBuf.slice(0, attemptLen);
              sentLen = payload.byteLength;

              const chunkAbort = new AbortController();
              const onParentAbort = () => chunkAbort.abort();
              if (abort.signal.aborted) {
                return;
              }
              abort.signal.addEventListener('abort', onParentAbort, { once: true });
              let timedOut = false;
              const chunkTimer = window.setTimeout(() => {
                timedOut = true;
                chunkAbort.abort();
              }, 45_000);
              const chunkStartTs = performance.now();

              try {
                const res = await fetchWithAuth(
                  `/api/transfers/${jobId}/chunk?fileIndex=${fi}&offset=${offset}`,
                  {
                    method: 'PUT',
                    headers: {
                      'Content-Type': 'application/octet-stream',
                    },
                    body: payload,
                    signal: chunkAbort.signal,
                  }
                );
                if (!res.ok) {
                  const txt = await res.text();
                  let msg = `Chunk upload failed (${res.status})`;
                  try {
                    const parsed = JSON.parse(txt);
                    if (parsed?.error) msg = parsed.error;
                  } catch {
                    if (txt) msg = txt;
                  }
                  // Do not retry if paused/stopped on server.
                  if (res.status === 409) {
                    return;
                  }
                  // Hard ceiling on proxy payload limit (413): cap permanently for this upload
                  if (res.status === 413 && curChunkSize > MIN_CHUNK_SIZE) {
                    const nextSize = sentLen > 768 * 1024 ? 768 * 1024 : Math.max(MIN_CHUNK_SIZE, Math.floor(sentLen / 2));
                    maxSafeChunkSize = Math.min(maxSafeChunkSize, nextSize);
                    curChunkSize = nextSize;
                  } else if ((res.status === 502 || res.status === 504) && curChunkSize > MIN_CHUNK_SIZE) {
                    curChunkSize = Math.max(MIN_CHUNK_SIZE, Math.floor(curChunkSize / 2));
                  }
                  throw new Error(msg);
                }
                respData = await res.json();
                lastChunkElapsedMs = performance.now() - chunkStartTs;
                lastErr = null;
                break;
              } catch (err: any) {
                if (abort.signal.aborted || (!timedOut && err?.name === 'AbortError')) {
                  return;
                }
                const failElapsedMs = performance.now() - chunkStartTs;
                if (curChunkSize > MIN_CHUNK_SIZE) {
                  if (!timedOut && failElapsedMs < 2000 && sentLen > 768 * 1024) {
                    // Fast connection reset/close on >768 KiB usually means a reverse-proxy body limit (e.g. Nginx 1m)
                    const nextSize = 768 * 1024;
                    maxSafeChunkSize = Math.min(maxSafeChunkSize, nextSize);
                    curChunkSize = nextSize;
                  } else {
                    curChunkSize = Math.max(MIN_CHUNK_SIZE, Math.floor(curChunkSize / 2));
                  }
                }
                const fileLabel = getFileRelativePath(file);
                const reason = timedOut ? 'Chunk upload timed out (>45s)' : (err?.message || 'Chunk upload failed');
                lastErr = new Error(`${fileLabel}: ${reason}`);
                await new Promise((r) => setTimeout(r, 600 * (attempt + 1)));
              } finally {
                window.clearTimeout(chunkTimer);
                abort.signal.removeEventListener('abort', onParentAbort);
              }
            }

            if (lastErr) {
              throw lastErr;
            }

            // Dynamic chunk sizing based on observed chunk latency (target ~2.5s - 12s per chunk)
            if (sentLen >= curChunkSize) {
              if (lastChunkElapsedMs < 2500 && curChunkSize < maxSafeChunkSize) {
                curChunkSize = Math.min(maxSafeChunkSize, curChunkSize * 2);
              } else if (lastChunkElapsedMs > 12000 && curChunkSize > 512 * 1024) {
                curChunkSize = Math.max(512 * 1024, Math.floor(curChunkSize / 2));
              }
            }

            offset += sentLen;
            newlySent += sentLen;
            recordActiveUploadProgress();
            const elapsedSec = Math.max(0.05, (performance.now() - startTs) / 1000);
            const speed = newlySent / elapsedSec;

            if (respData) {
              patchJob(jobId, (prev) => ({
                ...prev,
                uploadedBytes: respData!.totalUploadedBytes,
                files: prev.files.map((f, idx) =>
                  idx === fi ? { ...f, uploadedBytes: respData!.uploadedBytes } : f
                ),
              }));
              set((s) => ({
                clientSpeedBps: { ...s.clientSpeedBps, [jobId]: speed },
              }));
            }
          }
        }
      }

      if (abort.signal.aborted) return;

      // Stage 1 finished -> kick off Stage 2 (Relay / SFTP distribution) in background!
      set((s) => ({
        clientSpeedBps: { ...s.clientSpeedBps, [jobId]: 0 },
      }));
      const started = await api.post<TransferJob>(`/api/transfers/${jobId}/start`);
      set((s) => ({ jobs: upsertJob(s.jobs, started) }));
      subscribeJobWS(jobId);
      // Free browser File references once control node has full copy.
      runtimes.delete(jobId);
    } catch (err: any) {
      if (err?.name === 'AbortError' || rt.pausing || rt.stopping) {
        return;
      }
      // On unexpected network failure during chunk upload, pause gracefully so user can resume!
      set((s) => ({
        clientError: { ...s.clientError, [jobId]: err?.message || 'Upload interrupted' },
        clientSpeedBps: { ...s.clientSpeedBps, [jobId]: 0 },
      }));
      try {
        const paused = await api.post<TransferJob>(`/api/transfers/${jobId}/pause`);
        set((s) => ({ jobs: upsertJob(s.jobs, paused) }));
      } catch {
        // ignore
      }
    } finally {
      const cur = runtimes.get(jobId);
      if (cur) {
        cur.uploading = false;
        cur.abort = undefined;
      }
    }
  };

  return {
    jobs: [],
    activeJobId: null,
    clientSpeedBps: {},
    clientError: {},
    loadingHistory: false,

    setActiveJobId: (id) => {
      set({ activeJobId: id });
      if (id) {
        const j = get().jobs.find((x) => x.id === id);
        if (j && (j.status === 'running' || j.status === 'uploading_client' || j.status === 'paused')) {
          subscribeJobWS(id);
        }
      }
    },

    fetchJobs: async () => {
      set({ loadingHistory: true });
      try {
        const list = await api.get<TransferJob[]>('/api/transfers');
        set((s) => {
          const merged = list || [];
          // Subscribe WS for any currently running jobs so live progress stays updated everywhere.
          for (const j of merged) {
            if (j.status === 'running') {
              subscribeJobWS(j.id);
            }
          }
          return {
            jobs: merged,
            activeJobId:
              s.activeJobId && merged.some((x) => x.id === s.activeJobId)
                ? s.activeJobId
                : s.activeJobId,
          };
        });
      } catch {
        // ignore
      } finally {
        set({ loadingHistory: false });
      }
    },

    subscribeJobWS,

    startResumableUpload: async (params) => {
      const { readable, skipped } = await filterReadableFiles(params.files);
      if (skipped.length > 0) {
        const preview = skipped.slice(0, 3).join(', ') + (skipped.length > 3 ? ` … (+${skipped.length - 3})` : '');
        toast.warning(`已自动跳过 ${skipped.length} 个不可读/失效软链文件：${preview}`, 7000);
      }
      if (readable.length === 0) {
        throw new Error('没有可上传的有效文件 / No readable files to upload');
      }

      const initRes = await api.post<{ job: TransferJob; chunkSize: number }>('/api/transfers/init', {
        hostIds: params.hostIds,
        targetDir: params.targetDir,
        conflictPolicy: params.conflictPolicy || 'overwrite',
        fileMode: params.fileMode || '',
        postCommand: params.postCommand || '',
        postUseSudo: !!params.postUseSudo,
        concurrency: params.concurrency || 8,
        relayMode: params.relayMode || (params.hostIds.length > 1 ? 'relay' : 'direct'),
        relayHostId: params.relayHostId || '',
        files: readable.map((f) => ({ name: getFileRelativePath(f), size: f.size })),
      });

      const job = initRes.job;
      const chunkSize = initRes.chunkSize || 4 * 1024 * 1024;
      runtimes.set(job.id, {
        files: [...readable],
        chunkSize,
        uploading: false,
      });

      set((s) => ({
        jobs: upsertJob(s.jobs, job),
        activeJobId: job.id,
      }));
      subscribeJobWS(job.id);

      // Run chunked upload asynchronously in background so caller/UI stays responsive!
      void pumpClientChunks(job.id);
      return job;
    },

    pauseJob: async (jobId) => {
      const rt = runtimes.get(jobId);
      if (rt) {
        rt.pausing = true;
        rt.abort?.abort();
      }
      set((s) => ({ clientSpeedBps: { ...s.clientSpeedBps, [jobId]: 0 } }));
      const updated = await api.post<TransferJob>(`/api/transfers/${jobId}/pause`);
      set((s) => ({ jobs: upsertJob(s.jobs, updated) }));
    },

    resumeJob: async (jobId, reselectedFiles) => {
      if (reselectedFiles && reselectedFiles.length > 0) {
        const existing = runtimes.get(jobId);
        runtimes.set(jobId, {
          files: [...reselectedFiles],
          chunkSize: existing?.chunkSize || 4 * 1024 * 1024,
          uploading: false,
        });
      }

      const res = await api.post<{
        needClientUpload: boolean;
        chunkSize?: number;
        job: TransferJob;
      }>(`/api/transfers/${jobId}/resume`);

      set((s) => ({
        jobs: upsertJob(s.jobs, res.job),
        activeJobId: jobId,
      }));
      subscribeJobWS(jobId);

      if (res.needClientUpload) {
        const rt = runtimes.get(jobId);
        if (!rt || rt.files.length === 0) {
          // Page was refreshed mid-Stage-1; ask UI to let user re-select the exact same file(s) to continue from server offset.
          return { needReselectFiles: true };
        }
        if (res.chunkSize) rt.chunkSize = res.chunkSize;
        void pumpClientChunks(jobId);
      }
      return { needReselectFiles: false };
    },

    stopJob: async (jobId) => {
      const rt = runtimes.get(jobId);
      if (rt) {
        rt.stopping = true;
        rt.abort?.abort();
        runtimes.delete(jobId);
      }
      set((s) => ({ clientSpeedBps: { ...s.clientSpeedBps, [jobId]: 0 } }));
      const updated = await api.post<TransferJob>(`/api/transfers/${jobId}/stop`);
      closeSocket(jobId);
      set((s) => ({ jobs: upsertJob(s.jobs, updated) }));
    },

    retryJob: async (jobId) => {
      await api.post(`/api/transfers/${jobId}/retry`);
      const refreshed = await api.get<TransferJob>(`/api/transfers/${jobId}`);
      set((s) => ({
        jobs: upsertJob(s.jobs, { ...refreshed, status: 'running' }),
        activeJobId: jobId,
      }));
      subscribeJobWS(jobId);
    },

    deleteJob: async (jobId) => {
      const rt = runtimes.get(jobId);
      if (rt) {
        rt.stopping = true;
        rt.abort?.abort();
        runtimes.delete(jobId);
      }
      closeSocket(jobId);
      await api.del(`/api/transfers/${jobId}`);
      set((s) => ({
        jobs: s.jobs.filter((j) => j.id !== jobId),
        activeJobId: s.activeJobId === jobId ? null : s.activeJobId,
      }));
    },

    hasLocalFiles: (jobId) => {
      const rt = runtimes.get(jobId);
      return !!rt && rt.files.length > 0;
    },
  };
});
