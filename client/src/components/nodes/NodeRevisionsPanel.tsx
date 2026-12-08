import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { CheckCircle2, Flame, GitCompare, History, RotateCcw, ShieldAlert } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { ConfirmDialog } from '@/components/ui/ConfirmDialog';
import { toast } from '@/hooks/use-toast';
import { getApiErrorMessage, revisionsApi } from '@/lib/api';
import { useUiStore } from '@/lib/store';

export function NodeRevisionsPanel({ nodeId }: { nodeId: string }) {
  const isRu = useUiStore((s) => s.language) === 'ru';
  const qc = useQueryClient();
  const [selectedRevId, setSelectedRevId] = useState<string | null>(null);
  const [diffView, setDiffView] = useState<'unified' | 'split'>('unified');
  const [autoRollback, setAutoRollback] = useState(true);
  const [confirmRollbackRev, setConfirmRollbackRev] = useState<{ id: string; rev: number } | null>(null);
  const [canaryResult, setCanaryResult] = useState<Awaited<ReturnType<typeof revisionsApi.canaryApply>> | null>(null);

  const listQuery = useQuery({
    queryKey: ['node-revisions', nodeId],
    queryFn: () => revisionsApi.list(nodeId),
    enabled: Boolean(nodeId),
  });

  const activeId = selectedRevId ?? listQuery.data?.[0]?.id ?? null;

  const diffQuery = useQuery({
    queryKey: ['node-revision-diff', nodeId, activeId],
    queryFn: () => revisionsApi.get(nodeId, activeId!),
    enabled: Boolean(nodeId && activeId),
  });

  const canaryMut = useMutation({
    mutationFn: () => revisionsApi.canaryApply(nodeId, autoRollback),
    onSuccess: (res) => {
      setCanaryResult(res);
      qc.invalidateQueries({ queryKey: ['node-revisions', nodeId] });
      toast({
        title:
          res.status === 'ROLLED_BACK'
            ? isRu
              ? `Canary провалился — авто-откат к #${res.rolledBackTo}`
              : `Canary failed — auto-rolled back to #${res.rolledBackTo}`
            : isRu
              ? 'Canary Apply успешно подтверждён'
              : 'Canary Apply verified',
        variant: res.status === 'ROLLED_BACK' ? 'destructive' : 'default',
      });
    },
    onError: (err) => {
      toast({
        title: isRu ? 'Ошибка Canary Apply' : 'Canary Apply failed',
        description: getApiErrorMessage(err, 'Failed'),
        variant: 'destructive',
      });
    },
  });

  const rollbackMut = useMutation({
    mutationFn: (revId: string) => revisionsApi.rollback(nodeId, revId),
    onSuccess: (res) => {
      setConfirmRollbackRev(null);
      qc.invalidateQueries({ queryKey: ['node-revisions', nodeId] });
      qc.invalidateQueries({ queryKey: ['node', nodeId] });
      toast({
        title: isRu
          ? `Конфиг откачен к ревизии #${res.rolledBackTo}`
          : `Rolled back to revision #${res.rolledBackTo}`,
      });
    },
    onError: (err) => {
      toast({
        title: isRu ? 'Ошибка отката' : 'Rollback failed',
        description: getApiErrorMessage(err, 'Failed'),
        variant: 'destructive',
      });
    },
  });

  const revisions = listQuery.data ?? [];

  return (
    <div className="space-y-4">
      <div className="sable-card flex flex-wrap items-center justify-between gap-3 p-3.5">
        <div className="flex items-center gap-2">
          <History className="h-4 w-4 text-primary" />
          <div>
            <div className="text-sm font-semibold">
              {isRu ? 'Ревизии конфига & Canary-деплой' : 'Config Revisions & Canary Rollout'}
            </div>
            <div className="text-xs text-muted-foreground">
              {isRu
                ? 'Снимки создаются при каждом CONFIG_SYNC. Canary тестирует реальный Xray handshake.'
                : 'Immutable snapshots captured on every CONFIG_SYNC with live E2E canary verification.'}
            </div>
          </div>
        </div>
        <div className="flex items-center gap-3">
          <label className="flex cursor-pointer items-center gap-1.5 text-xs text-muted-foreground">
            <input
              type="checkbox"
              checked={autoRollback}
              onChange={(e) => setAutoRollback(e.target.checked)}
              className="rounded border-border"
            />
            <span>{isRu ? 'Авто-откат при провале' : 'Auto-rollback on fail'}</span>
          </label>
          <Button
            size="sm"
            onClick={() => canaryMut.mutate()}
            loading={canaryMut.isPending}
          >
            <Flame className="mr-1.5 h-3.5 w-3.5" />
            Canary Apply
          </Button>
        </div>
      </div>

      {canaryResult && (
        <div
          className={`rounded-lg border p-3 text-xs ${
            canaryResult.status === 'ROLLED_BACK'
              ? 'border-destructive/40 bg-destructive/10'
              : 'border-emerald-500/40 bg-emerald-500/10'
          }`}
        >
          <div className="flex items-center justify-between font-semibold">
            <span className="flex items-center gap-1.5">
              {canaryResult.status === 'ROLLED_BACK' ? (
                <ShieldAlert className="h-4 w-4 text-destructive" />
              ) : (
                <CheckCircle2 className="h-4 w-4 text-emerald-400" />
              )}
              Canary Status: {canaryResult.status}
            </span>
            <span className="font-mono">
              {canaryResult.testedModes - canaryResult.failedModes}/{canaryResult.testedModes} modes passed
            </span>
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="sable-card divide-y divide-border/60 lg:col-span-4">
          <div className="px-3 py-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
            {isRu ? `История (${revisions.length})` : `Snapshots (${revisions.length})`}
          </div>
          {revisions.length === 0 ? (
            <div className="p-4 text-xs text-muted-foreground">
              {isRu
                ? 'Пока нет снимков — появятся после следующего Push Config.'
                : 'No snapshots yet — recorded automatically on next Push Config.'}
            </div>
          ) : (
            <div className="max-h-[420px] overflow-auto divide-y divide-border/40">
              {revisions.map((r) => (
                <div
                  key={r.id}
                  onClick={() => setSelectedRevId(r.id)}
                  className={`cursor-pointer p-3 transition-colors ${
                    activeId === r.id ? 'bg-primary/10' : 'hover:bg-secondary/40'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-semibold">rev #{r.revision}</span>
                    <Badge
                      variant={
                        r.canaryStatus === 'ROLLED_BACK'
                          ? 'destructive'
                          : r.canaryStatus === 'VERIFIED'
                            ? 'default'
                            : 'secondary'
                      }
                      className="text-[10px]"
                    >
                      {r.canaryStatus}
                    </Badge>
                  </div>
                  <div className="mt-1 truncate text-xs text-foreground">
                    {r.reason || 'Config sync'}
                  </div>
                  <div className="mt-1 flex items-center justify-between text-[10px] text-muted-foreground">
                    <span>{r.actorName || 'system'}</span>
                    <span className="font-mono">{new Date(r.createdAt).toLocaleString()}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="sable-card p-3.5 lg:col-span-8">
          {!diffQuery.data ? (
            <div className="flex h-48 items-center justify-center text-xs text-muted-foreground">
              {isRu ? 'Выберите ревизию для просмотра Diff' : 'Select a revision to inspect diff'}
            </div>
          ) : (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/60 pb-2.5">
                <div className="flex items-center gap-2">
                  <GitCompare className="h-4 w-4 text-primary" />
                  <span className="font-mono text-xs font-semibold">
                    rev #{diffQuery.data.revision}
                  </span>
                  {diffQuery.data.previousRevision && (
                    <span className="font-mono text-[11px] text-muted-foreground">
                      vs #{diffQuery.data.previousRevision}
                    </span>
                  )}
                </div>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() =>
                    setConfirmRollbackRev({
                      id: diffQuery.data.id,
                      rev: diffQuery.data.revision,
                    })
                  }
                >
                  <RotateCcw className="mr-1.5 h-3.5 w-3.5" />
                  {isRu ? 'Откатить к этой ревизии' : 'Rollback to rev'}
                </Button>
              </div>

              <div className="flex flex-wrap gap-1.5 text-[11px]">
                {diffQuery.data.summary.added.map((t) => (
                  <Badge key={`a-${t}`} className="bg-emerald-500/20 text-emerald-300">
                    + {t}
                  </Badge>
                ))}
                {diffQuery.data.summary.changed.map((t) => (
                  <Badge key={`c-${t}`} className="bg-amber-500/20 text-amber-300">
                    ~ {t}
                  </Badge>
                ))}
                {diffQuery.data.summary.removed.map((t) => (
                  <Badge key={`r-${t}`} className="bg-destructive/20 text-destructive">
                    - {t}
                  </Badge>
                ))}
              </div>

              <div className="flex items-center justify-between gap-2">
                <div className="text-xs font-medium text-muted-foreground">
                  {isRu ? 'Изменения конфига' : 'Config Diff'} ({diffQuery.data.diffLines.length})
                </div>
                <div className="inline-flex rounded-md border border-border/70 bg-muted/30 p-0.5 text-[11px]">
                  <button
                    type="button"
                    onClick={() => setDiffView('unified')}
                    className={`px-2 py-0.5 rounded ${diffView === 'unified' ? 'bg-background text-foreground shadow-sm' : 'text-muted-foreground'}`}
                  >
                    Unified
                  </button>
                  <button
                    type="button"
                    onClick={() => setDiffView('split')}
                    className={`px-2 py-0.5 rounded ${diffView === 'split' ? 'bg-background text-foreground shadow-sm' : 'text-muted-foreground'}`}
                  >
                    Side-by-Side
                  </button>
                </div>
              </div>
              <div className="rack-inset max-h-[360px] overflow-auto p-2.5 font-mono text-[11px] leading-relaxed">
                {diffQuery.data.diffLines.length === 0 ? (
                  <div className="text-muted-foreground">
                    {isRu ? 'Нет отличий по строкам от предыдущего снимка.' : 'No line differences vs previous snapshot.'}
                  </div>
                ) : diffView === 'unified' ? (
                  diffQuery.data.diffLines.slice(0, 300).map((d, idx) => (
                    <div
                      key={idx}
                      className={`flex items-start gap-2 px-1 ${
                        d.kind === 'added'
                          ? 'bg-emerald-500/10 text-emerald-300'
                          : d.kind === 'removed'
                            ? 'bg-destructive/10 text-red-300'
                            : 'text-muted-foreground/80'
                      }`}
                    >
                      <span className="w-8 shrink-0 text-right opacity-50 select-none">
                        {d.oldLine ?? ''}
                      </span>
                      <span className="w-8 shrink-0 text-right opacity-50 select-none">
                        {d.newLine ?? ''}
                      </span>
                      <span className="w-3 shrink-0 select-none">
                        {d.kind === 'added' ? '+' : d.kind === 'removed' ? '-' : ' '}
                      </span>
                      <span className="whitespace-pre-wrap break-all">{d.line}</span>
                    </div>
                  ))
                ) : (
                  (() => {
                    const lines = diffQuery.data.diffLines.slice(0, 300);
                    const rows: Array<{
                      left?: { num?: number | null; text: string; kind: 'context' | 'removed' };
                      right?: { num?: number | null; text: string; kind: 'context' | 'added' };
                    }> = [];
                    let i = 0;
                    while (i < lines.length) {
                      const cur = lines[i];
                      if (cur.kind === 'context') {
                        rows.push({
                          left: { num: cur.oldLine, text: cur.line, kind: 'context' },
                          right: { num: cur.newLine, text: cur.line, kind: 'context' },
                        });
                        i += 1;
                      } else if (cur.kind === 'removed') {
                        const removedBatch: typeof lines = [];
                        while (i < lines.length && lines[i].kind === 'removed') {
                          removedBatch.push(lines[i]);
                          i += 1;
                        }
                        const addedBatch: typeof lines = [];
                        while (i < lines.length && lines[i].kind === 'added') {
                          addedBatch.push(lines[i]);
                          i += 1;
                        }
                        const maxLen = Math.max(removedBatch.length, addedBatch.length);
                        for (let k = 0; k < maxLen; k += 1) {
                          rows.push({
                            left: removedBatch[k]
                              ? { num: removedBatch[k].oldLine, text: removedBatch[k].line, kind: 'removed' }
                              : undefined,
                            right: addedBatch[k]
                              ? { num: addedBatch[k].newLine, text: addedBatch[k].line, kind: 'added' }
                              : undefined,
                          });
                        }
                      } else {
                        rows.push({
                          right: { num: cur.newLine, text: cur.line, kind: 'added' },
                        });
                        i += 1;
                      }
                    }
                    return rows.map((row, idx) => (
                      <div key={idx} className="grid grid-cols-2 gap-2 border-b border-border/20 last:border-b-0">
                        <div
                          className={`flex items-start gap-1.5 px-1 ${
                            row.left?.kind === 'removed' ? 'bg-destructive/10 text-red-300' : 'text-muted-foreground/80'
                          }`}
                        >
                          <span className="w-7 shrink-0 text-right opacity-50 select-none">{row.left?.num ?? ''}</span>
                          <span className="whitespace-pre-wrap break-all">{row.left?.text ?? ''}</span>
                        </div>
                        <div
                          className={`flex items-start gap-1.5 px-1 ${
                            row.right?.kind === 'added' ? 'bg-emerald-500/10 text-emerald-300' : 'text-muted-foreground/80'
                          }`}
                        >
                          <span className="w-7 shrink-0 text-right opacity-50 select-none">{row.right?.num ?? ''}</span>
                          <span className="whitespace-pre-wrap break-all">{row.right?.text ?? ''}</span>
                        </div>
                      </div>
                    ));
                  })()
                )}
              </div>
            </div>
          )}
        </div>
      </div>

      <ConfirmDialog
        open={Boolean(confirmRollbackRev)}
        onOpenChange={(o) => !o && setConfirmRollbackRev(null)}
        title={
          isRu
            ? `Откатить конфиг к rev #${confirmRollbackRev?.rev}?`
            : `Rollback node to rev #${confirmRollbackRev?.rev}?`
        }
        description={
          isRu
            ? 'Восстановит инбаунды и Xray Profile из снимка и сразу отправит CONFIG_SYNC на ноду.'
            : 'Restores inbounds & Xray Profile from snapshot and pushes CONFIG_SYNC to the node.'
        }
        confirmLabel={isRu ? 'Откатить' : 'Rollback'}
        loading={rollbackMut.isPending}
        onConfirm={() => confirmRollbackRev && rollbackMut.mutate(confirmRollbackRev.id)}
      />
    </div>
  );
}
