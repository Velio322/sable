import { useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  RefreshCw,
  ShieldAlert,
  Wrench,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { toast } from '@/hooks/use-toast';
import { clientsApi, getApiErrorMessage, inboundsApi } from '@/lib/api';
import { useUiStore } from '@/lib/store';
import type { Client } from '@/types';

const APP_PRESETS = [
  { id: 'openwrt', label: 'OpenWrt (tachyon-core)', ua: 'tachyon-core/0.6.9', format: 'singbox' },
  { id: 'happ', label: 'Happ iOS', ua: 'Happ/3.2.0', format: '' },
  { id: 'v2rayn', label: 'v2rayN (Xray 26)', ua: 'v2rayN/7.10', format: 'base64' },
  { id: 'hiddify', label: 'Hiddify', ua: 'Hiddify/2.5.7', format: 'singbox' },
  { id: 'mihomo', label: 'Mihomo / Clash', ua: 'Mihomo/1.19', format: 'clash' },
  { id: 'shadowrocket', label: 'Shadowrocket', ua: 'Shadowrocket/2190', format: 'base64' },
];

export function SubscriptionXrayTab({ client }: { client: Client }) {
  const isRu = useUiStore((s) => s.language) === 'ru';
  const [userAgent, setUserAgent] = useState('tachyon-core/0.6.9');
  const [format, setFormat] = useState('singbox');
  const [ip, setIp] = useState('94.19.240.55');
  const [hwid, setHwid] = useState('router-openwrt-01');
  const [result, setResult] = useState<Awaited<ReturnType<typeof clientsApi.subXray>> | null>(null);

  const runMut = useMutation({
    mutationFn: () =>
      clientsApi.subXray(client.id, {
        userAgent,
        format: format || undefined,
        ip: ip || undefined,
        hwid: hwid || undefined,
      }),
    onSuccess: (data) => setResult(data),
    onError: (err) => {
      toast({
        title: isRu ? 'Ошибка симуляции' : 'Simulation failed',
        description: getApiErrorMessage(err, 'Failed'),
        variant: 'destructive',
      });
    },
  });

  const fixMut = useMutation({
    mutationFn: ({ inboundId, action }: { inboundId: string; action: string }) =>
      inboundsApi.autofix(inboundId, action),
    onSuccess: () => {
      toast({ title: isRu ? 'Инбаунд исправлен и отправлен на ноду' : 'Inbound auto-fixed & pushed' });
      runMut.mutate();
    },
    onError: (err) => {
      toast({
        title: isRu ? 'Не удалось исправить' : 'Autofix failed',
        description: getApiErrorMessage(err, 'Failed'),
        variant: 'destructive',
      });
    },
  });

  return (
    <div className="space-y-4">
      <div className="sable-card space-y-3 p-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
            {isRu ? 'Симулятор клиентского запроса' : 'Client Request Simulator'}
          </div>
          <div className="flex flex-wrap gap-1.5">
            {APP_PRESETS.map((p) => (
              <button
                key={p.id}
                type="button"
                onClick={() => {
                  setUserAgent(p.ua);
                  setFormat(p.format);
                }}
                className={`rounded-md border px-2 py-1 text-[11px] transition-colors ${
                  userAgent === p.ua
                    ? 'border-primary bg-primary/15 text-primary'
                    : 'border-border bg-secondary/40 text-muted-foreground hover:text-foreground'
                }`}
              >
                {p.label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-4">
          <div className="sm:col-span-2">
            <Label className="text-[11px]">User-Agent</Label>
            <Input
              value={userAgent}
              onChange={(e) => setUserAgent(e.target.value)}
              className="mt-1 h-8 font-mono text-xs"
            />
          </div>
          <div>
            <Label className="text-[11px]">Format Override</Label>
            <Input
              value={format}
              onChange={(e) => setFormat(e.target.value)}
              placeholder="auto"
              className="mt-1 h-8 font-mono text-xs"
            />
          </div>
          <div>
            <Label className="text-[11px]">Client IP / HWID</Label>
            <div className="mt-1 flex gap-1">
              <Input
                value={ip}
                onChange={(e) => setIp(e.target.value)}
                placeholder="IP"
                className="h-8 font-mono text-xs"
              />
              <Input
                value={hwid}
                onChange={(e) => setHwid(e.target.value)}
                placeholder="x-hwid"
                className="h-8 font-mono text-xs"
              />
            </div>
          </div>
        </div>

        <div className="flex justify-end">
          <Button
            size="sm"
            onClick={() => runMut.mutate()}
            loading={runMut.isPending}
          >
            <RefreshCw className="mr-1.5 h-3.5 w-3.5" />
            {isRu ? 'Прогнать X-Ray трассировку' : 'Run X-Ray Dry-Run'}
          </Button>
        </div>
      </div>

      {result && (
        <div className="space-y-3">
          <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
            <div className="sable-inset p-2.5">
              <div className="text-[10px] uppercase text-muted-foreground">Format / App</div>
              <div className="mt-0.5 font-mono text-xs font-semibold">
                {result.detectedFormat} · {result.detectedProfile}
              </div>
            </div>
            <div className="sable-inset p-2.5">
              <div className="text-[10px] uppercase text-muted-foreground">HWID Gate</div>
              <div className="mt-0.5 flex items-center gap-1.5 text-xs font-semibold">
                {result.hwidCheck.wouldAllow ? (
                  <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                ) : (
                  <ShieldAlert className="h-3.5 w-3.5 text-destructive" />
                )}
                <span>
                  {result.hwidCheck.existingDevices}/{result.hwidCheck.deviceLimit ?? '∞'}
                </span>
              </div>
            </div>
            <div className="sable-inset p-2.5">
              <div className="text-[10px] uppercase text-muted-foreground">
                {isRu ? 'Нод/Записей' : 'Entries'}
              </div>
              <div className="mt-0.5 font-mono text-xs font-semibold">{result.entriesCount}</div>
            </div>
            <div className="sable-inset p-2.5">
              <div className="text-[10px] uppercase text-muted-foreground">Squad</div>
              <div className="mt-0.5 truncate text-xs font-semibold">
                {result.externalSquadName || 'Default'}
              </div>
            </div>
          </div>

          {result.compatibilityWarnings.length > 0 && (
            <div className="space-y-2 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-amber-300">
                <AlertTriangle className="h-4 w-4" />
                <span>
                  {isRu
                    ? `Найдено проблем совместимости: ${result.compatibilityWarnings.length}`
                    : `Compatibility Warnings (${result.compatibilityWarnings.length})`}
                </span>
              </div>
              {result.compatibilityWarnings.map((w, idx) => (
                <div
                  key={`${w.inboundId}-${w.code}-${idx}`}
                  className="flex flex-wrap items-center justify-between gap-2 rounded border border-border/60 bg-background/60 p-2 text-xs"
                >
                  <div className="space-y-0.5">
                    <div className="flex items-center gap-1.5 font-semibold">
                      <Badge variant={w.severity === 'error' ? 'destructive' : 'secondary'}>
                        {w.inboundTag}
                      </Badge>
                      <span className="font-mono text-[11px]">{w.code}</span>
                    </div>
                    <p className="text-[11px] text-muted-foreground">{w.message}</p>
                    <p className="text-[10px] text-muted-foreground">
                      Affected: {w.affectedApps.join(', ')}
                    </p>
                  </div>
                  {w.autofixAction && (
                    <Button
                      size="sm"
                      variant="outline"
                      loading={fixMut.isPending}
                      onClick={() =>
                        fixMut.mutate({ inboundId: w.inboundId, action: w.autofixAction! })
                      }
                    >
                      <Wrench className="mr-1 h-3 w-3" />
                      {isRu ? 'Авто-фикс' : 'Auto-Fix'}
                    </Button>
                  )}
                </div>
              ))}
            </div>
          )}

          {result.srrTrace.length > 0 && (
            <div className="sable-card p-3">
              <div className="mb-2 text-xs font-semibold text-muted-foreground">
                {isRu ? 'Трассировка SRR правил' : 'SRR Evaluation Trace'}
              </div>
              <div className="space-y-1">
                {result.srrTrace.map((rule) => (
                  <div
                    key={rule.id}
                    className="flex items-center justify-between rounded bg-secondary/30 px-2.5 py-1.5 text-xs"
                  >
                    <div className="flex items-center gap-2">
                      <Badge variant={rule.matched ? 'default' : 'outline'} className="text-[10px]">
                        {rule.matched ? 'MATCH' : 'SKIP'}
                      </Badge>
                      <span className="font-medium">{rule.name}</span>
                      <span className="font-mono text-[10px] text-muted-foreground">
                        #{rule.priority}
                      </span>
                    </div>
                    <span className="font-mono text-[11px] text-muted-foreground">
                      {rule.action}
                      {rule.overrideFormat && (
                        <>
                          <ArrowRight className="mx-1 inline h-3 w-3" />
                          {rule.overrideFormat}
                        </>
                      )}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="sable-card p-3">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-xs font-semibold text-muted-foreground">
                {isRu ? 'HTTP Заголовки ответа' : 'HTTP Response Headers'}
              </span>
              <span className="font-mono text-[10px] text-muted-foreground">
                {result.rawLength} bytes
              </span>
            </div>
            <div className="grid grid-cols-1 gap-1 sm:grid-cols-2">
              {result.headers.map((h, i) => (
                <div
                  key={`${h.name}-${i}`}
                  className="truncate rounded bg-secondary/30 px-2 py-1 font-mono text-[11px]"
                  title={`${h.name}: ${h.value}`}
                >
                  <span className="text-primary">{h.name}:</span> {h.value}
                </div>
              ))}
            </div>
          </div>

          <div className="sable-card p-3">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-xs font-semibold text-muted-foreground">
                {isRu ? 'Итоговый payload (раскодированный)' : 'Decoded Subscription Output'}
              </span>
              {result.renderError && (
                <Badge variant="destructive">{result.renderError}</Badge>
              )}
            </div>
            <pre className="rack-inset max-h-64 overflow-auto whitespace-pre-wrap break-all p-2.5 font-mono text-[11px]">
              {result.decodedBody || result.renderError || 'Empty'}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}
