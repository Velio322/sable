import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useMutation, useQuery } from '@tanstack/react-query';
import {
  CheckCircle2,
  Copy,
  ExternalLink,
  Laptop,
  RefreshCw,
  Server,
  ShieldAlert,
  Smartphone,
  Trash2,
  Wrench,
} from 'lucide-react';
import { QRCodeSVG } from 'qrcode.react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { toast } from '@/hooks/use-toast';
import { getApiErrorMessage, tmaApi } from '@/lib/api';

declare global {
  interface Window {
    Telegram?: {
      WebApp?: {
        initData?: string;
        ready?: () => void;
        expand?: () => void;
      };
    };
  }
}

function fmtBytes(bytes: number): string {
  if (!bytes) return '0 GB';
  const gb = bytes / (1024 * 1024 * 1024);
  if (gb >= 1) return `${gb.toFixed(2)} GB`;
  return `${(bytes / (1024 * 1024)).toFixed(0)} MB`;
}

export function TmaCabinetPage() {
  const [params] = useSearchParams();
  const [tmaToken, setTmaToken] = useState<string | null>(null);
  const [manualSubToken, setManualSubToken] = useState(params.get('token') ?? '');
  const [ispReport, setIspReport] = useState<Awaited<ReturnType<typeof tmaApi.reportIsp>> | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);
  const [diagResult, setDiagResult] = useState<Awaited<ReturnType<typeof tmaApi.diagnose>> | null>(null);
  const [showQr, setShowQr] = useState(false);

  useEffect(() => {
    const tg = window.Telegram?.WebApp;
    tg?.ready?.();
    tg?.expand?.();

    const initData = tg?.initData?.trim();
    const urlToken = params.get('token')?.trim();

    if (initData) {
      tmaApi
        .auth({ initData })
        .then((res) => {
          setTmaToken(res.token);
          setAuthError(null);
        })
        .catch((err) => setAuthError(getApiErrorMessage(err, 'Telegram authentication failed')));
    } else if (urlToken) {
      tmaApi
        .auth({ subToken: urlToken })
        .then((res) => {
          setTmaToken(res.token);
          setAuthError(null);
        })
        .catch((err) => setAuthError(getApiErrorMessage(err, 'Invalid subscription token')));
    }
  }, [params]);

  const meQuery = useQuery({
    queryKey: ['tma-me', tmaToken],
    queryFn: () => tmaApi.me(tmaToken!),
    enabled: Boolean(tmaToken),
  });

  const revokeMut = useMutation({
    mutationFn: (deviceId: string) => tmaApi.deleteDevice(tmaToken!, deviceId),
    onSuccess: () => {
      meQuery.refetch();
      toast({ title: 'Устройство отвязано' });
    },
    onError: (err) => {
      toast({ title: 'Ошибка', description: getApiErrorMessage(err, 'Failed'), variant: 'destructive' });
    },
  });

  const diagMut = useMutation({
    mutationFn: () => tmaApi.diagnose(tmaToken!),
    onSuccess: (res) => setDiagResult(res),
  });

  const reportIspMut = useMutation({
    mutationFn: (isp: string) => tmaApi.reportIsp(tmaToken!, { isp, symptom: 'cant_connect' }),
    onSuccess: (res) => {
      setIspReport(res);
      toast({ title: `Оператор: ${res.isp}`, description: 'Ссылка подписки адаптирована' });
    },
    onError: (err) => {
      toast({ title: 'Ошибка отправки', description: getApiErrorMessage(err, 'Failed'), variant: 'destructive' });
    },
  });

  if (!tmaToken) {
    return (
      <div className="min-h-screen bg-[#070b10] p-4 text-foreground flex items-center justify-center">
        <div className="sable-card w-full max-w-md space-y-4 p-5">
          <div className="text-center space-y-1">
            <h1 className="text-lg font-bold tracking-tight">Sable Cabinet</h1>
            <p className="text-xs text-muted-foreground">
              Откройте через Telegram Mini App или введите ваш subToken
            </p>
          </div>
          {authError && (
            <div className="rounded border border-destructive/40 bg-destructive/10 p-2.5 text-xs text-destructive">
              {authError}
            </div>
          )}
          <form
            className="space-y-2.5"
            onSubmit={(e) => {
              e.preventDefault();
              if (!manualSubToken.trim()) return;
              tmaApi
                .auth({ subToken: manualSubToken.trim() })
                .then((res) => {
                  setTmaToken(res.token);
                  setAuthError(null);
                })
                .catch((err) => setAuthError(getApiErrorMessage(err, 'Invalid token')));
            }}
          >
            <Input
              value={manualSubToken}
              onChange={(e) => setManualSubToken(e.target.value)}
              placeholder="Subscription token..."
              className="font-mono text-xs"
            />
            <Button type="submit" className="w-full">
              Войти в кабинет
            </Button>
          </form>
        </div>
      </div>
    );
  }

  const data = meQuery.data;
  const used = data?.client.usedTraffic ?? 0;
  const limit = data?.client.trafficLimit ?? 0;
  const pct = limit > 0 ? Math.min(100, Math.round((used / limit) * 100)) : 0;

  return (
    <div className="min-h-screen bg-[#070b10] px-3 py-4 text-foreground">
      <div className="mx-auto max-w-lg space-y-4">
        <div className="sable-card p-4 space-y-3 bg-gradient-to-br from-emerald-950/30 to-slate-950">
          <div className="flex items-center justify-between">
            <div>
              <div className="text-xs text-muted-foreground">Подписка</div>
              <div className="text-lg font-bold">{data?.client.username ?? '...'}</div>
            </div>
            <Badge variant={data?.client.banned ? 'destructive' : 'default'}>
              {data?.client.banned ? 'Заблокирован' : data?.client.onHold ? 'On Hold' : 'Активна'}
            </Badge>
          </div>

          <div className="space-y-1">
            <div className="flex justify-between text-xs font-mono">
              <span>{fmtBytes(used)}</span>
              <span className="text-muted-foreground">
                {limit > 0 ? fmtBytes(limit) : 'Безлимит'}
              </span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-secondary">
              <div
                className="h-full rounded-full bg-emerald-400 transition-all"
                style={{ width: `${limit > 0 ? pct : 18}%` }}
              />
            </div>
          </div>

          <div className="flex items-center justify-between text-[11px] text-muted-foreground">
            <span>
              Действует до:{' '}
              {data?.client.expireAt
                ? new Date(data.client.expireAt).toLocaleDateString('ru-RU')
                : 'Бессрочно'}
            </span>
            <span>
              Устройства: {data?.devices.length ?? 0}/{data?.client.deviceLimit ?? '∞'}
            </span>
          </div>
        </div>

        {data && (
          <div className="sable-card p-4 space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                Подключение в 1 тап
              </span>
              <Button size="sm" variant="ghost" onClick={() => setShowQr((v) => !v)}>
                {showQr ? 'Скрыть QR' : 'Показать QR'}
              </Button>
            </div>
            {showQr && (
              <div className="flex justify-center rounded-lg bg-white p-3">
                <QRCodeSVG value={data.subUrl} size={170} />
              </div>
            )}
            <div className="grid grid-cols-2 gap-2">
              <a href={data.deepLinks.happ} className="sable-btn-primary flex items-center justify-center gap-1.5 rounded-md py-2 text-xs font-medium">
                <ExternalLink className="h-3.5 w-3.5" /> Happ
              </a>
              {data.deepLinks.incy && (
                <a href={data.deepLinks.incy} className="sable-btn-surface flex items-center justify-center gap-1.5 rounded-md border border-border py-2 text-xs font-medium">
                  <ExternalLink className="h-3.5 w-3.5" /> Incy (crypt1)
                </a>
              )}
              <a href={data.deepLinks.hiddify} className="sable-btn-surface flex items-center justify-center gap-1.5 rounded-md border border-border py-2 text-xs font-medium">
                <ExternalLink className="h-3.5 w-3.5" /> Hiddify
              </a>
              <button
                type="button"
                onClick={() => {
                  navigator.clipboard.writeText(data.subUrl);
                  toast({ title: 'Ссылка скопирована' });
                }}
                className="sable-btn-surface flex items-center justify-center gap-1.5 rounded-md border border-border py-2 text-xs font-medium"
              >
                <Copy className="h-3.5 w-3.5" /> Копировать URL
              </button>
            </div>
          </div>
        )}

        <div className="sable-card p-4 space-y-2.5">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
              <Server className="h-3.5 w-3.5" /> Доступные серверы
            </span>
            <Button
              size="sm"
              variant="outline"
              loading={diagMut.isPending}
              onClick={() => diagMut.mutate()}
            >
              <Wrench className="mr-1 h-3 w-3" /> У меня не работает
            </Button>
          </div>

          {diagResult && (
            <div className="rounded-lg border border-primary/40 bg-primary/10 p-2.5 text-xs space-y-1.5">
              <div className="font-medium">{diagResult.summary}</div>
              <div className="flex flex-wrap gap-1.5">
                {diagResult.checks.map((c) => (
                  <Badge key={c.name} variant={c.tcp443Ok ? 'default' : 'destructive'} className="text-[10px]">
                    {c.name}: {c.tcp443Ok ? `${c.rttMs}ms` : 'BLOCK/OFF'}
                  </Badge>
                ))}
              </div>
            </div>
          )}

          <div className="space-y-1.5">
            {(data?.nodes ?? []).map((n) => (
              <div
                key={n.id}
                className="flex items-center justify-between rounded-md bg-secondary/30 px-3 py-2 text-xs"
              >
                <div className="flex items-center gap-2">
                  {n.status === 'ONLINE' ? (
                    <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                  ) : (
                    <ShieldAlert className="h-3.5 w-3.5 text-destructive" />
                  )}
                  <span className="font-medium">{n.name}</span>
                  {n.country && (
                    <span className="text-[10px] text-muted-foreground">{n.country}</span>
                  )}
                </div>
                <span className="font-mono text-[11px] text-muted-foreground">
                  {n.pingMs != null ? `${n.pingMs} ms` : n.status}
                </span>
              </div>
            ))}
          </div>
        </div>

        <div className="sable-card p-4 space-y-2.5">
          <div className="space-y-1">
            <span className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
              Не работает на моём операторе?
            </span>
            <p className="text-[11px] text-muted-foreground">
              Выберите вашего провайдера — система переключит маршрут и поднимет рабочие релей-профили вверх подписки.
            </p>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {['Tele2', 'МТС', 'Билайн', 'МегаФон', 'Ростелеком', 'Wi-Fi'].map((isp) => (
              <Button
                key={isp}
                size="sm"
                variant={ispReport?.isp === isp ? 'default' : 'outline'}
                className="h-7 text-xs"
                disabled={reportIspMut.isPending}
                onClick={() => reportIspMut.mutate(isp)}
              >
                {isp}
              </Button>
            ))}
          </div>
          {ispReport && (
            <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-3 space-y-2 text-xs">
              <div className="text-emerald-200">{ispReport.message}</div>
              <div className="flex flex-wrap gap-2">
                <a
                  href={ispReport.happUrl}
                  className="sable-btn-surface inline-flex items-center gap-1.5 rounded-md border border-border px-3 py-1.5 text-xs font-medium"
                >
                  <ExternalLink className="h-3.5 w-3.5" /> Открыть в Happ
                </a>
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard.writeText(ispReport.ispSubUrl);
                    toast({ title: 'Ссылка с фильтром оператора скопирована' });
                  }}
                  className="sable-btn-surface inline-flex items-center gap-1.5 rounded-md border border-border px-3 py-1.5 text-xs font-medium"
                >
                  <Copy className="h-3.5 w-3.5" /> Копировать ISP URL
                </button>
              </div>
            </div>
          )}
        </div>

        <div className="sable-card p-4 space-y-2.5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
              Привязанные устройства ({data?.devices.length ?? 0})
            </span>
            <Button size="sm" variant="ghost" onClick={() => meQuery.refetch()}>
              <RefreshCw className="h-3.5 w-3.5" />
            </Button>
          </div>
          {(data?.devices ?? []).length === 0 ? (
            <div className="text-xs text-muted-foreground">Нет привязанных HWID-устройств.</div>
          ) : (
            <div className="space-y-1.5">
              {(data?.devices ?? []).map((d) => (
                <div
                  key={d.id}
                  className="flex items-center justify-between rounded-md bg-secondary/30 px-3 py-2 text-xs"
                >
                  <div className="flex items-center gap-2 min-w-0">
                    {d.os?.toLowerCase().includes('win') || d.os?.toLowerCase().includes('mac') ? (
                      <Laptop className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                    ) : (
                      <Smartphone className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                    )}
                    <div className="min-w-0">
                      <div className="truncate font-medium">
                        {d.model || d.os || 'Device'} ({d.os || '?'})
                      </div>
                      <div className="truncate font-mono text-[10px] text-muted-foreground">
                        {d.hwid.slice(0, 18)} · {d.ip || ''}
                      </div>
                    </div>
                  </div>
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={revokeMut.isPending}
                    onClick={() => revokeMut.mutate(d.id)}
                  >
                    <Trash2 className="h-3.5 w-3.5 text-destructive" />
                  </Button>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
