import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Copy,
  ExternalLink,
  Laptop,
  Loader2,
  RefreshCw,
  Server,
  ShieldAlert,
  Trash2,
  Waypoints,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Sheet, SheetContent, SheetHeader, SheetTitle } from '@/components/ui/sheet';
import { toast } from '@/hooks/use-toast';
import { clientsApi, getApiErrorMessage, probesApi, relaysApi } from '@/lib/api';
import { useUiStore } from '@/lib/store';

interface ClientTriageDrawerProps {
  clientId: string | null;
  onClose: () => void;
}

function fmtBytes(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let idx = 0;
  let val = n;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 10 ? val.toFixed(1) : val.toFixed(2)} ${units[idx]}`;
}

function ruBadgeVariant(verdict: string): 'default' | 'secondary' | 'destructive' | 'outline' {
  if (verdict === 'OK') return 'default';
  if (verdict === 'BLOCKED') return 'destructive';
  if (verdict === 'DEGRADED') return 'outline';
  return 'secondary';
}

export function ClientTriageDrawer({ clientId, onClose }: ClientTriageDrawerProps) {
  const isRu = useUiStore((s) => s.language) === 'ru';
  const qc = useQueryClient();
  const [checkingNodeId, setCheckingNodeId] = useState<string | null>(null);

  const triageQuery = useQuery({
    queryKey: ['client-triage', clientId],
    queryFn: () => clientsApi.triage(clientId!),
    enabled: Boolean(clientId),
  });

  const ruCheckMut = useMutation({
    mutationFn: async (nodeId?: string) => {
      setCheckingNodeId(nodeId ?? '__all__');
      return probesApi.ruCheck(nodeId);
    },
    onSuccess: (res) => {
      toast({
        title: isRu ? 'RU-проверка завершена' : 'RU reachability check done',
        description: res.nodes.map((n) => `${n.nodeName}: ${n.okCount}/${n.totalCount} (${n.verdict})`).join(' · '),
      });
      qc.invalidateQueries({ queryKey: ['client-triage', clientId] });
      qc.invalidateQueries({ queryKey: ['probe-node-health'] });
      qc.invalidateQueries({ queryKey: ['probe-matrix'] });
    },
    onError: (err) => {
      toast({ title: isRu ? 'Ошибка RU-проверки' : 'RU check failed', description: getApiErrorMessage(err), variant: 'destructive' });
    },
    onSettled: () => setCheckingNodeId(null),
  });

  const relayMut = useMutation({
    mutationFn: () => {
      const sr = triageQuery.data?.suggestedRelay;
      if (!sr) throw new Error('No suggested relay');
      return relaysApi.create({
        name: sr.name,
        entryNodeId: sr.entryNodeId,
        entryPort: sr.entryPort,
        exitNodeId: sr.exitNodeId,
        exitInboundId: sr.exitInboundId,
        exitHost: sr.exitHost,
        exitPort: sr.exitPort,
        sni: sr.sni,
        mode: 'agent',
        autoHost: true,
        enabled: true,
      });
    },
    onSuccess: (relay) => {
      toast({
        title: isRu ? 'SNI-релей создан' : 'SNI relay created',
        description: `${relay.name} (: ${relay.entryPort} -> ${relay.exitHost}:${relay.exitPort})`,
      });
      qc.invalidateQueries({ queryKey: ['client-triage', clientId] });
      qc.invalidateQueries({ queryKey: ['sni-relays'] });
    },
    onError: (err) => {
      toast({ title: isRu ? 'Не удалось создать релей' : 'Relay creation failed', description: getApiErrorMessage(err), variant: 'destructive' });
    },
  });

  const revokeDeviceMut = useMutation({
    mutationFn: (deviceId: string) => clientsApi.deleteDevice(clientId!, deviceId),
    onSuccess: () => {
      toast({ title: isRu ? 'Устройство отозвано' : 'Device revoked' });
      qc.invalidateQueries({ queryKey: ['client-triage', clientId] });
      qc.invalidateQueries({ queryKey: ['clients'] });
    },
    onError: (err) => {
      toast({ title: isRu ? 'Ошибка отзыва' : 'Revoke failed', description: getApiErrorMessage(err), variant: 'destructive' });
    },
  });

  const data = triageQuery.data;

  const copySub = async () => {
    if (!data?.client.subUrl) return;
    try {
      await navigator.clipboard.writeText(data.client.subUrl);
      toast({ title: isRu ? 'Ссылка подписки скопирована' : 'Subscription URL copied' });
    } catch {
      toast({ title: data.client.subUrl });
    }
  };

  return (
    <Sheet open={Boolean(clientId)} onOpenChange={(open) => { if (!open) onClose(); }}>
      <SheetContent size="lg" className="w-full sm:max-w-xl flex flex-col p-0 overflow-hidden">
        <SheetHeader className="px-5 py-4 border-b border-border/70">
          <SheetTitle className="flex items-center justify-between gap-2 pr-6 text-base">
            <span className="flex items-center gap-2 truncate">
              <Activity className="h-4 w-4 text-primary shrink-0" />
              {data ? `${isRu ? 'Триаж клиента' : 'Client Triage'}: ${data.client.username}` : (isRu ? 'Триаж клиента' : 'Client Triage')}
            </span>
            {data && (
              <div className="flex items-center gap-1.5">
                <Button size="sm" variant="outline" className="h-7 text-xs" onClick={copySub}>
                  <Copy className="h-3 w-3 mr-1" />
                  Sub
                </Button>
                <Button size="sm" variant="ghost" className="h-7 text-xs" asChild>
                  <Link to={`/clients/${data.client.id}`} onClick={onClose}>
                    <ExternalLink className="h-3 w-3 mr-1" />
                    {isRu ? 'Профиль' : 'Profile'}
                  </Link>
                </Button>
              </div>
            )}
          </SheetTitle>
        </SheetHeader>

        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          {triageQuery.isLoading ? (
            <div className="flex items-center justify-center py-12 text-xs text-muted-foreground gap-2">
              <Loader2 className="h-4 w-4 animate-spin" />
              {isRu ? 'Собираем телеметрию клиента…' : 'Loading client triage…'}
            </div>
          ) : triageQuery.isError || !data ? (
            <div className="rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-xs text-destructive">
              {getApiErrorMessage(triageQuery.error)}
            </div>
          ) : (
            <>
              <div className="rounded-lg border border-border/70 bg-muted/20 p-3 grid grid-cols-2 sm:grid-cols-3 gap-2.5 text-xs">
                <div>
                  <div className="text-[11px] text-muted-foreground">{isRu ? 'Статус' : 'Status'}</div>
                  <div className="mt-0.5 flex items-center gap-1.5 font-medium">
                    {data.client.banned ? (
                      <Badge variant="destructive" className="text-[10px]">
                        <ShieldAlert className="h-3 w-3 mr-1" />
                        {data.client.restrictionReason || 'BANNED'}
                      </Badge>
                    ) : (
                      <Badge variant="default" className="text-[10px]">
                        <CheckCircle2 className="h-3 w-3 mr-1" />
                        ACTIVE
                      </Badge>
                    )}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-muted-foreground">{isRu ? 'Трафик' : 'Traffic'}</div>
                  <div className="mt-0.5 font-mono text-xs">
                    {fmtBytes(data.client.usedTraffic)}
                    {data.client.trafficLimit > 0 ? ` / ${fmtBytes(data.client.trafficLimit)}` : ' / ∞'}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-muted-foreground">{isRu ? 'Истекает' : 'Expires'}</div>
                  <div className="mt-0.5 font-mono text-xs">
                    {data.client.expireAt ? new Date(data.client.expireAt).toLocaleDateString() : '∞'}
                  </div>
                </div>
              </div>

              {data.suggestedRelay && (
                <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-start gap-2 text-xs">
                      <AlertTriangle className="h-4 w-4 text-amber-400 shrink-0 mt-0.5" />
                      <div>
                        <div className="font-medium text-amber-200">
                          {isRu
                            ? `Нода «${data.suggestedRelay.exitNodeName}» деградировала в РФ`
                            : `Node "${data.suggestedRelay.exitNodeName}" degraded in RU`}
                        </div>
                        <div className="text-[11px] text-muted-foreground mt-0.5">
                          {isRu
                            ? `Предложенный 1-клик релей: ${data.suggestedRelay.entryNodeName} -> ${data.suggestedRelay.exitNodeName} (SNI ${data.suggestedRelay.sni})`
                            : `Suggested 1-click relay: ${data.suggestedRelay.entryNodeName} -> ${data.suggestedRelay.exitNodeName} (SNI ${data.suggestedRelay.sni})`}
                        </div>
                      </div>
                    </div>
                    <Button
                      size="sm"
                      className="h-7 text-xs shrink-0"
                      disabled={relayMut.isPending}
                      onClick={() => relayMut.mutate()}
                    >
                      <Waypoints className="h-3.5 w-3.5 mr-1" />
                      {relayMut.isPending ? (isRu ? 'Создаём…' : 'Creating…') : (isRu ? 'Поднять релей' : 'Fix w/ Relay')}
                    </Button>
                  </div>
                </div>
              )}

              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <div className="text-xs font-medium uppercase tracking-wider text-muted-foreground flex items-center gap-1.5">
                    <Server className="h-3.5 w-3.5" />
                    {isRu ? 'Доступные ноды и RU-доступность' : 'Allowed Nodes & RU Health'}
                  </div>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 text-[11px]"
                    disabled={ruCheckMut.isPending}
                    onClick={() => ruCheckMut.mutate(undefined)}
                  >
                    <RefreshCw className={`h-3 w-3 mr-1 ${checkingNodeId === '__all__' ? 'animate-spin' : ''}`} />
                    {isRu ? 'Проверить все из РФ' : 'RU Check All'}
                  </Button>
                </div>

                {data.nodes.length === 0 ? (
                  <div className="rounded-lg border border-border/60 p-3 text-xs text-muted-foreground">
                    {isRu ? 'У клиента нет привязанных нод/инбаундов.' : 'No allowed nodes/inbounds for this client.'}
                  </div>
                ) : (
                  <div className="space-y-2">
                    {data.nodes.map((node) => (
                      <div key={node.id} className="rounded-lg border border-border/70 bg-card/50 p-3 space-y-2">
                        <div className="flex items-center justify-between gap-2">
                          <div className="min-w-0">
                            <div className="flex items-center gap-2 flex-wrap">
                              <span className="font-medium text-xs">{node.name}</span>
                              <span className="font-mono text-[11px] text-muted-foreground">{node.host}</span>
                              <Badge variant={node.status === 'ONLINE' ? 'default' : 'destructive'} className="text-[10px]">
                                {node.status}
                              </Badge>
                              <Badge variant={ruBadgeVariant(node.ruHealth.verdict)} className="text-[10px]">
                                RU {node.ruHealth.okCount}/{node.ruHealth.totalCount} · {node.ruHealth.verdict}
                              </Badge>
                            </div>
                            {node.ruHealth.blockedIsps.length > 0 && (
                              <div className="text-[11px] text-amber-400 mt-1">
                                {isRu ? 'Проблемы у:' : 'Blocked:'} {node.ruHealth.blockedIsps.join(', ')}
                              </div>
                            )}
                          </div>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 px-2 text-[11px] shrink-0"
                            disabled={ruCheckMut.isPending}
                            onClick={() => ruCheckMut.mutate(node.id)}
                          >
                            <RefreshCw className={`h-3 w-3 mr-1 ${checkingNodeId === node.id ? 'animate-spin' : ''}`} />
                            RU
                          </Button>
                        </div>

                        <div className="flex flex-wrap gap-1.5">
                          {node.inbounds.map((ib) => (
                            <Badge key={ib.id} variant={ib.active ? 'secondary' : 'outline'} className="text-[10px] font-mono">
                              {ib.protocol}:{ib.port} ({ib.sni || 'no-sni'})
                            </Badge>
                          ))}
                          {node.relays.map((r) => (
                            <Badge key={r.id} variant="outline" className="text-[10px] border-primary/40 text-primary">
                              Relay: {r.name} (:{r.entryPort})
                            </Badge>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="space-y-2">
                <div className="text-xs font-medium uppercase tracking-wider text-muted-foreground flex items-center gap-1.5">
                  <Laptop className="h-3.5 w-3.5" />
                  {isRu ? `Устройства (${data.devices.length})` : `Devices (${data.devices.length})`}
                </div>
                {data.devices.length === 0 ? (
                  <div className="rounded-lg border border-border/60 p-3 text-xs text-muted-foreground">
                    {isRu ? 'Нет привязанных HWID-устройств.' : 'No registered HWID devices.'}
                  </div>
                ) : (
                  <div className="space-y-1.5">
                    {data.devices.map((d) => (
                      <div key={d.id} className="rounded-md border border-border/60 px-3 py-2 flex items-center justify-between gap-2 text-xs">
                        <div className="min-w-0">
                          <div className="font-medium truncate">{d.model || d.os || d.hwid}</div>
                          <div className="text-[11px] text-muted-foreground font-mono truncate">
                            {d.ip || '-'} · {new Date(d.lastSeenAt).toLocaleString()}
                          </div>
                        </div>
                        <Button
                          size="sm"
                          variant="ghost"
                          className="h-7 px-2 text-destructive hover:text-destructive"
                          disabled={revokeDeviceMut.isPending}
                          onClick={() => revokeDeviceMut.mutate(d.id)}
                          title={isRu ? 'Отозвать устройство' : 'Revoke device'}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="space-y-2">
                <div className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                  {isRu ? 'Последние запросы подписки' : 'Recent Subscription Requests'}
                </div>
                {data.recentSubRequests.length === 0 ? (
                  <div className="rounded-lg border border-border/60 p-3 text-xs text-muted-foreground">
                    {isRu ? 'Запросов подписки пока не зафиксировано.' : 'No subscription fetches recorded yet.'}
                  </div>
                ) : (
                  <div className="space-y-1.5">
                    {data.recentSubRequests.map((req, idx) => (
                      <div key={idx} className="rounded-md border border-border/60 px-3 py-2 text-[11px] flex items-center justify-between gap-2">
                        <div className="min-w-0">
                          <div className="truncate font-mono">{req.userAgent || 'unknown'}</div>
                          <div className="text-muted-foreground">
                            {req.clientIp || '-'} · {req.format || 'auto'} · {new Date(req.createdAt).toLocaleString()}
                          </div>
                        </div>
                        <Badge variant={req.status && req.status < 400 ? 'secondary' : 'destructive'} className="text-[10px]">
                          {req.status ?? 200}
                        </Badge>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}
