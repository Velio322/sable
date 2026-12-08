import { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Activity, Globe, Layers, Pause, Play, RefreshCw, Search, Server, Trash2, Users } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Skeleton } from '@/components/ui/skeleton';
import { PageHero, RackEmptyState, StatusFilterPills } from '@/components/ui/PagePrimitives';
import { getApiErrorMessage, nodesApi, sessionsApi } from '@/lib/api';
import { PROTOCOL_COLORS, cn, formatBytes, formatDateTime } from '@/lib/core-utils';
import { useUiStore } from '@/lib/store';
import { toast } from '@/hooks/use-toast';
import type { Protocol, SessionEntry } from '@/types';

type RefreshIntervalOpt = 'off' | '2000' | '5000' | '15000';

export function SessionsExplorerPage() {
  const qc = useQueryClient();
  const timezone = useUiStore((s) => s.timezone);
  const language = useUiStore((s) => s.language);
  const isRu = language === 'ru';

  const [nodeFilter, setNodeFilter] = useState<string>('ALL');
  const [protocolFilter, setProtocolFilter] = useState<string>('ALL');
  const [search, setSearch] = useState('');
  const [autoRefresh, setAutoRefresh] = useState<RefreshIntervalOpt>('5000');
  const [viewMode, setViewMode] = useState<'table' | 'waterfall'>('table');
  const [paused, setPaused] = useState(false);
  const [ringBuffer, setRingBuffer] = useState<Array<SessionEntry & { observedAt: number }>>([]);

  const { data: nodes = [] } = useQuery({
    queryKey: ['nodes'],
    queryFn: () => nodesApi.list(),
  });

  const {
    data: sessions = [],
    isLoading,
    refetch,
  } = useQuery({
    queryKey: ['sessions', nodeFilter, search],
    queryFn: async () => {
      if (nodeFilter !== 'ALL') {
        try {
          return await nodesApi.getSessions(nodeFilter);
        } catch {
          return sessionsApi.list({ nodeId: nodeFilter, search: search.trim() || undefined });
        }
      }
      return sessionsApi.list({
        search: search.trim() || undefined,
      });
    },
    refetchInterval: (() => {
      if (paused || autoRefresh === 'off') return false;
      const v = Number(autoRefresh);
      return Number.isFinite(v) && v >= 2_000 ? v : false;
    })(),
  });

  useEffect(() => {
    if (paused || !sessions.length) return;
    const nowMs = Date.now();
    setRingBuffer((prev) => {
      const map = new Map<string, SessionEntry & { observedAt: number }>();
      for (const item of prev) map.set(item.id, item);
      for (const s of sessions) map.set(s.id, { ...s, observedAt: nowMs });
      return Array.from(map.values())
        .sort((a, b) => b.observedAt - a.observedAt)
        .slice(0, 300);
    });
  }, [sessions, paused]);

  const dropMut = useMutation({
    mutationFn: async (session: SessionEntry) => {
      const payload = {
        sessionId: session.id,
        nodeId: session.nodeId,
        clientId: session.clientId ?? undefined,
        ip: session.sourceIp,
      };
      if (session.nodeId) {
        try {
          await nodesApi.dropSession(session.nodeId, {
            sessionId: session.id,
            clientId: session.clientId ?? undefined,
            ip: session.sourceIp,
          });
          return;
        } catch {
          // fallback to global /sessions/drop
        }
      }
      await sessionsApi.drop(payload);
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['sessions'] });
      toast({ title: isRu ? 'Сессия разорвана' : 'Session dropped', variant: 'success' });
    },
    onError: (err) =>
      toast({
        title: isRu ? 'Ошибка сброса сессии' : 'Drop session failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const protocols = useMemo(() => {
    const set = new Set<string>();
    for (const s of sessions) {
      if (s.protocol) set.add(s.protocol.toUpperCase());
    }
    return Array.from(set).sort();
  }, [sessions]);

  const filteredSessions = useMemo(() => {
    const q = search.trim().toLowerCase();
    const tokens = q.split(/\s+/).filter(Boolean);
    const source = viewMode === 'waterfall' && ringBuffer.length > 0 ? ringBuffer : sessions;
    return source.filter((s) => {
      if (nodeFilter !== 'ALL' && s.nodeId !== nodeFilter) return false;
      if (protocolFilter !== 'ALL' && (s.protocol || '').toUpperCase() !== protocolFilter) return false;
      if (!tokens.length) return true;
      return tokens.every((tok) => {
        if (tok.startsWith('client:')) {
          const val = tok.slice(7);
          return (s.username || s.clientId || '').toLowerCase().includes(val);
        }
        if (tok.startsWith('ip:')) {
          return (s.sourceIp || '').toLowerCase().includes(tok.slice(3));
        }
        if (tok.startsWith('proto:')) {
          return (s.protocol || '').toLowerCase().includes(tok.slice(6));
        }
        if (tok.startsWith('node:')) {
          return (s.nodeName || s.nodeId || '').toLowerCase().includes(tok.slice(5));
        }
        return (
          (s.username || '').toLowerCase().includes(tok) ||
          (s.clientId || '').toLowerCase().includes(tok) ||
          (s.sourceIp || '').toLowerCase().includes(tok) ||
          (s.nodeName || '').toLowerCase().includes(tok) ||
          (s.inboundTag || '').toLowerCase().includes(tok) ||
          (s.target || '').toLowerCase().includes(tok)
        );
      });
    });
  }, [sessions, ringBuffer, viewMode, nodeFilter, protocolFilter, search]);

  const kpis = useMemo(() => {
    const clientsSet = new Set<string>();
    const ipSet = new Set<string>();
    let totalUl = 0;
    let totalDl = 0;

    for (const s of filteredSessions) {
      if (s.username || s.clientId) clientsSet.add(s.username || s.clientId || '');
      if (s.sourceIp) ipSet.add(s.sourceIp);
      totalUl += Number(s.uploadBytes ?? 0);
      totalDl += Number(s.downloadBytes ?? 0);
    }

    return {
      total: filteredSessions.length,
      uniqueClients: clientsSet.size,
      uniqueIps: ipSet.size,
      totalUl,
      totalDl,
    };
  }, [filteredSessions]);

  const nodePills = useMemo(
    () => [
      { key: 'ALL', label: isRu ? 'Все ноды' : 'All Nodes', count: sessions.length },
      ...nodes.map((n) => ({
        key: n.id,
        label: n.name,
        dotClass: n.status === 'ONLINE' ? 'bg-emerald-400' : 'bg-zinc-500',
      })),
    ],
    [nodes, sessions.length, isRu],
  );

  return (
    <div className="space-y-5">
      <PageHero
        title={isRu ? 'Монитор активных сессий' : 'Sessions Explorer'}
        subtitle={
          isRu
            ? 'Просмотр активных клиентских подключений, IP-адресов и принудительный сброс туннелей на нодах'
            : 'Inspect active user/IP sessions across all proxy nodes and terminate individual connections.'
        }
        icon={<Activity className="h-4 w-4" />}
        badge={
          <Badge variant="outline" className="font-mono text-xs tabular-nums">
            {filteredSessions.length} {isRu ? 'активных' : 'active'}
          </Badge>
        }
        actions={
          <>
            <Button
              variant={viewMode === 'waterfall' ? 'default' : 'outline'}
              size="sm"
              onClick={() => setViewMode((m) => (m === 'table' ? 'waterfall' : 'table'))}
            >
              <Layers className="h-3.5 w-3.5" />
              <span>{viewMode === 'waterfall' ? 'Waterfall' : isRu ? 'Таблица' : 'Table'}</span>
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() => setPaused((p) => !p)}
              title={paused ? 'Resume stream' : 'Pause stream'}
            >
              {paused ? <Play className="h-3.5 w-3.5 text-emerald-400" /> : <Pause className="h-3.5 w-3.5" />}
            </Button>
            <Select value={autoRefresh} onValueChange={(v) => setAutoRefresh(v as RefreshIntervalOpt)}>
              <SelectTrigger className="w-36 h-8 text-xs" aria-label="Auto refresh">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="off">{isRu ? 'Авто: Выкл' : 'Auto: Off'}</SelectItem>
                <SelectItem value="2000">{isRu ? '2с Live' : '2s Live'}</SelectItem>
                <SelectItem value="5000">{isRu ? 'Каждые 5с' : 'Every 5s'}</SelectItem>
                <SelectItem value="15000">{isRu ? 'Каждые 15с' : 'Every 15s'}</SelectItem>
              </SelectContent>
            </Select>
            <Button variant="outline" size="sm" onClick={() => refetch()}>
              <RefreshCw className="h-4 w-4" />
              <span>{isRu ? 'Обновить' : 'Refresh'}</span>
            </Button>
          </>
        }
      />

      {/* Sessions KPI chip strip */}
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-xl border border-border/80 bg-background/60 px-3 py-2 text-[11px]">
        <span className="inline-flex items-center gap-1 font-mono tabular-nums">
          <Activity className="h-3 w-3 text-emerald-400" />
          <span className="font-bold text-foreground">{kpis.total}</span>
          <span className="text-muted-foreground">{isRu ? 'активных туннелей' : 'active connections'}</span>
        </span>
        <span className="inline-flex items-center gap-1 font-mono tabular-nums text-muted-foreground">
          <Users className="h-3 w-3 text-primary" />
          <span className="font-bold text-foreground">{kpis.uniqueClients}</span>
          {isRu ? 'клиентов' : 'clients'}
        </span>
        <span className="inline-flex items-center gap-1 font-mono tabular-nums text-muted-foreground">
          <Globe className="h-3 w-3 text-cyan-400" />
          <span className="font-bold text-foreground">{kpis.uniqueIps}</span>
          {isRu ? 'уникальных IP' : 'source IPs'}
        </span>
        <span className="inline-flex items-center gap-1 font-mono tabular-nums text-muted-foreground">
          <Server className="h-3 w-3 text-teal-400" />
          <span className="text-emerald-400">↓{formatBytes(kpis.totalDl, { compact: true, locale: language })}</span>
          <span className="text-cyan-400">↑ {formatBytes(kpis.totalUl, { compact: true, locale: language })}</span>
        </span>
      </div>


      {/* Filter Toolbar */}
      <Card>
        <CardHeader className="py-2.5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            {nodes.length <= 6 ? (
              <StatusFilterPills items={nodePills} value={nodeFilter} onChange={setNodeFilter} />
            ) : (
              <Select value={nodeFilter} onValueChange={setNodeFilter}>
                <SelectTrigger className="w-48" aria-label="Filter by node">
                  <SelectValue placeholder={isRu ? 'Все ноды' : 'All Nodes'} />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="ALL">{isRu ? 'Все ноды' : 'All Nodes'}</SelectItem>
                  {nodes.map((n) => (
                    <SelectItem key={n.id} value={n.id}>
                      {n.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            )}

            <div className="flex flex-wrap items-center gap-2.5 flex-1 justify-end min-w-[260px]">
              <div className="relative flex-1 min-w-[220px] max-w-md">
                <Search className="absolute left-3 top-2.5 h-4 w-4 text-muted-foreground" />
                <Input
                  placeholder={
                    isRu
                      ? 'Поиск по клиенту, IP, ноде, протоколу, цели...'
                      : 'Search client, IP, node, inbound tag, target...'
                  }
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  className="pl-9"
                />
              </div>

              <Select value={protocolFilter} onValueChange={setProtocolFilter}>
                <SelectTrigger className="w-40" aria-label="Filter by protocol">
                  <SelectValue placeholder={isRu ? 'Все протоколы' : 'All Protocols'} />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="ALL">{isRu ? 'Все протоколы' : 'All Protocols'}</SelectItem>
                  {protocols.map((p) => (
                    <SelectItem key={p} value={p}>
                      {p}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>
        </CardHeader>
      </Card>

      {isLoading ? (
        <Card>
          <CardContent className="space-y-2 py-4">
            <Skeleton className="h-10 w-full" />
            <Skeleton className="h-10 w-full" />
            <Skeleton className="h-10 w-full" />
          </CardContent>
        </Card>
      ) : filteredSessions.length === 0 ? (
        <RackEmptyState
          icon={Activity}
          title={isRu ? 'Активных сессий не обнаружено' : 'No active sessions found'}
          description={
            isRu
              ? 'Когда клиенты установят активные соединения через прокси-ноды, их сессии появятся здесь.'
              : 'Active client connections across proxy nodes will appear here in real time.'
          }
        />
      ) : viewMode === 'waterfall' ? (
        <Card>
          <CardContent className="p-3 space-y-1.5">
            {filteredSessions.map((s) => {
              const bytes = (s.downloadBytes ?? 0) + (s.uploadBytes ?? 0);
              const pct = Math.min(100, Math.max(8, Math.round((Math.log10(Math.max(1024, bytes)) / 9) * 100)));
              const resolvedNodeName =
                s.nodeName || nodes.find((n) => n.id === s.nodeId)?.name || s.nodeId;
              return (
                <div
                  key={s.id}
                  className="grid grid-cols-12 items-center gap-2 rounded border border-border/50 bg-secondary/20 px-2.5 py-1.5 text-xs hover:bg-secondary/40"
                >
                  <div className="col-span-3 truncate font-semibold">
                    {s.username || s.clientId || 'anonymous'}
                    <span className="ml-1.5 font-mono text-[10px] text-muted-foreground">
                      {s.sourceIp}
                    </span>
                  </div>
                  <div className="col-span-3 truncate font-mono text-[11px] text-muted-foreground">
                    {resolvedNodeName} → {s.target || s.inboundTag || 'direct'}
                  </div>
                  <div className="col-span-4 flex items-center gap-2">
                    <div className="h-2.5 flex-1 overflow-hidden rounded-full bg-background/80">
                      <div
                        className="h-full rounded-full bg-gradient-to-r from-emerald-400 to-cyan-400"
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                    <span className="w-20 text-right font-mono text-[10px]">
                      {formatBytes(bytes, { compact: true, locale: language })}
                    </span>
                  </div>
                  <div className="col-span-2 text-right">
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 px-2 text-[11px] text-red-400"
                      onClick={() => dropMut.mutate(s)}
                    >
                      Drop
                    </Button>
                  </div>
                </div>
              );
            })}
          </CardContent>
        </Card>
      ) : (
        <Card>
          <CardContent className="p-0">
            <div className="overflow-x-auto">
              <table className="data-table w-full text-xs">
                <thead className="bg-muted/40">
                  <tr className="border-b border-border/80 text-left text-muted-foreground">
                    <th className="py-1.5 px-2">{isRu ? 'Клиент' : 'Client'}</th>
                    <th className="py-1.5 px-2">{isRu ? 'Нода' : 'Node'}</th>
                    <th className="py-1.5 px-2">{isRu ? 'Протокол / Тег' : 'Protocol / Inbound'}</th>
                    <th className="py-1.5 px-2">{isRu ? 'IP клиента' : 'Source IP'}</th>
                    <th className="py-1.5 px-2">{isRu ? 'Назначение' : 'Target'}</th>
                    <th className="py-1.5 px-2">{isRu ? 'Трафик' : 'Traffic'}</th>
                    <th className="py-1.5 px-2">{isRu ? 'Подключён' : 'Connected At'}</th>
                    <th className="py-1.5 px-2 text-right">{isRu ? 'Действие' : 'Action'}</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredSessions.map((s) => {
                    const resolvedNodeName =
                      s.nodeName || nodes.find((n) => n.id === s.nodeId)?.name || s.nodeId;
                    const upProto = (s.protocol || '').toUpperCase() as Protocol;
                    const protoColor = PROTOCOL_COLORS[upProto];
                    return (
                      <tr key={s.id} className="border-b border-border/60 last:border-b-0 hover:bg-accent/35">
                        <td className="py-1.5 px-2 font-semibold">
                          {s.username || s.clientId || 'anonymous'}
                        </td>
                        <td className="py-1.5 px-2">
                          <span className="inline-flex items-center gap-1.5">
                            <Server className="h-3.5 w-3.5 text-primary" />
                            <span>{resolvedNodeName}</span>
                          </span>
                        </td>
                        <td className="py-1.5 px-2">
                          <div className="flex items-center gap-1.5">
                            <Badge
                              variant="outline"
                              className={cn(
                                'text-[10px] font-mono',
                                s.id.startsWith('xray:') || s.inboundTag === 'xray'
                                  ? 'border-sky-500/40 bg-sky-500/10 text-sky-400'
                                  : 'border-emerald-500/40 bg-emerald-500/10 text-emerald-400',
                              )}
                            >
                              {s.id.startsWith('xray:') || s.inboundTag === 'xray' ? 'Xray' : 'Sing-box'}
                            </Badge>
                            {s.protocol && (
                              <Badge
                                variant="outline"
                                className={cn('text-[10px]', protoColor && `border ${protoColor}`)}
                              >
                                {s.protocol}
                              </Badge>
                            )}
                            {s.inboundTag && s.inboundTag !== 'xray' && (
                              <span className="font-mono text-muted-foreground">{s.inboundTag}</span>
                            )}
                          </div>
                        </td>
                        <td className="py-1.5 px-2 font-mono">{s.sourceIp}</td>
                        <td className="py-1.5 px-2 font-mono text-muted-foreground">
                          {s.target || '—'}
                        </td>
                        <td className="py-1.5 px-2 font-mono tabular-nums">
                          <span className="text-emerald-400">
                            ↓ {formatBytes(s.downloadBytes ?? 0, { compact: true, locale: language })}
                          </span>{' '}
                          /{' '}
                          <span className="text-cyan-400">
                            ↑ {formatBytes(s.uploadBytes ?? 0, { compact: true, locale: language })}
                          </span>
                        </td>
                        <td className="py-1.5 px-2 font-mono text-muted-foreground">
                          {formatDateTime(s.connectedAt, timezone)}
                        </td>
                        <td className="py-1.5 px-2 text-right">
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            className="h-7 text-xs"
                            onClick={() => dropMut.mutate(s)}
                            loading={dropMut.isPending}
                            data-testid={`drop-session-${s.id}`}
                          >
                            <Trash2 className="h-3.5 w-3.5 text-red-400" />
                            <span>{isRu ? 'Сбросить' : 'Drop Session'}</span>
                          </Button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
