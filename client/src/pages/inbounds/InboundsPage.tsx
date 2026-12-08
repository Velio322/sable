import { Suspense, lazy, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  Check,
  Copy,
  Cpu,
  Edit,
  FileCode2,
  MoreHorizontal,
  Network,
  Plus,
  Power,
  Radar,
  Search,
  Server,
  Shield,
  ShieldCheck,
  Trash2,
  Wrench,
} from 'lucide-react';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Skeleton } from '@/components/ui/skeleton';
import {
  PageHero,
  RackEmptyState,
  StatusFilterPills,
  ViewModeToggle,
} from '@/components/ui/PagePrimitives';
import { ConfirmDialog } from '@/components/ui/ConfirmDialog';
import { InboundBladeCard } from '@/components/inbounds/InboundBladeCard';
import { extractProtocolCardMeta } from '@/components/inbounds/protocolCardMeta';

const InboundModal = lazy(() =>
  import('@/components/inbounds/InboundModal').then((m) => ({
    default: m.InboundModal,
  })),
);

const XrayConfigStudioModal = lazy(() =>
  import('@/components/inbounds/XrayConfigStudioModal').then((m) => ({
    default: m.XrayConfigStudioModal,
  })),
);
import { getApiErrorMessage, hostsApi, inboundsApi, nodesApi, probesApi } from '@/lib/api';
import { PROTOCOL_COLORS, PROTOCOLS, cn, getCoreForProtocol } from '@/lib/core-utils';
import { useTranslation } from '@/lib/i18n';
import { useUiStore } from '@/lib/store';
import { toast } from '@/hooks/use-toast';
import type { HostOverride, Inbound, InboundProbeResult, SniScanEntry } from '@/types';
import { useCopyFeedback } from '@/hooks/use-copy-feedback';

export function InboundsPage() {
  const { t } = useTranslation();
  const language = useUiStore((s) => s.language);
  const isRu = language === 'ru';
  const qc = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();

  const [viewMode, setViewMode] = useState<'blades' | 'table'>(() =>
    searchParams.get('view') === 'table' ? 'table' : 'blades',
  );
  const [statusFilter, setStatusFilter] = useState<'all' | 'enabled' | 'disabled'>(() => {
    const s = searchParams.get('status');
    return s === 'enabled' || s === 'disabled' ? s : 'all';
  });
  const [nodeFilter, setNodeFilter] = useState<string>(() => searchParams.get('node') || 'all');
  const [protocolFilter, setProtocolFilter] = useState<string>(
    () => searchParams.get('protocol') || 'all',
  );
  const [search, setSearch] = useState<string>(() => searchParams.get('q') || '');
  const [modalOpen, setModalOpen] = useState(false);
  const [studioOpen, setStudioOpen] = useState(false);
  const [editing, setEditing] = useState<Inbound | null>(null);
  const [probeResults, setProbeResults] = useState<Record<string, InboundProbeResult>>({});
  const [probingId, setProbingId] = useState<string | null>(null);
  const [sniScanOpen, setSniScanOpen] = useState(false);
  const [sniCustomInput, setSniCustomInput] = useState('');
  const [sniScanResults, setSniScanResults] = useState<SniScanEntry[]>([]);
  const [copiedSni, copySni] = useCopyFeedback();
  const [e2eResult, setE2eResult] = useState<Awaited<ReturnType<typeof inboundsApi.e2eTest>> | null>(null);
  const [e2eOpen, setE2eOpen] = useState(false);

  const e2eMut = useMutation({
    mutationFn: (id: string) => inboundsApi.e2eTest(id),
    onSuccess: (res) => {
      setE2eResult(res);
      setE2eOpen(true);
    },
    onError: (err) => {
      toast({
        title: isRu ? 'Ошибка E2E теста' : 'E2E test failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  const e2eFixMut = useMutation({
    mutationFn: ({ id, action }: { id: string; action: string }) => inboundsApi.autofix(id, action),
    onSuccess: (_res, vars) => {
      toast({ title: isRu ? 'Авто-фикс применён' : 'Auto-fix applied' });
      e2eMut.mutate(vars.id);
    },
    onError: (err) => {
      toast({
        title: isRu ? 'Ошибка фикса' : 'Autofix failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  const scanSniMut = useMutation({
    mutationFn: () => {
      const targets = sniCustomInput
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      return inboundsApi.scanSni(targets.length > 0 ? targets : undefined);
    },
    onSuccess: (res) => {
      setSniScanResults(res.results);
      if (res.recommended) {
        toast({
          title: isRu ? `Лучший SNI: ${res.recommended.sni}` : `Best SNI: ${res.recommended.sni}`,
          description: `${res.recommended.latencyMs} ms · TLS 1.3 + HTTP/2`,
          variant: 'success',
        });
      }
    },
    onError: (err) =>
      toast({
        title: isRu ? 'Ошибка сканера SNI' : 'SNI scan failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  useEffect(() => {
    if (searchParams.get('create') === '1') {
      setEditing(null);
      setModalOpen(true);
    }
    const next = new URLSearchParams(searchParams);
    next.delete('create');
    if (viewMode === 'table') next.set('view', 'table');
    else next.delete('view');
    if (statusFilter !== 'all') next.set('status', statusFilter);
    else next.delete('status');
    if (nodeFilter !== 'all') next.set('node', nodeFilter);
    else next.delete('node');
    if (protocolFilter !== 'all') next.set('protocol', protocolFilter);
    else next.delete('protocol');
    if (search.trim()) next.set('q', search);
    else next.delete('q');
    if (next.toString() !== searchParams.toString()) {
      setSearchParams(next, { replace: true });
    }
  }, [searchParams, setSearchParams, viewMode, statusFilter, nodeFilter, protocolFilter, search]);

  const { data: nodes = [] } = useQuery({
    queryKey: ['nodes'],
    queryFn: () => nodesApi.list(),
  });

  const { data: hosts = [] } = useQuery({
    queryKey: ['hosts'],
    queryFn: () => hostsApi.list(),
  });

  const hostsByInbound = useMemo(() => {
    const map = new Map<string, HostOverride[]>();
    for (const h of hosts) {
      if (!h.enable || !h.inboundId) continue;
      const list = map.get(h.inboundId) ?? [];
      list.push(h);
      map.set(h.inboundId, list);
    }
    return map;
  }, [hosts]);

  const { data: inbounds = [], isLoading } = useQuery({
    queryKey: ['inbounds', nodeFilter, protocolFilter],
    queryFn: () =>
      inboundsApi.list({
        nodeId: nodeFilter === 'all' ? undefined : nodeFilter,
        protocol: protocolFilter === 'all' ? undefined : protocolFilter,
      }),
  });

  const nodeHealthQuery = useQuery({
    queryKey: ['probe-node-health'],
    queryFn: () => probesApi.nodeHealth(),
    staleTime: 60_000,
  });

  const nodeHealthMap = useMemo(() => {
    const map = new Map<string, { okCount: number; blockedCount: number; totalCount: number; verdict: string }>();
    for (const h of nodeHealthQuery.data?.nodes ?? []) {
      map.set(h.nodeId, h);
    }
    return map;
  }, [nodeHealthQuery.data]);

  const toggleMut = useMutation({
    mutationFn: (id: string) => inboundsApi.toggle(id),
    onMutate: async (id: string) => {
      await qc.cancelQueries({ queryKey: ['inbounds'] });
      const prev = qc.getQueriesData<Inbound[]>({ queryKey: ['inbounds'] });
      qc.setQueriesData<Inbound[]>({ queryKey: ['inbounds'] }, (old) =>
        old ? old.map((ib) => (ib.id === id ? { ...ib, enable: !ib.enable } : ib)) : old,
      );
      return { prev };
    },
    onSuccess: () => {
      toast({ title: isRu ? 'Статус протокола изменён' : 'Inbound toggled', variant: 'success' });
    },
    onError: (err, _id, ctx) => {
      if (ctx?.prev) {
        for (const [key, data] of ctx.prev) {
          qc.setQueryData(key, data);
        }
      }
      toast({
        title: isRu ? 'Ошибка' : 'Toggle failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    },
    onSettled: () => {
      qc.invalidateQueries({ queryKey: ['inbounds'] });
    },
  });

  const [confirmDeleteInbound, setConfirmDeleteInbound] = useState<{ id: string; tag: string } | null>(null);

  const deleteMut = useMutation({
    mutationFn: (id: string) => inboundsApi.delete(id),
    onSuccess: () => {
      setConfirmDeleteInbound(null);
      qc.invalidateQueries({ queryKey: ['inbounds'] });
      toast({ title: isRu ? 'Протокол удалён' : 'Inbound deleted', variant: 'success' });
    },
    onError: (err) =>
      toast({
        title: isRu ? 'Ошибка удаления' : 'Delete failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const probeMut = useMutation({
    mutationFn: (id: string) => {
      setProbingId(id);
      return inboundsApi.probe(id);
    },
    onSuccess: (res) => {
      setProbeResults((prev) => ({ ...prev, [res.inboundId]: res }));
      if (viewMode === 'table') {
        const detail = res.issues[0] ?? res.warnings[0] ?? `${res.target} (${res.latencyMs}ms)`;
        toast({
          title: res.ok
            ? isRu
              ? `Probe OK: ${res.tag}`
              : `Probe OK: ${res.tag}`
            : isRu
              ? `Probe FAIL: ${res.tag}`
              : `Probe FAIL: ${res.tag}`,
          description: detail,
          variant: res.ok ? 'success' : 'destructive',
        });
      }
    },
    onError: (err) =>
      toast({
        title: isRu ? 'Ошибка проверки' : 'Probe failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
    onSettled: () => setProbingId(null),
  });

  const stats = useMemo(() => {
    let enabled = 0;
    let disabled = 0;
    let totalShares = 0;
    let sniffingCount = 0;
    const nodeIds = new Set<string>();
    const cores: Record<string, number> = { xray: 0, singbox: 0, naive: 0, mieru: 0, telemt: 0 };

    for (const ib of inbounds) {
      if (ib.enable) enabled += 1;
      else disabled += 1;
      totalShares += ib.portShares?.length ?? 0;
      if (ib.sniffing) sniffingCount += 1;
      nodeIds.add(ib.nodeId);
      const c = getCoreForProtocol(ib.protocol);
      cores[c] = (cores[c] ?? 0) + 1;
    }

    return {
      total: inbounds.length,
      enabled,
      disabled,
      totalShares,
      sniffingCount,
      coveredNodes: nodeIds.size,
      cores,
    };
  }, [inbounds]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return inbounds.filter((i) => {
      if (statusFilter === 'enabled' && !i.enable) return false;
      if (statusFilter === 'disabled' && i.enable) return false;
      if (!q) return true;
      return extractProtocolCardMeta(i, isRu).searchText.includes(q);
    });
  }, [inbounds, search, statusFilter, isRu]);

  const statusPills = [
    { key: 'all', label: isRu ? 'Все' : 'All', count: stats.total },
    {
      key: 'enabled',
      label: t('common.enabled'),
      count: stats.enabled,
      dotClass: 'bg-emerald-400',
    },
    {
      key: 'disabled',
      label: t('common.disabled'),
      count: stats.disabled,
      dotClass: 'bg-zinc-500',
    },
  ];

  return (
    <div className="space-y-5">
      <PageHero
        title={t('inbounds.title')}
        subtitle={t('inbounds.subtitle')}
        icon={<Network className="h-4 w-4" />}
        badge={
          <Badge variant="outline" className="font-mono text-xs tabular-nums">
            {stats.enabled}/{stats.total} {isRu ? 'активны' : 'enabled'}
          </Badge>
        }
        actions={
          <>
            <ViewModeToggle value={viewMode} onChange={setViewMode} isRu={isRu} />
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                setSniScanOpen(true);
                if (sniScanResults.length === 0) scanSniMut.mutate();
              }}
            >
              <Radar className="h-4 w-4" />
              {isRu ? 'SNI Сканер' : 'SNI Scanner'}
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() => setStudioOpen(true)}
              disabled={nodes.length === 0}
            >
              <FileCode2 className="h-4 w-4" />
              {t('inbounds.studio')}
            </Button>
            <Button
              size="sm"
              onClick={() => {
                setEditing(null);
                setModalOpen(true);
              }}
            >
              <Plus className="h-4 w-4" />
              {t('inbounds.addInbound')}
            </Button>
          </>
        }
      />

      {/* Compact KPI strip */}
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-xl border border-border/80 bg-background/60 px-3 py-2 text-[11px]">
        <span className="inline-flex items-center gap-1 font-mono tabular-nums">
          <Network className="h-3 w-3 text-emerald-400" />
          <span className="font-bold text-foreground">{stats.enabled}</span>
          <span className="text-muted-foreground">/ {stats.total} {isRu ? 'активны' : 'enabled'}</span>
          {stats.disabled > 0 && <span className="text-zinc-500">· {stats.disabled} {isRu ? 'откл.' : 'off'}</span>}
        </span>
        <span className="inline-flex items-center gap-1 font-mono tabular-nums text-muted-foreground">
          <Cpu className="h-3 w-3 text-cyan-400" />
          Xray <span className="font-bold text-foreground">{stats.cores.xray}</span>
          <span>· SB {stats.cores.singbox}</span>
          <span>· Naive {stats.cores.naive}</span>
          <span>· Mieru {stats.cores.mieru}</span>
          <span>· TG {stats.cores.telemt}</span>
        </span>
        <span className="inline-flex items-center gap-1 font-mono tabular-nums text-muted-foreground">
          <Server className="h-3 w-3 text-primary" />
          <span className="text-foreground">{stats.coveredNodes}</span>/ {nodes.length} {isRu ? 'нод с протоколами' : 'nodes covered'}
        </span>
        <span className="inline-flex items-center gap-1 font-mono tabular-nums text-muted-foreground">
          <Shield className="h-3 w-3 text-amber-400" />
          <span className="text-foreground">{stats.sniffingCount}</span> {isRu ? 'sniffing' : 'sniffing'}
          <span>· {stats.totalShares} {isRu ? 'доп. портов' : 'shares'}</span>
        </span>
      </div>

      {/* Filter Toolbar */}
      <Card>
        <CardHeader className="py-2.5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <StatusFilterPills
              items={statusPills}
              value={statusFilter}
              onChange={(v) => setStatusFilter(v as 'all' | 'enabled' | 'disabled')}
            />

            <div className="flex flex-wrap items-center gap-2.5 flex-1 justify-end min-w-[260px]">
              <div className="relative flex-1 min-w-[200px] max-w-sm">
                <Search className="absolute left-3 top-2.5 h-4 w-4 text-muted-foreground" />
                <Input
                  data-page-search="true"
                  placeholder={t('common.search')}
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  className="pl-9"
                />
              </div>
              <div className="w-44">
                <Select value={nodeFilter} onValueChange={setNodeFilter}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">{t('clients.allNodesFilter')}</SelectItem>
                    {nodes.map((n) => (
                      <SelectItem key={n.id} value={n.id}>
                        {n.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="w-44">
                <Select value={protocolFilter} onValueChange={setProtocolFilter}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">{t('clients.allProtocols')}</SelectItem>
                    {PROTOCOLS.map((p) => (
                      <SelectItem key={p} value={p}>
                        {p}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>
          </div>
        </CardHeader>
      </Card>

      {/* Main Content */}
      {isLoading ? (
        <div className="grid gap-3 xl:grid-cols-2 2xl:grid-cols-3">
          <Skeleton className="h-24 w-full rounded-xl" />
          <Skeleton className="h-24 w-full rounded-xl" />
        </div>
      ) : filtered.length === 0 ? (
        <RackEmptyState
          icon={Network}
          title={t('common.noData')}
          description={
            isRu
              ? 'Добавьте первый входной протокол (VLESS, Hysteria2, NaiveProxy, Mieru и др.) на серверную ноду.'
              : 'Configure your first inbound protocol endpoint on a proxy node.'
          }
          action={
            <Button
              size="sm"
              onClick={() => {
                setEditing(null);
                setModalOpen(true);
              }}
            >
              <Plus className="h-4 w-4" />
              {t('inbounds.addInbound')}
            </Button>
          }
        />
      ) : viewMode === 'blades' ? (
        <div className="grid gap-3 xl:grid-cols-2 2xl:grid-cols-3">
          {filtered.map((ib) => (
            <InboundBladeCard
              key={ib.id}
              inbound={ib}
              hosts={hostsByInbound.get(ib.id)}
              isRu={isRu}
              ruHealth={nodeHealthMap.get(ib.nodeId)}
              probeResult={probeResults[ib.id]}
              probing={probingId === ib.id}
              onEdit={(target) => {
                setEditing(target);
                setModalOpen(true);
              }}
              onToggle={(id) => toggleMut.mutate(id)}
              onDelete={(id) => setConfirmDeleteInbound({ id, tag: ib.tag })}
              onProbe={(id) => probeMut.mutate(id)}
              onE2eTest={(id) => e2eMut.mutate(id)}
              onDismissProbe={(id) =>
                setProbeResults((prev) => {
                  const next = { ...prev };
                  delete next[id];
                  return next;
                })
              }
            />
          ))}
        </div>
      ) : (
        <Card>
          <CardContent className="p-0">
            <div className="overflow-x-auto">
              <table className="data-table w-full text-sm">
                <thead className="bg-muted/40">
                  <tr className="border-b border-border/80 text-left text-xs text-muted-foreground">
                    <th className="py-1.5 px-2">{isRu ? 'Тег / Название' : 'Tag'}</th>
                    <th className="py-1.5 px-2">{isRu ? 'Протокол' : 'Protocol'}</th>
                    <th className="py-1.5 px-2">{isRu ? 'Ядро' : 'Engine'}</th>
                    <th className="py-1.5 px-2">{isRu ? 'Нода' : 'Node'}</th>
                    <th className="py-1.5 px-2">{isRu ? 'Адрес / Эндпоинт' : 'Endpoint'}</th>
                    <th className="py-1.5 px-2">{isRu ? 'Конфигурация' : 'Config'}</th>
                    <th className="py-1.5 px-2">{t('common.status')}</th>
                    <th className="py-1.5 px-2 text-right">{t('common.actions')}</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((ib) => {
                    const meta = extractProtocolCardMeta(ib, isRu);
                    return (
                      <tr key={ib.id} className="border-b border-border/60 last:border-b-0 hover:bg-accent/35">
                        <td className="py-1.5 px-2 font-medium">
                          <button
                            type="button"
                            onClick={() => {
                              setEditing(ib);
                              setModalOpen(true);
                            }}
                            className="flex items-center gap-2 hover:text-primary transition-colors text-left"
                          >
                            <Network className="h-4 w-4 text-primary shrink-0" />
                            <span>{ib.tag}</span>
                          </button>
                        </td>
                        <td className="py-1.5 px-2">
                          <div className="flex flex-col items-start gap-0.5">
                            <span
                              className={cn(
                                'inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[11px] font-medium',
                                PROTOCOL_COLORS[ib.protocol],
                              )}
                            >
                              {meta.protocolLabel}
                            </span>
                            <span className="font-mono text-[10px] text-muted-foreground">
                              {meta.subtitle}
                            </span>
                          </div>
                        </td>
                        <td className="py-1.5 px-2 font-mono text-xs text-muted-foreground">
                          {meta.coreLabel}
                        </td>
                        <td className="py-1.5 px-2 text-xs text-muted-foreground">
                          {ib.node?.name ?? ib.nodeId}
                        </td>
                        <td className="py-1.5 px-2 font-mono text-xs">
                          <div className="flex flex-wrap items-center gap-1">
                            <span>{meta.endpoint.display}</span>
                            {meta.endpoint.secondary && (
                              <span className="rounded border border-border/60 bg-background/60 px-1 py-0 text-[10px] text-muted-foreground">
                                {meta.endpoint.secondary.label}:{meta.endpoint.secondary.value}
                              </span>
                            )}
                            {(hostsByInbound.get(ib.id) ?? []).slice(0, 2).map((h) => (
                              <Badge
                                key={h.id}
                                variant="success"
                                className="px-1 py-0 font-mono text-[10px]"
                              >
                                → {h.address}
                                {h.port ? `:${h.port}` : ''}
                              </Badge>
                            ))}
                          </div>
                        </td>
                        <td className="py-1.5 px-2 max-w-[18rem]">
                          <div className="flex flex-wrap items-center gap-1">
                            <span
                              className="truncate font-mono text-[11px] text-muted-foreground"
                              title={meta.compactSummary}
                            >
                              {meta.compactSummary || '—'}
                            </span>
                            {(ib.portShares?.length ?? 0) > 0 && (
                              <Badge variant="outline" className="text-[10px]">
                                +{ib.portShares!.length} {isRu ? 'доп.' : 'shares'}
                              </Badge>
                            )}
                          </div>
                        </td>
                        <td className="py-1.5 px-2">
                          <Badge variant={ib.enable ? 'success' : 'secondary'}>
                            {ib.enable ? t('common.enabled') : t('common.disabled')}
                          </Badge>
                        </td>
                        <td className="py-1.5 px-2 text-right">
                          <div className="inline-flex items-center gap-1.5">
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              className="h-8 gap-1.5 px-2.5 text-xs"
                              onClick={() => {
                                setEditing(ib);
                                setModalOpen(true);
                              }}
                            >
                              <Edit className="h-3.5 w-3.5" />
                              <span>{t('common.edit')}</span>
                            </Button>
                            <Button
                              type="button"
                              variant="secondary"
                              size="sm"
                              className="h-8 gap-1 px-2.5 text-xs"
                              onClick={() => toggleMut.mutate(ib.id)}
                            >
                              <Power className="h-3.5 w-3.5" />
                              <span>{ib.enable ? t('inbounds.turnOff') : t('inbounds.turnOn')}</span>
                            </Button>
                            <DropdownMenu>
                              <DropdownMenuTrigger asChild>
                                <Button type="button" variant="ghost" size="icon" className="h-8 w-8" aria-label={t('common.actions')}>
                                  <MoreHorizontal className="h-4 w-4" />
                                </Button>
                              </DropdownMenuTrigger>
                              <DropdownMenuContent align="end" className="w-44">
                                <DropdownMenuItem
                                  onClick={() => {
                                    setEditing(ib);
                                    setModalOpen(true);
                                  }}
                                >
                                  <Edit className="h-3.5 w-3.5" />
                                  <span>{t('common.edit')}</span>
                                </DropdownMenuItem>
                                <DropdownMenuItem onClick={() => toggleMut.mutate(ib.id)}>
                                  <Power className="h-3.5 w-3.5" />
                                  <span>{ib.enable ? t('inbounds.turnOff') : t('inbounds.turnOn')}</span>
                                </DropdownMenuItem>
                                <DropdownMenuItem
                                  onClick={() => probeMut.mutate(ib.id)}
                                  disabled={probingId === ib.id}
                                >
                                  <Activity className="h-3.5 w-3.5" />
                                  <span>{isRu ? 'Проверить (Probe)' : 'Probe inbound'}</span>
                                </DropdownMenuItem>
                                <DropdownMenuItem
                                  onClick={() => e2eMut.mutate(ib.id)}
                                  disabled={e2eMut.isPending}
                                >
                                  <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
                                  <span>E2E Handshake Test</span>
                                </DropdownMenuItem>
                                <DropdownMenuSeparator />
                                <DropdownMenuItem
                                  onClick={() => setConfirmDeleteInbound({ id: ib.id, tag: ib.tag })}
                                  className="text-red-500 dark:text-red-400 focus:text-red-500 dark:focus:text-red-400"
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
                                  <span>{t('common.delete')}</span>
                                </DropdownMenuItem>
                              </DropdownMenuContent>
                            </DropdownMenu>
                          </div>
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

      {modalOpen && (
        <Suspense fallback={null}>
          <InboundModal
            open={modalOpen}
            onOpenChange={setModalOpen}
            inbound={editing}
            nodes={nodes}
            defaultNodeId={nodeFilter !== 'all' ? nodeFilter : undefined}
            onSaved={() => qc.invalidateQueries({ queryKey: ['inbounds'] })}
          />
        </Suspense>
      )}

      {studioOpen && (
        <Suspense fallback={null}>
          <XrayConfigStudioModal
            open={studioOpen}
            onOpenChange={setStudioOpen}
            nodes={nodes}
            initialNodeId={nodeFilter !== 'all' ? nodeFilter : undefined}
            onSaved={() => {
              qc.invalidateQueries({ queryKey: ['inbounds'] });
              qc.invalidateQueries({ queryKey: ['nodes'] });
            }}
          />
        </Suspense>
      )}
      <ConfirmDialog
        open={Boolean(confirmDeleteInbound)}
        onOpenChange={(o) => !o && setConfirmDeleteInbound(null)}
        title={isRu ? 'Удалить инбаунд?' : 'Delete inbound?'}
        description={
          confirmDeleteInbound
            ? isRu
              ? `Протокол «${confirmDeleteInbound.tag}» будет удалён с ноды.`
              : `Inbound "${confirmDeleteInbound.tag}" will be permanently removed.`
            : undefined
        }
        confirmLabel={t('common.delete')}
        cancelLabel={t('common.cancel')}
        loading={deleteMut.isPending}
        onConfirm={() => confirmDeleteInbound && deleteMut.mutate(confirmDeleteInbound.id)}
      />

      <Dialog open={sniScanOpen} onOpenChange={setSniScanOpen}>
        <DialogContent size="2xl">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Radar className="h-4 w-4 text-primary" />
              <span>{isRu ? 'Пакетный сканер Reality SNI' : 'Reality SNI Batch Scanner'}</span>
            </DialogTitle>
            <DialogDescription>
              {isRu
                ? 'Проверяет TLS 1.3, HTTP/2 ALPN, совпадение сертификата и задержку. Оставьте пустым для проверки топ-12 целей.'
                : 'Tests TLS 1.3, HTTP/2 ALPN, SAN match, and RTT latency. Leave blank to probe 12 curated targets.'}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="flex gap-2">
              <Input
                value={sniCustomInput}
                onChange={(e) => setSniCustomInput(e.target.value)}
                placeholder="www.microsoft.com, cdn.jsdelivr.net, ..."
              />
              <Button loading={scanSniMut.isPending} onClick={() => scanSniMut.mutate()}>
                <Search className="h-4 w-4" />
                {isRu ? 'Сканировать' : 'Scan'}
              </Button>
            </div>
            <div className="max-h-80 overflow-auto rounded-lg border">
              <table className="data-table w-full text-xs">
                <thead className="bg-muted/40">
                  <tr className="border-b text-left text-muted-foreground">
                    <th className="py-1.5 px-2">SNI / Target</th>
                    <th className="py-1.5 px-2">Reality</th>
                    <th className="py-1.5 px-2">TLS / ALPN</th>
                    <th className="py-1.5 px-2">RTT</th>
                    <th className="py-1.5 px-2 text-right">{t('common.actions')}</th>
                  </tr>
                </thead>
                <tbody>
                  {sniScanResults.map((row) => (
                    <tr key={row.target} className="border-b border-border/50 last:border-b-0">
                      <td className="py-1.5 px-2 font-mono">
                        <div>{row.sni}</div>
                        {row.resolvedIp && (
                          <div className="text-[10px] text-muted-foreground">{row.resolvedIp}</div>
                        )}
                      </td>
                      <td className="py-1.5 px-2">
                        <Badge variant={row.suitable ? 'success' : row.reachable ? 'warning' : 'destructive'} className="text-[10px]">
                          {row.suitable ? 'OK' : row.reachable ? 'Partial' : 'Down'}
                        </Badge>
                      </td>
                      <td className="py-1.5 px-2 font-mono text-[11px]">
                        {row.tlsVersion || '—'} · {row.alpn || '—'}
                      </td>
                      <td className="py-1.5 px-2 font-mono tabular-nums">
                        {row.reachable ? `${row.latencyMs} ms` : '—'}
                      </td>
                      <td className="py-1.5 px-2 text-right">
                        <Button
                          size="sm"
                          variant="outline"
                          className="h-7 text-xs"
                          onClick={() => copySni(row.sni, row.sni)}
                        >
                          {copiedSni === row.sni ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                          {isRu ? 'Копировать' : 'Copy'}
                        </Button>
                      </td>
                    </tr>
                  ))}
                  {sniScanResults.length === 0 && !scanSniMut.isPending && (
                    <tr>
                      <td colSpan={5} className="py-6 text-center text-muted-foreground">
                        {isRu ? 'Нажмите Сканировать' : 'Click Scan to probe SNI targets'}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </DialogContent>
      </Dialog>

      <Dialog open={e2eOpen} onOpenChange={setE2eOpen}>
        <DialogContent size="2xl">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-primary" />
              <span>E2E Synthetic Handshake — {e2eResult?.tag}</span>
            </DialogTitle>
            <DialogDescription>
              {e2eResult?.protocol} · {e2eResult?.nodeAddress}
            </DialogDescription>
          </DialogHeader>
          {e2eResult && (
            <div className="space-y-3 text-xs">
              <div className="sable-inset flex flex-wrap items-center justify-between gap-2 p-2.5">
                <div>
                  <span className="font-semibold">Decoy HTTPS: </span>
                  <span className="font-mono">{e2eResult.decoy.url || 'N/A'}</span>
                </div>
                <div className="flex items-center gap-2">
                  {e2eResult.decoy.httpStatus && (
                    <Badge variant="outline">HTTP {e2eResult.decoy.httpStatus}</Badge>
                  )}
                  {e2eResult.decoy.certCn && (
                    <Badge variant="outline">CN: {e2eResult.decoy.certCn}</Badge>
                  )}
                  <Badge variant={e2eResult.decoy.reachable ? 'success' : 'destructive'}>
                    {e2eResult.decoy.reachable ? `${e2eResult.decoy.rttMs ?? 0}ms` : 'Unreachable'}
                  </Badge>
                </div>
              </div>

              {e2eResult.modes.length > 0 && (
                <div className="space-y-1.5">
                  {e2eResult.modes.map((m) => (
                    <div
                      key={m.mode}
                      className="flex flex-wrap items-center justify-between gap-2 rounded border border-border/70 bg-secondary/20 p-2.5"
                    >
                      <div className="space-y-0.5">
                        <div className="flex items-center gap-2">
                          <Badge variant={m.ok ? 'success' : 'destructive'}>{m.mode}</Badge>
                          <span className="font-mono">{m.rttMs} ms</span>
                          {m.exitIp && (
                            <span className="font-mono text-emerald-400">Exit IP: {m.exitIp}</span>
                          )}
                        </div>
                        {m.error && <div className="text-red-400">{m.error}</div>}
                        {m.hint && <div className="text-amber-300">💡 {m.hint}</div>}
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {e2eResult.compatibility.issues.length > 0 && (
                <div className="space-y-2 rounded border border-amber-500/40 bg-amber-500/10 p-3">
                  {e2eResult.compatibility.issues.map((iss, idx) => (
                    <div key={idx} className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <div className="font-semibold text-amber-300">{iss.code}</div>
                        <div className="text-muted-foreground">{iss.message}</div>
                      </div>
                      {iss.autofixAction && (
                        <Button
                          size="sm"
                          variant="outline"
                          loading={e2eFixMut.isPending}
                          onClick={() =>
                            e2eFixMut.mutate({ id: e2eResult.inboundId, action: iss.autofixAction! })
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

              <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-3">
                {e2eResult.compatibility.matrix.map((m) => (
                  <div
                    key={m.app}
                    className="flex items-center justify-between rounded border border-border/60 px-2 py-1.5"
                    title={m.note ?? ''}
                  >
                    <span className="truncate">{m.app}</span>
                    <Badge variant={m.compatible ? 'success' : 'destructive'} className="text-[10px]">
                      {m.compatible ? 'OK' : 'WARN'}
                    </Badge>
                  </div>
                ))}
              </div>
            </div>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}
