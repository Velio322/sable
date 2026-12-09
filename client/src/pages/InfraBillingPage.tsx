import { useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertCircle,
  Building2,
  CalendarClock,
  CheckCircle2,
  DollarSign,
  Edit,
  KeyRound,
  Link2,
  Play,
  Plus,
  Power,
  Receipt,
  RefreshCw,
  RotateCcw,
  Server,
  Sparkles,
  Square,
  Trash2,
  Wallet,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { Skeleton } from '@/components/ui/skeleton';
import { Switch } from '@/components/ui/switch';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { PageHero, RackEmptyState } from '@/components/ui/PagePrimitives';
import { extractBalanceSummary, VpsPayServerPanel } from '@/components/nodes/VpsPayServerPanel';
import { cn } from '@/lib/core-utils';
import { getApiErrorMessage, infraBillingApi, nodesApi, vpspayApi } from '@/lib/api';
import { formatDate, formatDateTime } from '@/lib/core-utils';
import { useUiStore } from '@/lib/store';
import { toast } from '@/hooks/use-toast';
import type { InfraNodeBilling, InfraProvider } from '@/types';

const BILLING_CYCLES: Array<InfraNodeBilling['billingCycle']> = ['MONTHLY', 'QUARTERLY', 'YEARLY'];
const CURRENCIES = ['USD', 'EUR', 'RUB', 'GBP'] as const;

export function normalizeMonthlyAmount(amount: number, cycle: InfraNodeBilling['billingCycle']): number {
  if (!Number.isFinite(amount) || amount <= 0) return 0;
  if (cycle === 'QUARTERLY') return amount / 3;
  if (cycle === 'YEARLY') return amount / 12;
  return amount;
}

export function InfraBillingPage() {
  const qc = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const timezone = useUiStore((s) => s.timezone);
  const language = useUiStore((s) => s.language);
  const isRu = language === 'ru';

  const rawTab = searchParams.get('tab') || 'servers';
  const activeTab = rawTab === 'providers' || rawTab === 'vpspay' ? rawTab : 'servers';
  const setActiveTab = (tab: string) => {
    const next = new URLSearchParams(searchParams);
    if (tab === 'servers') next.delete('tab');
    else next.set('tab', tab);
    setSearchParams(next, { replace: true });
  };

  // VPSPay API state
  const [vpsTokenInput, setVpsTokenInput] = useState('');
  const [managedVpsServerId, setManagedVpsServerId] = useState<string | null>(null);

  // Provider modal state
  const [providerModalOpen, setProviderModalOpen] = useState(false);
  const [editingProvider, setEditingProvider] = useState<InfraProvider | null>(null);
  const [provName, setProvName] = useState('');
  const [provWebsite, setProvWebsite] = useState('');
  const [provSupportUrl, setProvSupportUrl] = useState('');
  const [provNotes, setProvNotes] = useState('');

  // Node billing modal state
  const [billingModalOpen, setBillingModalOpen] = useState(false);
  const [editingBilling, setEditingBilling] = useState<InfraNodeBilling | null>(null);
  const [billNodeId, setBillNodeId] = useState('');
  const [billProviderId, setBillProviderId] = useState('');
  const [billAmount, setBillAmount] = useState('10');
  const [billCurrency, setBillCurrency] = useState('USD');
  const [billCycle, setBillCycle] = useState<InfraNodeBilling['billingCycle']>('MONTHLY');
  const [billNextDue, setBillNextDue] = useState('');
  const [billAutoRenew, setBillAutoRenew] = useState(true);
  const [billNotes, setBillNotes] = useState('');

  const { data: providers = [], isLoading: providersLoading } = useQuery({
    queryKey: ['infra-providers'],
    queryFn: () => infraBillingApi.listProviders(),
  });

  const { data: billings = [], isLoading: billingsLoading } = useQuery({
    queryKey: ['infra-node-billings'],
    queryFn: () => infraBillingApi.listNodeBillings(),
  });

  const { data: nodes = [] } = useQuery({
    queryKey: ['nodes'],
    queryFn: () => nodesApi.list(),
  });

  const vpspayConfigQuery = useQuery({
    queryKey: ['vpspay-config'],
    queryFn: () => vpspayApi.getConfig(),
  });

  const vpspayConfigured = Boolean(vpspayConfigQuery.data?.configured);

  const vpspayAccountQuery = useQuery({
    queryKey: ['vpspay-account'],
    queryFn: () => vpspayApi.getAccount(),
    enabled: vpspayConfigured && activeTab === 'vpspay',
  });

  const vpspayServersQuery = useQuery({
    queryKey: ['vpspay-servers'],
    queryFn: () => vpspayApi.listServers(),
    enabled: vpspayConfigured && activeTab === 'vpspay',
  });

  useEffect(() => {
    if (rawTab === 'vpspay' && activeTab !== 'vpspay') {
      setActiveTab('vpspay');
    }
  }, [rawTab]);

  const saveVpsTokenMut = useMutation({
    mutationFn: () => vpspayApi.saveConfig({ token: vpsTokenInput.trim(), verify: true }),
    onSuccess: () => {
      setVpsTokenInput('');
      qc.invalidateQueries({ queryKey: ['vpspay-config'] });
      qc.invalidateQueries({ queryKey: ['vpspay-account'] });
      qc.invalidateQueries({ queryKey: ['vpspay-servers'] });
      toast({
        title: isRu ? 'Токен VPSPay сохранён и проверен' : 'VPSPay token saved and verified',
        variant: 'success',
      });
    },
    onError: (err) =>
      toast({
        title: isRu ? 'Ошибка проверки токена VPSPay' : 'VPSPay token check failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const checkVpsMut = useMutation({
    mutationFn: () => vpspayApi.check(),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['vpspay-config'] });
      qc.invalidateQueries({ queryKey: ['vpspay-account'] });
      qc.invalidateQueries({ queryKey: ['vpspay-servers'] });
      toast({
        title: isRu ? 'Подключение к VPSPay активно' : 'VPSPay connection verified',
        variant: 'success',
      });
    },
    onError: (err) =>
      toast({
        title: isRu ? 'Ошибка подключения к VPSPay' : 'VPSPay connection failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const deleteVpsTokenMut = useMutation({
    mutationFn: () => vpspayApi.deleteConfig(),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['vpspay-config'] });
      qc.invalidateQueries({ queryKey: ['vpspay-account'] });
      qc.invalidateQueries({ queryKey: ['vpspay-servers'] });
      toast({
        title: isRu ? 'Токен VPSPay удалён' : 'VPSPay token removed',
        variant: 'success',
      });
    },
  });

  const autoLinkVpsMut = useMutation({
    mutationFn: () => vpspayApi.autoLink(),
    onSuccess: (res) => {
      qc.invalidateQueries({ queryKey: ['nodes'] });
      qc.invalidateQueries({ queryKey: ['vpspay-servers'] });
      toast({
        title:
          res.count > 0
            ? isRu
              ? `Привязано нод по IP: ${res.count}`
              : `Auto-linked ${res.count} node(s)`
            : isRu
              ? 'Новых совпадений по IP не найдено'
              : 'No new IP matches found',
        variant: res.count > 0 ? 'success' : 'default',
      });
    },
    onError: (err) =>
      toast({
        title: isRu ? 'Ошибка автопривязки' : 'Auto-link failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const linkVpsNodeMut = useMutation({
    mutationFn: async ({ nodeId, serverId, previousNodeId }: { nodeId: string; serverId: string | null; previousNodeId?: string | null }) => {
      if (previousNodeId && previousNodeId !== nodeId) {
        await vpspayApi.linkNode(previousNodeId, null);
      }
      return vpspayApi.linkNode(nodeId, serverId);
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['nodes'] });
      qc.invalidateQueries({ queryKey: ['vpspay-servers'] });
      toast({ title: isRu ? 'Привязка обновлена' : 'Node link updated', variant: 'success' });
    },
    onError: (err) =>
      toast({
        title: isRu ? 'Ошибка привязки' : 'Link failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const quickPowerVpsMut = useMutation({
    mutationFn: ({ serverId, action }: { serverId: string; action: 'start' | 'stop' | 'restart' }) =>
      vpspayApi.power(serverId, action),
    onSuccess: (_res, vars) => {
      qc.invalidateQueries({ queryKey: ['vpspay-servers'] });
      toast({
        title: isRu ? `Команда "${vars.action}" отправлена (${vars.serverId})` : `Power "${vars.action}" sent (${vars.serverId})`,
        variant: 'success',
      });
    },
    onError: (err) =>
      toast({
        title: isRu ? 'Ошибка питания VPS' : 'VPS power action failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const vpsBalance = useMemo(() => extractBalanceSummary(vpspayAccountQuery.data?.data), [vpspayAccountQuery.data]);

  const monthlyTotalsByCurrency = useMemo(() => {
    const totals: Record<string, number> = {};
    for (const b of billings) {
      const cur = b.currency || 'USD';
      totals[cur] = (totals[cur] || 0) + normalizeMonthlyAmount(Number(b.amount) || 0, b.billingCycle);
    }
    return totals;
  }, [billings]);

  const upcomingRenewals = useMemo(() => {
    const now = Date.now();
    const sevenDaysMs = 7 * 24 * 3600 * 1000;
    return billings.filter((b) => {
      if (!b.nextDueDate) return false;
      const due = new Date(b.nextDueDate).getTime();
      return !Number.isNaN(due) && due - now <= sevenDaysMs;
    });
  }, [billings]);

  const openCreateProvider = () => {
    setEditingProvider(null);
    setProvName('');
    setProvWebsite('');
    setProvSupportUrl('');
    setProvNotes('');
    setProviderModalOpen(true);
  };

  const openEditProvider = (p: InfraProvider) => {
    setEditingProvider(p);
    setProvName(p.name);
    setProvWebsite(p.website ?? '');
    setProvSupportUrl(p.supportUrl ?? '');
    setProvNotes(p.notes ?? '');
    setProviderModalOpen(true);
  };

  const saveProviderMut = useMutation({
    mutationFn: async () => {
      const payload: Partial<InfraProvider> = {
        name: provName.trim(),
        website: provWebsite.trim() || null,
        supportUrl: provSupportUrl.trim() || null,
        notes: provNotes.trim() || null,
      };
      if (editingProvider) return infraBillingApi.updateProvider(editingProvider.id, payload);
      return infraBillingApi.createProvider(payload);
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['infra-providers'] });
      setProviderModalOpen(false);
      toast({
        title: editingProvider
          ? isRu
            ? 'Провайдер обновлён'
            : 'Provider updated'
          : isRu
            ? 'Провайдер добавлен'
            : 'Provider added',
        variant: 'success',
      });
    },
    onError: (err) =>
      toast({
        title: isRu ? 'Ошибка сохранения' : 'Save failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const deleteProviderMut = useMutation({
    mutationFn: (id: string) => infraBillingApi.deleteProvider(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['infra-providers'] }),
  });

  const openCreateBilling = () => {
    setEditingBilling(null);
    setBillNodeId(nodes[0]?.id || '');
    setBillProviderId(providers[0]?.id || '');
    setBillAmount('10');
    setBillCurrency('USD');
    setBillCycle('MONTHLY');
    const nextMonth = new Date(Date.now() + 30 * 86400_000).toISOString().slice(0, 10);
    setBillNextDue(nextMonth);
    setBillAutoRenew(true);
    setBillNotes('');
    setBillingModalOpen(true);
  };

  const openEditBilling = (b: InfraNodeBilling) => {
    setEditingBilling(b);
    setBillNodeId(b.nodeId);
    setBillProviderId(b.providerId);
    setBillAmount(String(b.amount));
    setBillCurrency(b.currency || 'USD');
    setBillCycle(b.billingCycle);
    setBillNextDue((b.nextDueDate || '').slice(0, 10));
    setBillAutoRenew(b.autoRenew);
    setBillNotes(b.notes ?? '');
    setBillingModalOpen(true);
  };

  const saveBillingMut = useMutation({
    mutationFn: async () => {
      const payload: Partial<InfraNodeBilling> = {
        nodeId: billNodeId,
        providerId: billProviderId,
        amount: Number(billAmount) || 0,
        currency: billCurrency,
        billingCycle: billCycle,
        nextDueDate: billNextDue,
        autoRenew: billAutoRenew,
        notes: billNotes.trim() || null,
      };
      if (editingBilling) return infraBillingApi.updateNodeBilling(editingBilling.id, payload);
      return infraBillingApi.createNodeBilling(payload);
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['infra-node-billings'] });
      setBillingModalOpen(false);
      toast({
        title: editingBilling
          ? isRu
            ? 'Запись оплаты обновлена'
            : 'Billing record updated'
          : isRu
            ? 'Запись оплаты создана'
            : 'Billing record created',
        variant: 'success',
      });
    },
    onError: (err) =>
      toast({
        title: isRu ? 'Ошибка сохранения' : 'Save failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const deleteBillingMut = useMutation({
    mutationFn: (id: string) => infraBillingApi.deleteNodeBilling(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['infra-node-billings'] }),
  });

  const formattedMonthlySummary = useMemo(() => {
    const entries = Object.entries(monthlyTotalsByCurrency);
    if (entries.length === 0) return isRu ? '$0.00 / мес' : '$0.00 / mo';
    return (
      entries.map(([cur, val]) => `${val.toFixed(2)} ${cur}`).join(' + ') +
      (isRu ? ' / мес' : ' / mo')
    );
  }, [monthlyTotalsByCurrency, isRu]);

  return (
    <div className="space-y-5">
      <PageHero
        title={isRu ? 'Биллинг инфраструктуры' : 'Infrastructure Billing'}
        subtitle={
          isRu
            ? 'Учёт хостинг-провайдеров, дат продления VPS-серверов и нормализованных ежемесячных расходов'
            : 'Track hosting providers, server renewal dates, and normalized monthly infrastructure costs.'
        }
        icon={<Receipt className="h-4 w-4" />}
        actions={
          <>
            <Button variant="outline" size="sm" onClick={openCreateProvider}>
              <Plus className="h-4 w-4" />
              <span>{isRu ? 'Добавить провайдера' : 'Add Provider'}</span>
            </Button>
            <Button size="sm" onClick={openCreateBilling}>
              <Plus className="h-4 w-4" />
              <span>{isRu ? 'Добавить оплату сервера' : 'Add Server Billing'}</span>
            </Button>
          </>
        }
      />

      {/* Billing KPI chip strip */}
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-xl border border-border/80 bg-background/60 px-3 py-2 text-[11px]">
        <span className="inline-flex items-center gap-1 font-mono tabular-nums" data-testid="monthly-spend-summary">
          <DollarSign className="h-3 w-3 text-primary" />
          <span className="font-bold text-foreground">{formattedMonthlySummary}</span>
          <span className="text-muted-foreground">{isRu ? 'в месяц' : 'monthly'}</span>
        </span>
        <span className={cn('inline-flex items-center gap-1 font-mono tabular-nums text-muted-foreground', upcomingRenewals.length > 0 && 'text-amber-400')} data-testid="upcoming-renewals-count">
          <CalendarClock className="h-3 w-3 text-amber-400" />
          <span className="font-bold text-foreground">{upcomingRenewals.length}</span>
          {isRu ? 'продлений ≤ 7д' : 'renewals ≤ 7d'}
        </span>
        <span className="inline-flex items-center gap-1 font-mono tabular-nums text-muted-foreground">
          <Building2 className="h-3 w-3 text-sky-400" />
          <span className="font-bold text-foreground">{providers.length}</span>
          {isRu ? 'провайдеров' : 'providers'}
        </span>
        <span className="inline-flex items-center gap-1 font-mono tabular-nums text-muted-foreground">
          <Server className="h-3 w-3 text-emerald-400" />
          <span className="font-bold text-foreground">{billings.length}</span>
          {isRu ? 'серверов' : 'servers'}
        </span>
      </div>

      {upcomingRenewals.length > 0 && (
        <Card className="border-amber-500/40 bg-amber-500/5">
          <CardContent className="flex flex-wrap items-center justify-between gap-2 py-3 text-xs">
            <div className="flex items-center gap-2 text-amber-300">
              <AlertCircle className="h-4 w-4 shrink-0" />
              <span>
                {isRu
                  ? `Требуется продление в течение 7 дней (${upcomingRenewals.length}): `
                  : `${upcomingRenewals.length} server(s) due within 7 days: `}
                {upcomingRenewals
                  .map(
                    (r) =>
                      `${r.nodeName || r.nodeId} (${r.amount} ${r.currency} · ${formatDate(r.nextDueDate, undefined, timezone)})`,
                  )
                  .join(', ')}
              </span>
            </div>
          </CardContent>
        </Card>
      )}

      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList>
          <TabsTrigger value="servers">
            {isRu ? `Оплата серверов (${billings.length})` : `Server Billing (${billings.length})`}
          </TabsTrigger>
          <TabsTrigger value="providers">
            {isRu ? `Провайдеры (${providers.length})` : `Providers (${providers.length})`}
          </TabsTrigger>
          <TabsTrigger value="vpspay" className="gap-1.5">
            <Power className="h-3.5 w-3.5" />
            <span>VPSPay API</span>
            {vpspayConfigured && (
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" aria-hidden="true" />
            )}
          </TabsTrigger>
        </TabsList>

        <TabsContent value="servers">
          {billingsLoading ? (
            <Card className="p-3 space-y-2">
              <Skeleton className="h-9 w-full" />
              <Skeleton className="h-9 w-full" />
            </Card>
          ) : billings.length === 0 ? (
            <RackEmptyState
              icon={Server}
              title={isRu ? 'Записи об оплате серверов отсутствуют' : 'No server billing records configured'}
              description={
                isRu
                  ? 'Добавьте график оплаты серверов для отслеживания ежемесячных затрат и сроков продления.'
                  : 'Add server billing schedules to track monthly costs and upcoming renewal dates.'
              }
              action={
                <Button size="sm" onClick={openCreateBilling}>
                  <Plus className="h-4 w-4" />
                  <span>{isRu ? 'Добавить оплату сервера' : 'Add Server Billing'}</span>
                </Button>
              }
            />
          ) : (
            <Card>
              <CardContent className="p-0">
                <div className="overflow-x-auto">
                  <table className="data-table w-full text-xs">
                    <thead className="bg-muted/40">
                      <tr className="border-b text-left text-muted-foreground">
                        <th className="py-1.5 px-2">{isRu ? 'Нода' : 'Node'}</th>
                        <th className="py-1.5 px-2">{isRu ? 'Провайдер' : 'Provider'}</th>
                        <th className="py-1.5 px-2">{isRu ? 'Сумма / Период' : 'Amount / Cycle'}</th>
                        <th className="py-1.5 px-2">{isRu ? 'В месяц' : 'Monthly Equivalent'}</th>
                        <th className="py-1.5 px-2">{isRu ? 'Следующая оплата' : 'Next Due Date'}</th>
                        <th className="py-1.5 px-2">{isRu ? 'Автопродление' : 'Auto-Renew'}</th>
                        <th className="py-1.5 px-2 text-right">{isRu ? 'Действия' : 'Actions'}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {billings.map((b) => {
                        const nodeName =
                          b.nodeName || nodes.find((n) => n.id === b.nodeId)?.name || b.nodeId;
                        const providerName =
                          b.providerName ||
                          providers.find((p) => p.id === b.providerId)?.name ||
                          b.providerId;
                        const monthlyEq = normalizeMonthlyAmount(Number(b.amount) || 0, b.billingCycle);
                        return (
                          <tr key={b.id} className="border-b last:border-b-0 hover:bg-muted/20">
                            <td className="py-1.5 px-2 font-semibold">{nodeName}</td>
                            <td className="py-1.5 px-2">{providerName}</td>
                            <td className="py-1.5 px-2 font-mono">
                              {b.amount} {b.currency} ({b.billingCycle})
                            </td>
                            <td className="py-1.5 px-2 font-mono">
                              {monthlyEq.toFixed(2)} {b.currency}/{isRu ? 'мес' : 'mo'}
                            </td>
                            <td className="py-1.5 px-2">{formatDate(b.nextDueDate, undefined, timezone)}</td>
                            <td className="py-1.5 px-2">
                              <Badge variant={b.autoRenew ? 'success' : 'secondary'}>
                                {b.autoRenew ? (isRu ? 'Да' : 'Yes') : isRu ? 'Вручную' : 'Manual'}
                              </Badge>
                            </td>
                            <td className="py-1.5 px-2 text-right">
                              <div className="flex justify-end gap-1">
                                <Button size="icon" variant="ghost" onClick={() => openEditBilling(b)}>
                                  <Edit className="h-3.5 w-3.5" />
                                </Button>
                                <Button
                                  size="icon"
                                  variant="ghost"
                                  onClick={() => deleteBillingMut.mutate(b.id)}
                                >
                                  <Trash2 className="h-3.5 w-3.5 text-red-400" />
                                </Button>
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
        </TabsContent>

        <TabsContent value="providers">
          {providersLoading ? (
            <Card className="p-6 text-center text-sm text-muted-foreground">
              {isRu ? 'Загрузка провайдеров...' : 'Loading providers...'}
            </Card>
          ) : providers.length === 0 ? (
            <RackEmptyState
              icon={Building2}
              title={isRu ? 'Хостинг-провайдеры не добавлены' : 'No infrastructure providers configured'}
              description={
                isRu
                  ? 'Добавьте хостинг-провайдера (Hetzner, OVH, Vultr и др.) для привязки серверов.'
                  : 'Add a hosting provider (Hetzner, OVH, Vultr, etc.) to link your server nodes.'
              }
              action={
                <Button size="sm" onClick={openCreateProvider}>
                  <Plus className="h-4 w-4" />
                  <span>{isRu ? 'Добавить провайдера' : 'Add Provider'}</span>
                </Button>
              }
            />
          ) : (
            <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
              {providers.map((p) => (
                <div
                  key={p.id}
                  className="node-blade relative overflow-hidden rounded-xl border border-border/80 p-2 pl-3.5 space-y-2"
                >
                  <div className="absolute inset-y-0 left-0 w-1 bg-cyan-400" aria-hidden="true" />
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-sm">{p.name}</span>
                    <div className="flex gap-1">
                      <Button size="icon" variant="ghost" onClick={() => openEditProvider(p)}>
                        <Edit className="h-3.5 w-3.5" />
                      </Button>
                      <Button
                        size="icon"
                        variant="ghost"
                        onClick={() => deleteProviderMut.mutate(p.id)}
                      >
                        <Trash2 className="h-3.5 w-3.5 text-red-400" />
                      </Button>
                    </div>
                  </div>
                  <div className="space-y-1 text-xs text-muted-foreground">
                    {p.website && <div>Website: {p.website}</div>}
                    {p.supportUrl && <div>Support: {p.supportUrl}</div>}
                    {p.notes && <div>{p.notes}</div>}
                  </div>
                </div>
              ))}
            </div>
          )}
        </TabsContent>

        <TabsContent value="vpspay" className="space-y-4">
          <Card>
            <CardContent className="space-y-4 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="space-y-0.5">
                  <div className="flex items-center gap-2 text-sm font-semibold">
                    <KeyRound className="h-4 w-4 text-primary" />
                    <span>{isRu ? 'Подключение VPSPay Personal API' : 'VPSPay Personal API Connection'}</span>
                    <Badge variant={vpspayConfigured ? 'success' : 'secondary'}>
                      {vpspayConfigured ? (isRu ? 'Активно' : 'Configured') : isRu ? 'Не настроено' : 'Not configured'}
                    </Badge>
                  </div>
                  <div className="flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
                    <span>
                      Endpoint: <code className="font-mono">{vpspayConfigQuery.data?.baseUrl || 'https://apibot.vpspay.net'}</code>
                    </span>
                    {vpspayConfigQuery.data?.keyPrefix && (
                      <span>
                        {isRu ? 'Префикс:' : 'Prefix:'}{' '}
                        <code className="font-mono text-foreground">{vpspayConfigQuery.data.keyPrefix}</code>
                      </span>
                    )}
                    {vpspayConfigQuery.data?.lastCheckedAt && (
                      <span>
                        {isRu ? 'Проверено:' : 'Last check:'}{' '}
                        {formatDateTime(vpspayConfigQuery.data.lastCheckedAt, language, timezone)}
                      </span>
                    )}
                  </div>
                </div>

                {vpspayConfigured && (
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      size="sm"
                      variant="outline"
                      loading={checkVpsMut.isPending}
                      onClick={() => checkVpsMut.mutate()}
                    >
                      <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                      <span>{isRu ? 'Проверить ключ' : 'Check Auth'}</span>
                    </Button>
                    <Button
                      size="sm"
                      variant="destructive"
                      loading={deleteVpsTokenMut.isPending}
                      onClick={() => deleteVpsTokenMut.mutate()}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      <span>{isRu ? 'Удалить ключ' : 'Remove Key'}</span>
                    </Button>
                  </div>
                )}
              </div>

              <div className="flex flex-wrap items-end gap-2">
                <div className="min-w-[280px] flex-1 space-y-1.5">
                  <Label className="text-xs">
                    {vpspayConfigured
                      ? isRu
                        ? 'Заменить персональный API-токен (шифруется AES-256-GCM)'
                        : 'Replace Personal API Token (encrypted with AES-256-GCM)'
                      : isRu
                        ? 'Персональный API-токен из Telegram-бота VPSPay'
                        : 'Personal API Token from VPSPay Telegram Bot'}
                  </Label>
                  <Input
                    type="password"
                    autoComplete="off"
                    value={vpsTokenInput}
                    onChange={(e) => setVpsTokenInput(e.target.value)}
                    placeholder={isRu ? 'Вставьте токен и нажмите «Сохранить и проверить»' : 'Paste token and click Save & Verify'}
                    className="font-mono text-xs"
                  />
                </div>
                <Button
                  size="sm"
                  disabled={vpsTokenInput.trim().length < 16}
                  loading={saveVpsTokenMut.isPending}
                  onClick={() => saveVpsTokenMut.mutate()}
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  <span>{isRu ? 'Сохранить и проверить' : 'Save & Verify'}</span>
                </Button>
              </div>
            </CardContent>
          </Card>

          {vpspayConfigured && (
            <>
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border/80 bg-background/60 px-3 py-2 text-xs">
                <div className="flex flex-wrap items-center gap-4">
                  <span className="inline-flex items-center gap-1.5 font-mono">
                    <Wallet className="h-3.5 w-3.5 text-emerald-400" />
                    <span className="text-muted-foreground">{isRu ? 'Баланс аккаунта:' : 'Account Balance:'}</span>
                    <strong className="text-foreground">{vpsBalance.balanceText || '—'}</strong>
                  </span>
                  <span className="inline-flex items-center gap-1.5 font-mono">
                    <Server className="h-3.5 w-3.5 text-sky-400" />
                    <span className="text-muted-foreground">{isRu ? 'Серверов в боте:' : 'Bot Servers:'}</span>
                    <strong className="text-foreground">
                      {vpsBalance.serversCount ?? vpspayServersQuery.data?.servers?.length ?? '—'}
                    </strong>
                  </span>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    size="sm"
                    variant="outline"
                    loading={autoLinkVpsMut.isPending}
                    onClick={() => autoLinkVpsMut.mutate()}
                  >
                    <Sparkles className="h-3.5 w-3.5" />
                    <span>{isRu ? 'Автопривязать к нодам по IP' : 'Auto-link Nodes by IP'}</span>
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => {
                      qc.invalidateQueries({ queryKey: ['vpspay-account'] });
                      qc.invalidateQueries({ queryKey: ['vpspay-servers'] });
                    }}
                  >
                    <RefreshCw
                      className={cn(
                        'h-3.5 w-3.5',
                        (vpspayAccountQuery.isFetching || vpspayServersQuery.isFetching) && 'animate-spin',
                      )}
                    />
                    <span>{isRu ? 'Обновить' : 'Refresh'}</span>
                  </Button>
                </div>
              </div>

              {vpspayServersQuery.isLoading ? (
                <Card className="p-3 space-y-2">
                  <Skeleton className="h-10 w-full" />
                  <Skeleton className="h-10 w-full" />
                </Card>
              ) : (vpspayServersQuery.data?.servers ?? []).length === 0 ? (
                <RackEmptyState
                  icon={Server}
                  title={isRu ? 'Серверы в VPSPay не найдены' : 'No servers returned by VPSPay API'}
                  description={
                    isRu
                      ? 'Проверьте права ключа или обновите список.'
                      : 'Check your token permissions or refresh the list.'
                  }
                />
              ) : (
                <Card>
                  <CardContent className="p-0">
                    <div className="overflow-x-auto">
                      <table className="data-table w-full text-xs">
                        <thead className="bg-muted/40">
                          <tr className="border-b text-left text-muted-foreground">
                            <th className="py-2 px-3">ID</th>
                            <th className="py-2 px-3">{isRu ? 'Сервер' : 'Server'}</th>
                            <th className="py-2 px-3">IP</th>
                            <th className="py-2 px-3">{isRu ? 'Статус' : 'Status'}</th>
                            <th className="py-2 px-3">{isRu ? 'Привязанная нода' : 'Linked Node'}</th>
                            <th className="py-2 px-3 text-right">{isRu ? 'Управление' : 'Actions'}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {(vpspayServersQuery.data?.servers ?? []).map((srv, idx) => {
                            const rec = srv as Record<string, unknown>;
                            const sid = srv._keeper?.serverId || String(rec.id ?? rec.server_id ?? idx);
                            const sname = String(rec.name ?? rec.display_name ?? rec.hostname ?? sid);
                            const ips = srv._keeper?.ips?.join(', ') || String(rec.ipv4 ?? rec.ip ?? '—');
                            const st = String(rec.power_status ?? rec.status ?? '—');
                            const linkedNodeId = srv._keeper?.linkedNodeId || '';
                            const suggestedNodeId = srv._keeper?.suggestedNodeId || '';
                            const suggestedNodeName = srv._keeper?.suggestedNodeName || '';

                            return (
                              <tr key={sid} className="border-b last:border-b-0 hover:bg-muted/20">
                                <td className="py-2 px-3 font-mono font-semibold">{sid}</td>
                                <td className="py-2 px-3">{sname}</td>
                                <td className="py-2 px-3 font-mono">{ips}</td>
                                <td className="py-2 px-3">
                                  <Badge variant="outline" className="font-mono text-[10px]">
                                    {st}
                                  </Badge>
                                </td>
                                <td className="py-2 px-3 min-w-[200px]">
                                  <div className="flex items-center gap-1.5">
                                    <Select
                                      value={linkedNodeId || '__none__'}
                                      onValueChange={(val) => {
                                        if (val === '__none__') {
                                          if (linkedNodeId) {
                                            linkVpsNodeMut.mutate({ nodeId: linkedNodeId, serverId: null });
                                          }
                                        } else {
                                          linkVpsNodeMut.mutate({
                                            nodeId: val,
                                            serverId: sid,
                                            previousNodeId: linkedNodeId || null,
                                          });
                                        }
                                      }}
                                    >
                                      <SelectTrigger className="h-7 text-xs">
                                        <SelectValue />
                                      </SelectTrigger>
                                      <SelectContent>
                                        <SelectItem value="__none__">
                                          {isRu ? '— Не привязана —' : '— Unlinked —'}
                                        </SelectItem>
                                        {nodes.map((n) => (
                                          <SelectItem key={n.id} value={n.id}>
                                            {n.name} ({n.host})
                                          </SelectItem>
                                        ))}
                                      </SelectContent>
                                    </Select>
                                    {!linkedNodeId && suggestedNodeId && (
                                      <Button
                                        size="sm"
                                        variant="ghost"
                                        className="h-7 px-2 text-[11px] text-emerald-400"
                                        onClick={() =>
                                          linkVpsNodeMut.mutate({ nodeId: suggestedNodeId, serverId: sid })
                                        }
                                        title={isRu ? `Привязать к ${suggestedNodeName}` : `Link to ${suggestedNodeName}`}
                                      >
                                        <Link2 className="h-3 w-3" />
                                      </Button>
                                    )}
                                  </div>
                                </td>
                                <td className="py-2 px-3 text-right">
                                  <div className="inline-flex items-center gap-1">
                                    <Button
                                      size="icon"
                                      variant="outline"
                                      className="h-7 w-7 text-emerald-500"
                                      title="Start"
                                      onClick={() => quickPowerVpsMut.mutate({ serverId: sid, action: 'start' })}
                                    >
                                      <Play className="h-3 w-3" />
                                    </Button>
                                    <Button
                                      size="icon"
                                      variant="outline"
                                      className="h-7 w-7 text-amber-500"
                                      title="Restart"
                                      onClick={() => quickPowerVpsMut.mutate({ serverId: sid, action: 'restart' })}
                                    >
                                      <RotateCcw className="h-3 w-3" />
                                    </Button>
                                    <Button
                                      size="icon"
                                      variant="outline"
                                      className="h-7 w-7 text-red-500"
                                      title="Stop"
                                      onClick={() => quickPowerVpsMut.mutate({ serverId: sid, action: 'stop' })}
                                    >
                                      <Square className="h-3 w-3" />
                                    </Button>
                                    <Button
                                      size="sm"
                                      variant="secondary"
                                      className="h-7 px-2 text-xs"
                                      onClick={() => setManagedVpsServerId(sid)}
                                    >
                                      {isRu ? 'Управление' : 'Manage'}
                                    </Button>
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
            </>
          )}
        </TabsContent>
      </Tabs>

      {/* VPSPay Manage Drawer */}
      <Sheet open={Boolean(managedVpsServerId)} onOpenChange={(o) => !o && setManagedVpsServerId(null)}>
        <SheetContent size="2xl">
          <SheetHeader>
            <SheetTitle className="flex items-center gap-2">
              <Power className="h-4 w-4 text-primary" />
              <span>VPSPay · {managedVpsServerId}</span>
            </SheetTitle>
            <SheetDescription>
              {isRu
                ? 'Питание, трафик, продление, SSH-доступ и обслуживание VPS.'
                : 'Hypervisor power, traffic quota, renewal, SSH credentials, and OS lifecycle.'}
            </SheetDescription>
          </SheetHeader>
          <SheetBody>
            {managedVpsServerId && (
              <VpsPayServerPanel serverId={managedVpsServerId} isRu={isRu} />
            )}
          </SheetBody>
        </SheetContent>
      </Sheet>

      {/* Provider Modal */}
      <Dialog open={providerModalOpen} onOpenChange={setProviderModalOpen}>
        <DialogContent size="md">
          <DialogHeader>
            <DialogTitle>
              {editingProvider
                ? isRu
                  ? 'Редактировать провайдера'
                  : 'Edit Provider'
                : isRu
                  ? 'Добавить хостинг-провайдера'
                  : 'Add Hosting Provider'}
            </DialogTitle>
          </DialogHeader>
          <div className="space-y-3">
            <div className="space-y-1.5">
              <Label>{isRu ? 'Название провайдера' : 'Provider Name'}</Label>
              <Input
                value={provName}
                onChange={(e) => setProvName(e.target.value)}
                placeholder="Hetzner / OVH / Vultr"
              />
            </div>
            <div className="space-y-1.5">
              <Label>Website URL</Label>
              <Input
                value={provWebsite}
                onChange={(e) => setProvWebsite(e.target.value)}
                placeholder="https://hetzner.com"
              />
            </div>
            <div className="space-y-1.5">
              <Label>{isRu ? 'Панель управления / Поддержка' : 'Support / Billing Portal URL'}</Label>
              <Input
                value={provSupportUrl}
                onChange={(e) => setProvSupportUrl(e.target.value)}
                placeholder="https://console.hetzner.cloud"
              />
            </div>
            <div className="space-y-1.5">
              <Label>{isRu ? 'Заметки' : 'Notes'}</Label>
              <Input value={provNotes} onChange={(e) => setProvNotes(e.target.value)} />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setProviderModalOpen(false)}>
              {isRu ? 'Отмена' : 'Cancel'}
            </Button>
            <Button
              onClick={() => saveProviderMut.mutate()}
              loading={saveProviderMut.isPending}
              disabled={!provName.trim()}
            >
              {isRu ? 'Сохранить' : 'Save Provider'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Server Billing Modal */}
      <Dialog open={billingModalOpen} onOpenChange={setBillingModalOpen}>
        <DialogContent size="lg">
          <DialogHeader>
            <DialogTitle>
              {editingBilling
                ? isRu
                  ? 'Редактировать запись оплаты'
                  : 'Edit Server Billing'
                : isRu
                  ? 'Добавить оплату сервера'
                  : 'Add Server Billing Record'}
            </DialogTitle>
          </DialogHeader>
          <div className="space-y-3">
            <div className="grid gap-2 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label>{isRu ? 'Нода' : 'Node'}</Label>
                {nodes.length > 0 ? (
                  <Select value={billNodeId} onValueChange={setBillNodeId}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {nodes.map((n) => (
                        <SelectItem key={n.id} value={n.id}>
                          {n.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                ) : (
                  <Input
                    value={billNodeId}
                    onChange={(e) => setBillNodeId(e.target.value)}
                    placeholder="Node ID"
                  />
                )}
              </div>

              <div className="space-y-1.5">
                <Label>{isRu ? 'Провайдер' : 'Provider'}</Label>
                {providers.length > 0 ? (
                  <Select value={billProviderId} onValueChange={setBillProviderId}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {providers.map((p) => (
                        <SelectItem key={p.id} value={p.id}>
                          {p.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                ) : (
                  <Input
                    value={billProviderId}
                    onChange={(e) => setBillProviderId(e.target.value)}
                    placeholder="Provider ID"
                  />
                )}
              </div>

              <div className="space-y-1.5">
                <Label>{isRu ? 'Сумма' : 'Amount'}</Label>
                <Input
                  type="number"
                  min={0}
                  step="0.01"
                  value={billAmount}
                  onChange={(e) => setBillAmount(e.target.value)}
                />
              </div>

              <div className="space-y-1.5">
                <Label>{isRu ? 'Валюта' : 'Currency'}</Label>
                <Select value={billCurrency} onValueChange={setBillCurrency}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {CURRENCIES.map((c) => (
                      <SelectItem key={c} value={c}>
                        {c}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-1.5">
                <Label>{isRu ? 'Цикл оплаты' : 'Billing Cycle'}</Label>
                <Select
                  value={billCycle}
                  onValueChange={(v) => setBillCycle(v as InfraNodeBilling['billingCycle'])}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {BILLING_CYCLES.map((c) => (
                      <SelectItem key={c} value={c}>
                        {c}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-1.5">
                <Label>{isRu ? 'Следующая дата оплаты' : 'Next Due Date'}</Label>
                <Input
                  type="date"
                  value={billNextDue}
                  onChange={(e) => setBillNextDue(e.target.value)}
                />
              </div>
            </div>

            <div className="flex items-center justify-between rounded-lg border px-3 py-2">
              <Label>{isRu ? 'Автопродление включено' : 'Auto-Renew Enabled'}</Label>
              <Switch checked={billAutoRenew} onCheckedChange={setBillAutoRenew} />
            </div>

            <div className="space-y-1.5">
              <Label>{isRu ? 'Заметки' : 'Notes'}</Label>
              <Input value={billNotes} onChange={(e) => setBillNotes(e.target.value)} />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setBillingModalOpen(false)}>
              {isRu ? 'Отмена' : 'Cancel'}
            </Button>
            <Button
              onClick={() => saveBillingMut.mutate()}
              loading={saveBillingMut.isPending}
              disabled={!billNodeId || !billProviderId}
            >
              {isRu ? 'Сохранить запись' : 'Save Billing Record'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
