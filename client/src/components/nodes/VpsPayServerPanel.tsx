import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  Check,
  Copy,
  Cpu,
  Edit,
  Eye,
  EyeOff,
  Globe,
  HardDrive,
  KeyRound,
  Link2,
  Play,
  Power,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Sparkles,
  Square,
  Unlink,
  Wallet,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { ConfirmDialog } from '@/components/ui/ConfirmDialog';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Skeleton } from '@/components/ui/skeleton';
import { Switch } from '@/components/ui/switch';
import { MeterBar } from '@/components/nodes/NodeTelemetryPrimitives';
import { useCopyFeedback } from '@/hooks/use-copy-feedback';
import { toast } from '@/hooks/use-toast';
import { getApiErrorMessage, vpspayApi } from '@/lib/api';
import { cn, formatBytes, formatDateTime, generateNodeSecret } from '@/lib/core-utils';
import { useUiStore } from '@/lib/store';
import type { NodeItem, VpsPayConnectionResponse, VpsPayServerItem } from '@/types';

interface VpsPayServerPanelProps {
  node?: NodeItem | null;
  serverId?: string | null;
  isRu: boolean;
  onLinked?: (serverId: string | null) => void;
}

type Rec = Record<string, unknown>;

function asRec(val: unknown): Rec {
  return val && typeof val === 'object' && !Array.isArray(val) ? (val as Rec) : {};
}

function unwrapData(val: unknown): Rec {
  const root = asRec(val);
  const nested = asRec(root.data ?? root.server ?? root.status ?? root.traffic ?? root.account);
  return Object.keys(nested).length > 0 ? { ...root, ...nested } : root;
}

function pickStr(obj: Rec, ...keys: string[]): string | null {
  for (const k of keys) {
    const v = obj[k];
    if (typeof v === 'string' && v.trim()) return v.trim();
    if (typeof v === 'number' && Number.isFinite(v)) return String(v);
  }
  return null;
}

function pickNum(obj: Rec, ...keys: string[]): number | null {
  for (const k of keys) {
    const v = obj[k];
    if (typeof v === 'number' && Number.isFinite(v)) return v;
    if (typeof v === 'string' && v.trim()) {
      const n = Number(v);
      if (Number.isFinite(n)) return n;
    }
  }
  return null;
}

function pickBool(obj: Rec, ...keys: string[]): boolean | null {
  for (const k of keys) {
    const v = obj[k];
    if (typeof v === 'boolean') return v;
    if (typeof v === 'number') return v !== 0;
    if (typeof v === 'string') {
      const lower = v.trim().toLowerCase();
      if (lower === 'true' || lower === '1' || lower === 'yes' || lower === 'enabled') return true;
      if (lower === 'false' || lower === '0' || lower === 'no' || lower === 'disabled') return false;
    }
  }
  return null;
}

function extractTrafficBytes(obj: Rec, keys: string[]): number | null {
  const direct = pickNum(obj, ...keys);
  if (direct != null) return direct;
  return null;
}

function normalizePowerBadge(raw: string | null): { label: string; variant: 'success' | 'warning' | 'destructive' | 'secondary' } {
  const s = (raw || 'unknown').toLowerCase();
  if (['running', 'active', 'online', 'on', 'started', 'up'].some((w) => s.includes(w))) {
    return { label: raw || 'RUNNING', variant: 'success' };
  }
  if (['stopped', 'off', 'shutoff', 'halted', 'down'].some((w) => s.includes(w))) {
    return { label: raw || 'STOPPED', variant: 'destructive' };
  }
  if (['starting', 'stopping', 'restarting', 'reboot', 'pending', 'installing'].some((w) => s.includes(w))) {
    return { label: raw || 'TRANSITION', variant: 'warning' };
  }
  return { label: raw || '—', variant: 'secondary' };
}

function extractOsTemplates(raw: unknown): Array<{ id: number; name: string }> {
  const root = asRec(raw);
  const candidates = [root.templates, root.os, root.items, root.list, asRec(root.data).templates, asRec(root.data).os, root.data, raw];
  for (const c of candidates) {
    if (!Array.isArray(c)) continue;
    const mapped = c
      .map((item) => {
        const o = asRec(item);
        const id = pickNum(o, 'id', 'os_id', 'osId', 'template_id');
        const name = pickStr(o, 'name', 'title', 'label', 'os_name', 'osName');
        if (id != null && name) return { id, name };
        return null;
      })
      .filter((x): x is { id: number; name: string } => Boolean(x));
    if (mapped.length > 0) return mapped;
  }
  return [];
}

export function extractBalanceSummary(raw: unknown): { balanceText: string | null; serversCount: number | null } {
  const rec = unwrapData(raw);
  const amount = pickNum(rec, 'balance', 'amount', 'funds', 'credit');
  const currency = pickStr(rec, 'currency', 'currency_code', 'unit') || 'RUB';
  const count = pickNum(rec, 'servers_count', 'serversCount', 'total_servers', 'active_servers', 'count');
  return {
    balanceText: amount != null ? `${amount.toFixed(2)} ${currency}` : null,
    serversCount: count,
  };
}

export function VpsPayServerPanel({
  node,
  serverId: explicitServerId,
  isRu,
  onLinked,
}: VpsPayServerPanelProps) {
  const qc = useQueryClient();
  const timezone = useUiStore((s) => s.timezone);
  const language = useUiStore((s) => s.language);

  const activeServerId = (explicitServerId ?? node?.vpspayServerId ?? '').trim() || null;

  const [selectedLinkId, setSelectedLinkId] = useState<string>('');
  const [confirmPower, setConfirmPower] = useState<'stop' | 'restart' | null>(null);
  const [renewMonths, setRenewMonths] = useState<'1' | '3' | '6' | '12'>('1');
  const [confirmRenewOpen, setConfirmRenewOpen] = useState(false);

  const [sshData, setSshData] = useState<VpsPayConnectionResponse | null>(null);
  const [showSshPassword, setShowSshPassword] = useState(false);
  const [copiedPw, copyPw] = useCopyFeedback(1400);
  const [copiedIp, copyIp] = useCopyFeedback(1400);

  const [newName, setNewName] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [showNewPassword, setShowNewPassword] = useState(false);

  const [selectedOs, setSelectedOs] = useState<string>('');
  const [reinstallDialogOpen, setReinstallDialogOpen] = useState(false);
  const [reinstallConfirmText, setReinstallConfirmText] = useState('');

  useEffect(() => {
    setSshData(null);
    setShowSshPassword(false);
    setSelectedOs('');
  }, [activeServerId]);

  const configQuery = useQuery({
    queryKey: ['vpspay-config'],
    queryFn: () => vpspayApi.getConfig(),
    staleTime: 30_000,
  });

  const configured = Boolean(configQuery.data?.configured);

  const serversListQuery = useQuery({
    queryKey: ['vpspay-servers'],
    queryFn: () => vpspayApi.listServers(),
    enabled: configured && Boolean(node) && !activeServerId,
  });

  const accountQuery = useQuery({
    queryKey: ['vpspay-account'],
    queryFn: () => vpspayApi.getAccount(),
    enabled: configured && Boolean(activeServerId),
    staleTime: 30_000,
  });

  const serverQuery = useQuery({
    queryKey: ['vpspay-server', activeServerId],
    queryFn: () => vpspayApi.getServer(activeServerId!),
    enabled: configured && Boolean(activeServerId),
  });

  const statusQuery = useQuery({
    queryKey: ['vpspay-status', activeServerId],
    queryFn: () => vpspayApi.getStatus(activeServerId!),
    enabled: configured && Boolean(activeServerId),
    refetchInterval: 20_000,
  });

  const trafficQuery = useQuery({
    queryKey: ['vpspay-traffic', activeServerId],
    queryFn: () => vpspayApi.getTraffic(activeServerId!),
    enabled: configured && Boolean(activeServerId),
    refetchInterval: 60_000,
  });

  const osQuery = useQuery({
    queryKey: ['vpspay-os', activeServerId],
    queryFn: () => vpspayApi.listOs(activeServerId!),
    enabled: configured && Boolean(activeServerId),
    staleTime: 300_000,
  });

  const refreshAll = () => {
    if (!activeServerId) return;
    qc.invalidateQueries({ queryKey: ['vpspay-server', activeServerId] });
    qc.invalidateQueries({ queryKey: ['vpspay-status', activeServerId] });
    qc.invalidateQueries({ queryKey: ['vpspay-traffic', activeServerId] });
    qc.invalidateQueries({ queryKey: ['vpspay-account'] });
    qc.invalidateQueries({ queryKey: ['vpspay-servers'] });
  };

  const linkMut = useMutation({
    mutationFn: (sid: string | null) => {
      if (!node) throw new Error('Node context missing');
      return vpspayApi.linkNode(node.id, sid);
    },
    onSuccess: (res) => {
      qc.invalidateQueries({ queryKey: ['nodes'] });
      if (node?.id) qc.invalidateQueries({ queryKey: ['node', node.id] });
      qc.invalidateQueries({ queryKey: ['vpspay-servers'] });
      onLinked?.(res.vpspayServerId ?? null);
      toast({
        title: res.vpspayServerId
          ? isRu
            ? 'Сервер VPSPay привязан'
            : 'VPSPay server linked'
          : isRu
            ? 'Привязка удалена'
            : 'VPSPay link removed',
        variant: 'success',
      });
    },
    onError: (err) =>
      toast({
        title: isRu ? 'Ошибка привязки' : 'Link failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const autoLinkMut = useMutation({
    mutationFn: () => vpspayApi.autoLink(),
    onSuccess: (res) => {
      qc.invalidateQueries({ queryKey: ['nodes'] });
      if (node?.id) qc.invalidateQueries({ queryKey: ['node', node.id] });
      qc.invalidateQueries({ queryKey: ['vpspay-servers'] });
      const matchedForNode = node ? res.matched.find((m) => m.nodeId === node.id) : undefined;
      if (matchedForNode) onLinked?.(matchedForNode.vpspayServerId);
      toast({
        title:
          res.count > 0
            ? isRu
              ? `Автопривязка выполнена: ${res.count}`
              : `Auto-linked ${res.count} server(s)`
            : isRu
              ? 'Совпадений по IP не найдено'
              : 'No IP matches found',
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

  const powerMut = useMutation({
    mutationFn: (action: 'start' | 'stop' | 'restart') => vpspayApi.power(activeServerId!, action),
    onSuccess: (_res, action) => {
      setConfirmPower(null);
      refreshAll();
      toast({
        title: isRu ? `Команда "${action}" отправлена` : `Power command "${action}" sent`,
        variant: 'success',
      });
    },
    onError: (err) =>
      toast({
        title: isRu ? 'Ошибка управления питанием' : 'Power action failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const sshMut = useMutation({
    mutationFn: () => vpspayApi.getConnection(activeServerId!),
    onSuccess: (data) => {
      setSshData(data);
      if (data.decryptError && !data.decryptedPassword) {
        toast({
          title: isRu ? 'Пароль не удалось расшифровать' : 'Could not decrypt password',
          description: data.decryptError,
          variant: 'destructive',
        });
      }
    },
    onError: (err) =>
      toast({
        title: isRu ? 'Не удалось получить данные доступа' : 'Failed to fetch SSH credentials',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const renewMut = useMutation({
    mutationFn: (months: 1 | 3 | 6 | 12) => vpspayApi.renew(activeServerId!, months),
    onSuccess: () => {
      setConfirmRenewOpen(false);
      refreshAll();
      toast({
        title: isRu ? 'Сервер успешно продлён' : 'Server renewed successfully',
        variant: 'success',
      });
    },
    onError: (err) =>
      toast({
        title: isRu ? 'Ошибка продления' : 'Renewal failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const autoRenewMut = useMutation({
    mutationFn: (enabled: boolean) => vpspayApi.setAutoRenew(activeServerId!, enabled),
    onSuccess: (_res, enabled) => {
      refreshAll();
      toast({
        title: enabled
          ? isRu
            ? 'Автопродление включено'
            : 'Auto-renew enabled'
          : isRu
            ? 'Автопродление выключено'
            : 'Auto-renew disabled',
        variant: 'success',
      });
    },
    onError: (err) =>
      toast({
        title: isRu ? 'Ошибка изменения автопродления' : 'Auto-renew update failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const renameMut = useMutation({
    mutationFn: (name: string) => vpspayApi.rename(activeServerId!, name),
    onSuccess: () => {
      setNewName('');
      refreshAll();
      toast({
        title: isRu ? 'Имя сервера изменено' : 'Server renamed',
        variant: 'success',
      });
    },
    onError: (err) =>
      toast({
        title: isRu ? 'Ошибка переименования' : 'Rename failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const passwordMut = useMutation({
    mutationFn: (password: string) => vpspayApi.changePassword(activeServerId!, password),
    onSuccess: () => {
      setNewPassword('');
      setSshData(null);
      toast({
        title: isRu ? 'Root-пароль обновлён' : 'Root password changed',
        variant: 'success',
      });
    },
    onError: (err) =>
      toast({
        title: isRu ? 'Ошибка смены пароля' : 'Password change failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const reinstallMut = useMutation({
    mutationFn: () =>
      vpspayApi.reinstall(activeServerId!, {
        os: Number(selectedOs),
        confirmServerId: reinstallConfirmText.trim(),
      }),
    onSuccess: () => {
      setReinstallDialogOpen(false);
      setReinstallConfirmText('');
      refreshAll();
      toast({
        title: isRu ? 'Переустановка ОС запущена' : 'OS reinstall initiated',
        variant: 'success',
      });
    },
    onError: (err) =>
      toast({
        title: isRu ? 'Ошибка переустановки ОС' : 'OS reinstall failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const srvObj = useMemo(() => unwrapData(serverQuery.data), [serverQuery.data]);
  const stObj = useMemo(() => unwrapData(statusQuery.data), [statusQuery.data]);
  const trObj = useMemo(() => unwrapData(trafficQuery.data), [trafficQuery.data]);
  const osTemplates = useMemo(() => extractOsTemplates(osQuery.data), [osQuery.data]);
  const accountSummary = useMemo(() => extractBalanceSummary(accountQuery.data), [accountQuery.data]);

  const srvName = pickStr(srvObj, 'name', 'display_name', 'hostname', 'label') || activeServerId || '—';
  const srvIp = pickStr(srvObj, 'ipv4', 'ip', 'ip_address', 'main_ip', 'primary_ip') || node?.host || '—';
  const srvLocation = pickStr(srvObj, 'location', 'region', 'country', 'datacenter', 'dc');
  const srvOsName = pickStr(srvObj, 'os_name', 'osName', 'os', 'template');
  const srvPlan = pickStr(srvObj, 'tariff', 'plan', 'product', 'tariff_name');
  const srvCpu = pickNum(srvObj, 'cpu', 'cores', 'vcpu');
  const srvRamMb = pickNum(srvObj, 'ram', 'memory_mb', 'ram_mb');
  const srvDiskGb = pickNum(srvObj, 'disk', 'ssd', 'disk_gb', 'storage_gb');

  const powerStateRaw =
    pickStr(stObj, 'power_status', 'powerStatus', 'power', 'state', 'status') ||
    pickStr(srvObj, 'power_status', 'powerStatus', 'status');
  const powerBadge = normalizePowerBadge(powerStateRaw);
  const rentalStatus = pickStr(stObj, 'rental_status', 'rentalStatus', 'billing_status', 'billingStatus') ||
    pickStr(srvObj, 'rental_status', 'rentalStatus');
  const isBlocked = pickBool(stObj, 'blocked', 'is_blocked', 'suspended') ?? false;
  const expiresAt =
    pickStr(stObj, 'expires_at', 'expiresAt', 'paid_until', 'paidUntil', 'next_due_date') ||
    pickStr(srvObj, 'expires_at', 'expiresAt', 'paid_until', 'paidUntil');
  const autoRenewEnabled =
    pickBool(stObj, 'auto_renew', 'autoRenew') ?? pickBool(srvObj, 'auto_renew', 'autoRenew') ?? false;

  const trafficUsed = extractTrafficBytes(trObj, ['used_bytes', 'usedBytes', 'traffic_used', 'used']);
  const trafficLimit = extractTrafficBytes(trObj, ['limit_bytes', 'limitBytes', 'quota_bytes', 'quotaBytes', 'traffic_limit', 'limit']);
  const trafficUsedGb = pickNum(trObj, 'used_gb', 'usedGb');
  const trafficLimitGb = pickNum(trObj, 'limit_gb', 'limitGb', 'quota_gb', 'quotaGb');
  const effectiveUsedBytes = trafficUsed ?? (trafficUsedGb != null ? trafficUsedGb * 1024 ** 3 : null);
  const effectiveLimitBytes = trafficLimit ?? (trafficLimitGb != null ? trafficLimitGb * 1024 ** 3 : null);
  const trafficPct =
    effectiveUsedBytes != null && effectiveLimitBytes != null && effectiveLimitBytes > 0
      ? Math.min(100, (effectiveUsedBytes / effectiveLimitBytes) * 100)
      : null;
  const limiterActive = pickBool(trObj, 'throttled', 'limited', 'is_limited', 'limiter_active') ?? false;
  const limiterState = pickStr(trObj, 'limiter_state', 'limiterState', 'state', 'speed_limit');

  if (configQuery.isLoading) {
    return (
      <div className="space-y-3">
        <Skeleton className="h-24 w-full" />
        <Skeleton className="h-32 w-full" />
      </div>
    );
  }

  if (!configured) {
    return (
      <Card>
        <CardContent className="flex flex-col items-start gap-3 p-4">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <KeyRound className="h-4 w-4 text-primary" />
            <span>{isRu ? 'VPSPay Personal API не настроен' : 'VPSPay Personal API is not configured'}</span>
          </div>
          <p className="text-xs text-muted-foreground">
            {isRu
              ? 'Добавьте персональный API-токен VPSPay в разделе «Инфраструктура и биллинг», чтобы управлять питанием, продлением, трафиком и доступом серверов из панели.'
              : 'Add your VPSPay Personal API token in Infrastructure Billing to control power, renewals, traffic quotas, and SSH credentials directly from the panel.'}
          </p>
          <Button size="sm" asChild>
            <Link to="/infra-billing?tab=vpspay">
              <KeyRound className="h-3.5 w-3.5" />
              <span>{isRu ? 'Настроить VPSPay API' : 'Configure VPSPay API'}</span>
            </Link>
          </Button>
        </CardContent>
      </Card>
    );
  }

  if (!activeServerId) {
    const servers: VpsPayServerItem[] = serversListQuery.data?.servers ?? [];
    const suggested = servers.find((s) => s._keeper?.suggestedNodeId === node?.id);

    return (
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="flex items-center gap-2 text-sm">
            <Link2 className="h-4 w-4 text-primary" />
            <span>{isRu ? 'Привязка сервера VPSPay' : 'Link VPSPay Server'}</span>
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-xs">
          <p className="text-muted-foreground">
            {isRu
              ? 'Эта нода ещё не связана с сервером VPSPay. Выберите сервер из списка ниже или выполните автопривязку по IP-адресу.'
              : 'This node is not linked to a VPSPay server yet. Select a server below or auto-link by IP address.'}
          </p>

          {suggested?._keeper?.serverId && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3 py-2">
              <span>
                {isRu ? 'Найдено совпадение по IP:' : 'Matching IP found:'}{' '}
                <strong className="font-mono">{suggested._keeper.serverId}</strong>
              </span>
              <Button
                size="sm"
                onClick={() => linkMut.mutate(suggested._keeper!.serverId)}
                loading={linkMut.isPending}
              >
                {isRu ? 'Привязать' : 'Link Now'}
              </Button>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2">
            <Select value={selectedLinkId} onValueChange={setSelectedLinkId}>
              <SelectTrigger className="min-w-[260px] flex-1">
                <SelectValue
                  placeholder={
                    serversListQuery.isLoading
                      ? isRu
                        ? 'Загрузка серверов VPSPay...'
                        : 'Loading VPSPay servers...'
                      : isRu
                        ? 'Выберите сервер VPSPay'
                        : 'Select VPSPay server'
                  }
                />
              </SelectTrigger>
              <SelectContent>
                {servers.map((s, idx) => {
                  const sid = s._keeper?.serverId || pickStr(asRec(s), 'id', 'server_id') || `idx-${idx}`;
                  const label = pickStr(asRec(s), 'name', 'display_name', 'hostname') || sid;
                  const ips = s._keeper?.ips?.join(', ') || '';
                  return (
                    <SelectItem key={sid} value={sid}>
                      {sid} · {label} {ips ? `(${ips})` : ''}
                    </SelectItem>
                  );
                })}
              </SelectContent>
            </Select>

            <Button
              size="sm"
              disabled={!selectedLinkId}
              loading={linkMut.isPending}
              onClick={() => linkMut.mutate(selectedLinkId)}
            >
              <Link2 className="h-3.5 w-3.5" />
              <span>{isRu ? 'Привязать' : 'Link'}</span>
            </Button>

            <Button
              size="sm"
              variant="outline"
              loading={autoLinkMut.isPending}
              onClick={() => autoLinkMut.mutate()}
            >
              <Sparkles className="h-3.5 w-3.5" />
              <span>{isRu ? 'Автопривязка по IP' : 'Auto-link by IP'}</span>
            </Button>
          </div>
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="space-y-4">
      {/* Header & Power Control Card */}
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 pb-3">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <Power className="h-4 w-4 text-primary" />
              <CardTitle className="text-sm font-semibold">{srvName}</CardTitle>
              <Badge variant="outline" className="font-mono text-[11px]">
                {activeServerId}
              </Badge>
              <Badge variant={powerBadge.variant} className="font-mono text-[11px] uppercase">
                {powerBadge.label}
              </Badge>
              {isBlocked && (
                <Badge variant="destructive" className="text-[11px]">
                  {isRu ? 'Заблокирован' : 'Blocked'}
                </Badge>
              )}
              {rentalStatus && (
                <Badge variant="secondary" className="font-mono text-[11px]">
                  {rentalStatus}
                </Badge>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
              <span className="inline-flex items-center gap-1 font-mono">
                <Globe className="h-3 w-3" /> {srvIp}
              </span>
              {srvLocation && <span>· {srvLocation}</span>}
              {srvOsName && <span>· {srvOsName}</span>}
              {srvPlan && <span>· {srvPlan}</span>}
              {(srvCpu || srvRamMb || srvDiskGb) && (
                <span className="font-mono">
                  · {[srvCpu && `${srvCpu} vCPU`, srvRamMb && `${srvRamMb} MB`, srvDiskGb && `${srvDiskGb} GB`].filter(Boolean).join(' / ')}
                </span>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <Button
              size="sm"
              variant="outline"
              onClick={refreshAll}
              disabled={statusQuery.isFetching || serverQuery.isFetching}
            >
              <RefreshCw
                className={cn(
                  'h-3.5 w-3.5',
                  (statusQuery.isFetching || serverQuery.isFetching) && 'animate-spin',
                )}
              />
              <span>{isRu ? 'Обновить' : 'Refresh'}</span>
            </Button>
            {node && (
              <Button
                size="sm"
                variant="ghost"
                loading={linkMut.isPending}
                onClick={() => linkMut.mutate(null)}
                title={isRu ? 'Отвязать от ноды' : 'Unlink from node'}
              >
                <Unlink className="h-3.5 w-3.5" />
                <span>{isRu ? 'Отвязать' : 'Unlink'}</span>
              </Button>
            )}
          </div>
        </CardHeader>

        <CardContent className="space-y-3 border-t border-border/60 pt-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs text-muted-foreground">
              {isRu
                ? 'Аппаратное управление ВМ (работает даже при офлайн-агенте)'
                : 'Hypervisor power control (works even when agent is OFFLINE)'}
            </span>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                variant="outline"
                className="border-emerald-500/40 text-emerald-500 hover:bg-emerald-500/10"
                loading={powerMut.isPending && powerMut.variables === 'start'}
                disabled={powerMut.isPending}
                onClick={() => powerMut.mutate('start')}
              >
                <Play className="h-3.5 w-3.5" />
                <span>Start</span>
              </Button>
              <Button
                size="sm"
                variant="outline"
                className="border-amber-500/40 text-amber-500 hover:bg-amber-500/10"
                loading={powerMut.isPending && powerMut.variables === 'restart'}
                disabled={powerMut.isPending}
                onClick={() => setConfirmPower('restart')}
              >
                <RotateCcw className="h-3.5 w-3.5" />
                <span>Restart</span>
              </Button>
              <Button
                size="sm"
                variant="destructive"
                loading={powerMut.isPending && powerMut.variables === 'stop'}
                disabled={powerMut.isPending}
                onClick={() => setConfirmPower('stop')}
              >
                <Square className="h-3.5 w-3.5" />
                <span>Stop</span>
              </Button>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Traffic Quota + Billing & Renewal */}
      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="flex items-center justify-between text-sm">
              <span className="flex items-center gap-2">
                <Activity className="h-4 w-4 text-cyan-400" />
                <span>{isRu ? 'Квота трафика VPS' : 'VPS Traffic Quota'}</span>
              </span>
              <Badge variant={limiterActive ? 'warning' : 'success'} className="text-[11px]">
                {limiterState || (limiterActive ? (isRu ? 'Лимит активен' : 'Throttled') : isRu ? 'Без ограничений' : 'OK')}
              </Badge>
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2.5 text-xs">
            {trafficQuery.isLoading ? (
              <Skeleton className="h-10 w-full" />
            ) : effectiveUsedBytes != null ? (
              <>
                <div className="flex items-center justify-between font-mono tabular-nums">
                  <span>{formatBytes(effectiveUsedBytes, { locale: language })}</span>
                  <span className="text-muted-foreground">
                    {effectiveLimitBytes != null && effectiveLimitBytes > 0
                      ? `/ ${formatBytes(effectiveLimitBytes, { locale: language })} (${trafficPct?.toFixed(1)}%)`
                      : isRu
                        ? '/ Безлимит'
                        : '/ Unlimited'}
                  </span>
                </div>
                {trafficPct != null && (
                  <MeterBar
                    value={trafficPct}
                    tone="cyan"
                    className="h-2"
                  />
                )}
              </>
            ) : (
              <p className="text-muted-foreground">
                {isRu ? 'Подробные счётчики трафика не возвращены API.' : 'No traffic counters reported by API.'}
              </p>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="flex items-center justify-between text-sm">
              <span className="flex items-center gap-2">
                <Wallet className="h-4 w-4 text-emerald-400" />
                <span>{isRu ? 'Аренда и продление' : 'Rental & Renewal'}</span>
              </span>
              {accountSummary.balanceText && (
                <Badge variant="outline" className="font-mono text-[11px]">
                  {isRu ? 'Баланс:' : 'Balance:'} {accountSummary.balanceText}
                </Badge>
              )}
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">{isRu ? 'Оплачено до:' : 'Expires at:'}</span>
              <span className="font-mono font-semibold">
                {expiresAt ? formatDateTime(expiresAt, language, timezone) : '—'}
              </span>
            </div>

            <div className="flex items-center justify-between rounded-md border border-border/70 px-3 py-1.5">
              <span>{isRu ? 'Автопродление с баланса' : 'Auto-renew from balance'}</span>
              <Switch
                checked={autoRenewEnabled}
                disabled={autoRenewMut.isPending}
                onCheckedChange={(checked) => autoRenewMut.mutate(checked)}
              />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Select value={renewMonths} onValueChange={(v) => setRenewMonths(v as '1' | '3' | '6' | '12')}>
                <SelectTrigger className="w-36 h-8 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="1">{isRu ? '1 месяц' : '1 month'}</SelectItem>
                  <SelectItem value="3">{isRu ? '3 месяца' : '3 months'}</SelectItem>
                  <SelectItem value="6">{isRu ? '6 месяцев' : '6 months'}</SelectItem>
                  <SelectItem value="12">{isRu ? '12 месяцев' : '12 months'}</SelectItem>
                </SelectContent>
              </Select>
              <Button
                size="sm"
                className="flex-1"
                onClick={() => setConfirmRenewOpen(true)}
                loading={renewMut.isPending}
              >
                {isRu ? 'Продлить с баланса' : 'Renew Server'}
              </Button>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* SSH Credentials Card */}
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 pb-2">
          <CardTitle className="flex items-center gap-2 text-sm">
            <KeyRound className="h-4 w-4 text-amber-400" />
            <span>{isRu ? 'Данные подключения SSH' : 'SSH Connection Credentials'}</span>
          </CardTitle>
          <Button
            size="sm"
            variant="outline"
            loading={sshMut.isPending}
            onClick={() => sshMut.mutate()}
          >
            <KeyRound className="h-3.5 w-3.5" />
            <span>{sshData ? (isRu ? 'Обновить' : 'Reload') : isRu ? 'Показать SSH-данные' : 'Reveal SSH Credentials'}</span>
          </Button>
        </CardHeader>
        <CardContent className="space-y-2 text-xs">
          {!sshData ? (
            <p className="text-muted-foreground">
              {isRu
                ? 'Зашифрованный пароль будет запрошен и расшифрован на сервере панели только по вашему явному нажатию.'
                : 'The encrypted root password is fetched and decrypted server-side only on explicit request.'}
            </p>
          ) : (
            <div className="grid gap-2 sm:grid-cols-2">
              <div className="flex items-center justify-between rounded-md border bg-muted/20 px-3 py-2">
                <div>
                  <div className="text-[10px] text-muted-foreground">IP</div>
                  <div className="font-mono font-semibold">
                    {pickStr(asRec(sshData), 'ipv4', 'ip', 'ip_address') || srvIp}
                  </div>
                </div>
                <Button
                  size="icon"
                  variant="ghost"
                  className="h-7 w-7"
                  onClick={() => copyIp(pickStr(asRec(sshData), 'ipv4', 'ip', 'ip_address') || srvIp)}
                >
                  {copiedIp ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                </Button>
              </div>
              <div className="flex items-center justify-between rounded-md border bg-muted/20 px-3 py-2">
                <div className="min-w-0 flex-1">
                  <div className="text-[10px] text-muted-foreground">
                    {pickStr(asRec(sshData), 'username', 'user') || 'root'}
                  </div>
                  <div className="truncate font-mono font-semibold">
                    {sshData.decryptedPassword
                      ? showSshPassword
                        ? sshData.decryptedPassword
                        : '••••••••••••••••'
                      : sshData.decryptError || '—'}
                  </div>
                </div>
                {sshData.decryptedPassword && (
                  <div className="flex items-center gap-1">
                    <Button
                      size="icon"
                      variant="ghost"
                      className="h-7 w-7"
                      onClick={() => setShowSshPassword((v) => !v)}
                    >
                      {showSshPassword ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                    </Button>
                    <Button
                      size="icon"
                      variant="ghost"
                      className="h-7 w-7"
                      onClick={() => copyPw(sshData.decryptedPassword!)}
                    >
                      {copiedPw ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                    </Button>
                  </div>
                )}
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Lifecycle Management Card */}
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center gap-2 text-sm">
            <HardDrive className="h-4 w-4 text-primary" />
            <span>{isRu ? 'Обслуживание сервера (Lifecycle)' : 'Server Lifecycle'}</span>
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-4 text-xs">
          <div className="grid gap-4 md:grid-cols-2">
            {/* Rename */}
            <div className="space-y-1.5">
              <Label className="text-xs">{isRu ? 'Отображаемое имя (1-16, A-Za-z0-9_-)' : 'Display Name (1-16, A-Za-z0-9_-)'}</Label>
              <div className="flex gap-2">
                <Input
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  maxLength={16}
                  placeholder="fi-node-01"
                  className="h-8 font-mono text-xs"
                />
                <Button
                  size="sm"
                  variant="outline"
                  disabled={!newName.trim()}
                  loading={renameMut.isPending}
                  onClick={() => renameMut.mutate(newName.trim())}
                >
                  <Edit className="h-3.5 w-3.5" />
                  <span>{isRu ? 'Переименовать' : 'Rename'}</span>
                </Button>
              </div>
            </div>

            {/* Root password */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <Label className="text-xs">{isRu ? 'Новый root-пароль (8-64 симв.)' : 'New Root Password (8-64 chars)'}</Label>
                <button
                  type="button"
                  className="text-[11px] text-primary hover:underline"
                  onClick={() => {
                    setNewPassword(generateNodeSecret(18));
                    setShowNewPassword(true);
                  }}
                >
                  {isRu ? 'Сгенерировать' : 'Generate'}
                </button>
              </div>
              <div className="flex gap-2">
                <div className="relative flex-1">
                  <Input
                    type={showNewPassword ? 'text' : 'password'}
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    placeholder="********"
                    className="h-8 pr-8 font-mono text-xs"
                  />
                  <button
                    type="button"
                    className="absolute right-2 top-2 text-muted-foreground hover:text-foreground"
                    onClick={() => setShowNewPassword((v) => !v)}
                  >
                    {showNewPassword ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                  </button>
                </div>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={newPassword.length < 8 || newPassword.length > 64}
                  loading={passwordMut.isPending}
                  onClick={() => passwordMut.mutate(newPassword)}
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  <span>{isRu ? 'Сменить' : 'Set'}</span>
                </Button>
              </div>
            </div>
          </div>

          {/* Reinstall OS */}
          <div className="rounded-lg border border-red-500/30 bg-red-500/5 p-3 space-y-2">
            <div className="flex items-center gap-2 font-semibold text-red-500">
              <ShieldAlert className="h-4 w-4" />
              <span>{isRu ? 'Переустановка ОС (уничтожит все данные на диске VPS!)' : 'Reinstall OS (wipes all data on VPS disk!)'}</span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Select value={selectedOs} onValueChange={setSelectedOs}>
                <SelectTrigger className="min-w-[240px] flex-1 h-8 text-xs">
                  <SelectValue
                    placeholder={
                      osQuery.isLoading
                        ? isRu
                          ? 'Загрузка шаблонов ОС...'
                          : 'Loading OS templates...'
                        : isRu
                          ? 'Выберите шаблон ОС'
                          : 'Select OS template'
                    }
                  />
                </SelectTrigger>
                <SelectContent>
                  {osTemplates.map((os) => (
                    <SelectItem key={os.id} value={String(os.id)}>
                      #{os.id} · {os.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Button
                size="sm"
                variant="destructive"
                disabled={!selectedOs}
                onClick={() => {
                  setReinstallConfirmText('');
                  setReinstallDialogOpen(true);
                }}
              >
                <Cpu className="h-3.5 w-3.5" />
                <span>{isRu ? 'Переустановить ОС' : 'Reinstall OS'}</span>
              </Button>
            </div>
          </div>

          {/* Raw debug inspector */}
          <details className="rounded-md border border-border/60 bg-muted/20 px-3 py-2">
            <summary className="cursor-pointer text-[11px] font-medium text-muted-foreground">
              {isRu ? 'Показать сырой ответ VPSPay API JSON' : 'Show raw VPSPay API JSON'}
            </summary>
            <pre className="mt-2 max-h-60 overflow-auto text-[11px] font-mono">
              {JSON.stringify(
                {
                  server: serverQuery.data ?? null,
                  status: statusQuery.data ?? null,
                  traffic: trafficQuery.data ?? null,
                },
                null,
                2,
              )}
            </pre>
          </details>
        </CardContent>
      </Card>

      {/* Power Confirm */}
      <ConfirmDialog
        open={Boolean(confirmPower)}
        onOpenChange={(o) => !o && setConfirmPower(null)}
        title={
          confirmPower === 'stop'
            ? isRu
              ? 'Остановить VPS?'
              : 'Stop VPS?'
            : isRu
              ? 'Перезагрузить VPS?'
              : 'Restart VPS?'
        }
        description={
          confirmPower === 'stop'
            ? isRu
              ? `Сервер ${activeServerId} будет выключен на уровне гипервизора — прокси на этой ноде перестанут работать до запуска.`
              : `Server ${activeServerId} will be powered off at the hypervisor level until started again.`
            : isRu
              ? `Сервер ${activeServerId} будет перезагружен (кратковременный разрыв соединений).`
              : `Server ${activeServerId} will be rebooted (brief connection drop).`
        }
        confirmLabel={confirmPower === 'stop' ? 'Stop' : 'Restart'}
        cancelLabel={isRu ? 'Отмена' : 'Cancel'}
        destructive={confirmPower === 'stop'}
        loading={powerMut.isPending}
        onConfirm={() => confirmPower && powerMut.mutate(confirmPower)}
      />

      {/* Renew Confirm */}
      <ConfirmDialog
        open={confirmRenewOpen}
        onOpenChange={setConfirmRenewOpen}
        title={isRu ? 'Подтвердить продление сервера?' : 'Confirm server renewal?'}
        description={
          isRu
            ? `С баланса VPSPay будет списана оплата за продление сервера ${activeServerId} на ${renewMonths} мес.`
            : `Your VPSPay account balance will be charged to renew server ${activeServerId} for ${renewMonths} month(s).`
        }
        confirmLabel={isRu ? 'Продлить' : 'Renew'}
        cancelLabel={isRu ? 'Отмена' : 'Cancel'}
        destructive={false}
        loading={renewMut.isPending}
        onConfirm={() => renewMut.mutate(Number(renewMonths) as 1 | 3 | 6 | 12)}
      />

      {/* Reinstall OS strict confirmation modal */}
      <Dialog open={reinstallDialogOpen} onOpenChange={setReinstallDialogOpen}>
        <DialogContent size="sm">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-red-500">
              <ShieldAlert className="h-4 w-4" />
              <span>{isRu ? 'Переустановка ОС' : 'Confirm OS Reinstall'}</span>
            </DialogTitle>
            <DialogDescription>
              {isRu
                ? `Внимание: все данные, ключи и агент на сервере ${activeServerId} будут полностью удалены! Для подтверждения введите точный ID сервера:`
                : `Warning: all files, keys, and the Keeper agent on ${activeServerId} will be wiped! Type the exact server ID to confirm:`}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2">
            <div className="rounded bg-muted px-2.5 py-1.5 font-mono text-xs">{activeServerId}</div>
            <Input
              value={reinstallConfirmText}
              onChange={(e) => setReinstallConfirmText(e.target.value)}
              placeholder={activeServerId}
              className="font-mono text-xs"
            />
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setReinstallDialogOpen(false)}>
              {isRu ? 'Отмена' : 'Cancel'}
            </Button>
            <Button
              variant="destructive"
              disabled={reinstallConfirmText.trim() !== activeServerId}
              loading={reinstallMut.isPending}
              onClick={() => reinstallMut.mutate()}
            >
              {isRu ? 'Переустановить' : 'Reinstall'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
