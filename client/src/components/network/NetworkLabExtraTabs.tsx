import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  CheckCircle2,
  Copy,
  Link2,
  Plus,
  Radar,
  RefreshCw,
  Route,
  ShieldAlert,
  Terminal,
  Trash2,
  Wifi,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { toast } from '@/hooks/use-toast';
import {
  getApiErrorMessage,
  probesApi,
  relaysApi,
  routingProfilesApi,
  slipstreamApi,
} from '@/lib/api';
import { useUiStore } from '@/lib/store';
import type { ExternalSquad, NodeItem } from '@/types';

export function RelaysTabSection({
  nodes,
  prefillEntryId,
  prefillExitId,
}: {
  nodes: NodeItem[];
  prefillEntryId?: string;
  prefillExitId?: string;
}) {
  const isRu = useUiStore((s) => s.language) === 'ru';
  const qc = useQueryClient();
  const { data: relays = [] } = useQuery({ queryKey: ['sni-relays'], queryFn: relaysApi.list });

  const [name, setName] = useState('hetzner-via-finland');
  const [entryNodeId, setEntryNodeId] = useState(prefillEntryId || '');
  const [exitNodeId, setExitNodeId] = useState(prefillExitId || '');
  const [entryPort, setEntryPort] = useState('443');
  const [exitHost, setExitHost] = useState('');
  const [exitPort, setExitPort] = useState('443');
  const [sni, setSni] = useState('sosislav.fenrir322.pro');
  const [mode, setMode] = useState<'agent' | 'haproxy'>('agent');
  const [autoHost, setAutoHost] = useState(true);

  const createMut = useMutation({
    mutationFn: () =>
      relaysApi.create({
        name: name.trim(),
        entryNodeId: entryNodeId || nodes[0]?.id,
        entryPort: Number(entryPort) || 443,
        exitNodeId: exitNodeId || undefined,
        exitHost: exitHost.trim() || undefined,
        exitPort: Number(exitPort) || 443,
        sni: sni.trim(),
        mode,
        autoHost,
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['sni-relays'] });
      qc.invalidateQueries({ queryKey: ['hosts'] });
      toast({ title: isRu ? 'SNI-релей создан' : 'SNI relay created' });
    },
    onError: (err) =>
      toast({ title: 'Error', description: getApiErrorMessage(err, 'Failed'), variant: 'destructive' }),
  });

  const probeMut = useMutation({
    mutationFn: (id: string) => relaysApi.probe(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['sni-relays'] });
      toast({ title: isRu ? 'Проверка релея завершена' : 'Relay probe complete' });
    },
  });

  const deleteMut = useMutation({
    mutationFn: (id: string) => relaysApi.delete(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['sni-relays'] });
      toast({ title: isRu ? 'Релей удалён' : 'Relay deleted' });
    },
  });

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="flex items-center gap-2 text-sm">
            <Link2 className="h-4 w-4 text-primary" />
            <span>
              {isRu
                ? 'Zero-Decrypt SNI-Passthrough Relay Builder'
                : 'Zero-Decrypt SNI-Passthrough Relay Builder'}
            </span>
          </CardTitle>
          <CardDescription>
            {isRu
              ? 'Проброс трафика по SNI через открытую Entry-ноду на заблокированную Exit-ноду без расшифровки TLS.'
              : 'Forward TLS ClientHello by SNI through an unblocked Entry node to a blocked Exit node without TLS termination.'}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-4">
            <div>
              <Label className="text-[11px]">{isRu ? 'Название' : 'Name'}</Label>
              <Input value={name} onChange={(e) => setName(e.target.value)} className="mt-1 h-8 text-xs" />
            </div>
            <div>
              <Label className="text-[11px]">{isRu ? 'Entry-нода (открыта)' : 'Entry Node'}</Label>
              <select
                value={entryNodeId || nodes[0]?.id || ''}
                onChange={(e) => setEntryNodeId(e.target.value)}
                className="mt-1 h-8 w-full rounded-md border border-input bg-background px-2 text-xs"
              >
                {nodes.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.name} ({n.host})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <Label className="text-[11px]">{isRu ? 'Exit-нода (опц.)' : 'Exit Node (opt)'}</Label>
              <select
                value={exitNodeId}
                onChange={(e) => setExitNodeId(e.target.value)}
                className="mt-1 h-8 w-full rounded-md border border-input bg-background px-2 text-xs"
              >
                <option value="">{isRu ? 'Произвольный IP ниже' : 'Custom IP below'}</option>
                {nodes.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.name} ({n.host})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <Label className="text-[11px]">SNI Domain</Label>
              <Input value={sni} onChange={(e) => setSni(e.target.value)} className="mt-1 h-8 font-mono text-xs" />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-5 items-end">
            <div>
              <Label className="text-[11px]">Entry Port</Label>
              <Input value={entryPort} onChange={(e) => setEntryPort(e.target.value)} className="mt-1 h-8 font-mono text-xs" />
            </div>
            <div>
              <Label className="text-[11px]">Exit Host / IP</Label>
              <Input
                value={exitHost}
                onChange={(e) => setExitHost(e.target.value)}
                placeholder="auto from Exit node"
                className="mt-1 h-8 font-mono text-xs"
              />
            </div>
            <div>
              <Label className="text-[11px]">Exit Port</Label>
              <Input value={exitPort} onChange={(e) => setExitPort(e.target.value)} className="mt-1 h-8 font-mono text-xs" />
            </div>
            <div>
              <Label className="text-[11px]">Engine</Label>
              <select
                value={mode}
                onChange={(e) => setMode(e.target.value as 'agent' | 'haproxy')}
                className="mt-1 h-8 w-full rounded-md border border-input bg-background px-2 text-xs"
              >
                <option value="agent">Agent Tokio SNI Router</option>
                <option value="haproxy">External HAProxy Snippet</option>
              </select>
            </div>
            <div className="flex items-center justify-between gap-2">
              <label className="flex items-center gap-1.5 text-xs">
                <input
                  type="checkbox"
                  checked={autoHost}
                  onChange={(e) => setAutoHost(e.target.checked)}
                />
                <span>Auto-Host</span>
              </label>
              <Button size="sm" onClick={() => createMut.mutate()} loading={createMut.isPending}>
                <Plus className="mr-1 h-3.5 w-3.5" />
                {isRu ? 'Создать' : 'Create'}
              </Button>
            </div>
          </div>
        </CardContent>
      </Card>

      <div className="space-y-2.5">
        {relays.map((r) => (
          <Card key={r.id}>
            <CardContent className="p-3.5 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-sm">{r.name}</span>
                  <Badge variant={r.status === 'ACTIVE' ? 'default' : 'destructive'} className="text-[10px]">
                    {r.status}
                  </Badge>
                  <Badge variant="outline" className="font-mono text-[10px]">
                    {r.mode}
                  </Badge>
                  {r.lastLatencyMs != null && (
                    <span className="font-mono text-xs text-muted-foreground">{r.lastLatencyMs} ms</span>
                  )}
                </div>
                <div className="flex items-center gap-1.5">
                  <Button size="sm" variant="outline" onClick={() => probeMut.mutate(r.id)} loading={probeMut.isPending}>
                    <Activity className="mr-1 h-3.5 w-3.5" /> Probe
                  </Button>
                  {r.haproxySnippet && (
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => {
                        navigator.clipboard.writeText(r.haproxySnippet!);
                        toast({ title: 'HAProxy snippet copied' });
                      }}
                    >
                      <Copy className="mr-1 h-3.5 w-3.5" /> HAProxy
                    </Button>
                  )}
                  <Button size="sm" variant="ghost" onClick={() => deleteMut.mutate(r.id)}>
                    <Trash2 className="h-3.5 w-3.5 text-destructive" />
                  </Button>
                </div>
              </div>
              <div className="font-mono text-xs text-muted-foreground">
                {r.entryNodeName} ({r.entryNodeHost}:{r.entryPort}) → SNI{' '}
                <span className="text-primary">{r.sni}</span> → {r.exitHost}:{r.exitPort}
              </div>
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  );
}

export function ProbesTabSection({ nodes }: { nodes: NodeItem[] }) {
  const isRu = useUiStore((s) => s.language) === 'ru';
  const qc = useQueryClient();

  const matrixQ = useQuery({ queryKey: ['probe-matrix'], queryFn: probesApi.matrix, refetchInterval: 30_000 });
  const rulesQ = useQuery({ queryKey: ['probe-failover-rules'], queryFn: probesApi.listFailoverRules });
  const tokenQ = useQuery({ queryKey: ['probe-token'], queryFn: probesApi.getToken });
  const relaysQ = useQuery({ queryKey: ['sni-relays'], queryFn: relaysApi.list });

  const [ruleName, setRuleName] = useState('hetzner-home-isp-failover');
  const [matchAsn, setMatchAsn] = useState('');
  const [matchIsp, setMatchIsp] = useState('');
  const [blockedNodeId, setBlockedNodeId] = useState('');
  const [fallbackRelayId, setFallbackRelayId] = useState('');
  const [fallbackTag, setFallbackTag] = useState('relay');

  const createRuleMut = useMutation({
    mutationFn: () =>
      probesApi.createFailoverRule({
        name: ruleName.trim(),
        matchAsn: matchAsn.trim() || undefined,
        matchIsp: matchIsp.trim() || undefined,
        blockedNodeId: blockedNodeId || nodes[0]?.id,
        fallbackRelayId: fallbackRelayId || undefined,
        fallbackHostTag: fallbackTag.trim() || 'relay',
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['probe-failover-rules'] });
      toast({ title: isRu ? 'Правило failover создано' : 'Failover rule created' });
    },
  });

  const toggleRuleMut = useMutation({
    mutationFn: (id: string) => probesApi.toggleFailoverRule(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['probe-failover-rules'] }),
  });

  const deleteRuleMut = useMutation({
    mutationFn: (id: string) => probesApi.deleteFailoverRule(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['probe-failover-rules'] }),
  });

  const rotateTokenMut = useMutation({
    mutationFn: probesApi.rotateToken,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['probe-token'] });
      toast({ title: isRu ? 'Токен обновлён' : 'Token rotated' });
    },
  });

  const ruCheckMut = useMutation({
    mutationFn: () => probesApi.ruCheck(),
    onSuccess: (res) => {
      qc.invalidateQueries({ queryKey: ['probe-matrix'] });
      qc.invalidateQueries({ queryKey: ['probe-node-health'] });
      toast({
        title: isRu ? 'RU-проверка завершена' : 'RU reachability check done',
        description: res.nodes.map((n) => `${n.nodeName}: ${n.okCount}/${n.totalCount}`).join(' · '),
      });
    },
    onError: (err) =>
      toast({
        title: isRu ? 'Ошибка RU-проверки' : 'RU check failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center justify-between text-sm">
            <span className="flex items-center gap-2">
              <Radar className="h-4 w-4 text-primary" />
              <span>Distributed sable-probe Mesh</span>
            </span>
            <div className="flex gap-2">
              <Button
                size="sm"
                variant="outline"
                disabled={ruCheckMut.isPending}
                onClick={() => ruCheckMut.mutate()}
              >
                <Activity className={`mr-1 h-3.5 w-3.5 text-sky-400 ${ruCheckMut.isPending ? 'animate-pulse' : ''}`} />
                {isRu ? 'RU Check All' : 'RU Check All'}
              </Button>
              <Button
                size="sm"
                variant="outline"
                onClick={() => {
                  if (tokenQ.data?.cliExample) {
                    navigator.clipboard.writeText(tokenQ.data.cliExample);
                    toast({ title: isRu ? 'Команда скопирована' : 'Command copied' });
                  }
                }}
              >
                <Copy className="mr-1 h-3.5 w-3.5" /> OpenWrt / Linux Probe CLI
              </Button>
              <Button size="sm" variant="ghost" onClick={() => rotateTokenMut.mutate()}>
                <RefreshCw className="h-3.5 w-3.5" />
              </Button>
            </div>
          </CardTitle>
          <CardDescription>
            {isRu
              ? 'Запускайте sable-probe на роутерах/домашних точках: при блокировке ASN панель автоматически включает failover на релей.'
              : 'Run sable-probe on OpenWrt routers or home probes to detect ISP/ASN DPI blocks and trigger automatic relay failover.'}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {tokenQ.data && (
            <pre className="rack-inset overflow-x-auto p-2.5 font-mono text-[11px] text-emerald-300">
              {tokenQ.data.cliExample}
            </pre>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">
            {isRu ? 'Матрица доступности ASN × Ноды' : 'ASN × Node Availability Matrix'}
          </CardTitle>
        </CardHeader>
        <CardContent className="p-0 overflow-x-auto">
          <table className="data-table w-full text-xs">
            <thead className="bg-muted/40">
              <tr className="border-b text-left text-muted-foreground">
                <th className="py-1.5 px-3">Source / ASN</th>
                <th className="py-1.5 px-3">Node / Target</th>
                <th className="py-1.5 px-3">Status</th>
                <th className="py-1.5 px-3">RTT</th>
                <th className="py-1.5 px-3">Last Seen</th>
              </tr>
            </thead>
            <tbody>
              {(matrixQ.data?.matrix ?? []).map((m, i) => (
                <tr key={i} className="border-b border-border/50">
                  <td className="py-1.5 px-3">
                    <div className="font-semibold">{m.probeSource}</div>
                    <div className="font-mono text-[10px] text-muted-foreground">
                      {[m.asn, m.isp].filter(Boolean).join(' · ') || m.sourceKey}
                    </div>
                  </td>
                  <td className="py-1.5 px-3 font-mono">{m.nodeName || m.targetHost}</td>
                  <td className="py-1.5 px-3">
                    <Badge variant={m.blocked ? 'destructive' : 'default'} className="text-[10px]">
                      {m.status}
                    </Badge>
                  </td>
                  <td className="py-1.5 px-3 font-mono">
                    {m.rttMs != null ? `${m.rttMs.toFixed(1)} ms` : '—'}
                  </td>
                  <td className="py-1.5 px-3 font-mono text-muted-foreground">
                    {new Date(m.lastSeenAt).toLocaleString()}
                  </td>
                </tr>
              ))}
              {(matrixQ.data?.matrix ?? []).length === 0 && (
                <tr>
                  <td colSpan={5} className="py-6 text-center text-muted-foreground">
                    {isRu ? 'Пока нет телеметрии от sable-probe' : 'No sable-probe reports ingested yet'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">
            {isRu ? 'Правила Autonomous DPI Failover' : 'Autonomous DPI Failover Rules'}
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-6 items-end">
            <div>
              <Label className="text-[11px]">Name</Label>
              <Input value={ruleName} onChange={(e) => setRuleName(e.target.value)} className="mt-1 h-8 text-xs" />
            </div>
            <div>
              <Label className="text-[11px]">ASN (opt)</Label>
              <Input value={matchAsn} onChange={(e) => setMatchAsn(e.target.value)} placeholder="AS12345" className="mt-1 h-8 text-xs" />
            </div>
            <div>
              <Label className="text-[11px]">ISP (opt)</Label>
              <Input value={matchIsp} onChange={(e) => setMatchIsp(e.target.value)} placeholder="Rostelecom" className="mt-1 h-8 text-xs" />
            </div>
            <div>
              <Label className="text-[11px]">Blocked Node</Label>
              <select
                value={blockedNodeId || nodes[0]?.id || ''}
                onChange={(e) => setBlockedNodeId(e.target.value)}
                className="mt-1 h-8 w-full rounded-md border border-input bg-background px-2 text-xs"
              >
                {nodes.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <Label className="text-[11px]">Fallback Relay / Tag</Label>
              <div className="mt-1 flex gap-1">
                <select
                  value={fallbackRelayId}
                  onChange={(e) => setFallbackRelayId(e.target.value)}
                  className="h-8 w-full rounded-md border border-input bg-background px-2 text-xs"
                >
                  <option value="">Any Relay</option>
                  {(relaysQ.data ?? []).map((r) => (
                    <option key={r.id} value={r.id}>
                      {r.name}
                    </option>
                  ))}
                </select>
                <Input value={fallbackTag} onChange={(e) => setFallbackTag(e.target.value)} className="h-8 w-20 text-xs" />
              </div>
            </div>
            <Button size="sm" onClick={() => createRuleMut.mutate()} loading={createRuleMut.isPending}>
              <Plus className="mr-1 h-3.5 w-3.5" /> Add
            </Button>
          </div>

          <div className="space-y-1.5">
            {(rulesQ.data ?? []).map((r) => (
              <div
                key={r.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded border border-border/60 bg-secondary/20 p-2.5 text-xs"
              >
                <div className="flex items-center gap-2">
                  {r.active ? (
                    <ShieldAlert className="h-4 w-4 text-amber-400" />
                  ) : (
                    <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                  )}
                  <span className="font-semibold">{r.name}</span>
                  <span className="font-mono text-[11px] text-muted-foreground">
                    {r.blockedNodeName} · tag:{r.fallbackHostTag || 'relay'}
                  </span>
                </div>
                <div className="flex items-center gap-1.5">
                  <Button size="sm" variant="outline" onClick={() => toggleRuleMut.mutate(r.id)}>
                    {r.active ? 'Active (Reset)' : 'Force Trigger'}
                  </Button>
                  <Button size="sm" variant="ghost" onClick={() => deleteRuleMut.mutate(r.id)}>
                    <Trash2 className="h-3.5 w-3.5 text-destructive" />
                  </Button>
                </div>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

export function SlipstreamTabSection({ nodes }: { nodes: NodeItem[] }) {
  const isRu = useUiStore((s) => s.language) === 'ru';
  const qc = useQueryClient();
  const listQ = useQuery({ queryKey: ['slipstream-tunnels'], queryFn: slipstreamApi.list });

  const [nodeId, setNodeId] = useState('');
  const [name, setName] = useState('dns-emergency-1');
  const [domain, setDomain] = useState('t.fenrir322.pro');
  const [listenPort] = useState('53');
  const [targetAddr, setTargetAddr] = useState('127.0.0.1:1080');
  const [resolvers, setResolvers] = useState('1.1.1.1, 8.8.8.8, 9.9.9.9');
  const [guideModal, setGuideModal] = useState<Awaited<ReturnType<typeof slipstreamApi.deployGuide>> | null>(null);

  const createMut = useMutation({
    mutationFn: () =>
      slipstreamApi.create({
        nodeId: nodeId || nodes[0]?.id,
        name: name.trim(),
        domain: domain.trim(),
        listenPort: Number(listenPort) || 53,
        targetAddr: targetAddr.trim(),
        resolvers: resolvers.split(',').map((s) => s.trim()).filter(Boolean),
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['slipstream-tunnels'] });
      toast({ title: 'Slipstream tunnel created' });
    },
  });

  const deleteMut = useMutation({
    mutationFn: (id: string) => slipstreamApi.delete(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['slipstream-tunnels'] }),
  });

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center gap-2 text-sm">
            <Terminal className="h-4 w-4 text-primary" />
            <span>Slipstream QUIC-over-DNS Fallback (White-List Bypass)</span>
          </CardTitle>
          <CardDescription>
            {isRu
              ? 'Multipath QUIC внутри DNS TXT-запросов (на 60% эффективнее DNSTT) — работает при жёстких белых списках.'
              : 'Multipath QUIC-over-DNS TXT tunneling with auto-generated TLS cert & NS glue instructions.'}
          </CardDescription>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-2.5 sm:grid-cols-6 items-end">
          <div>
            <Label className="text-[11px]">Node</Label>
            <select
              value={nodeId || nodes[0]?.id || ''}
              onChange={(e) => setNodeId(e.target.value)}
              className="mt-1 h-8 w-full rounded-md border border-input bg-background px-2 text-xs"
            >
              {nodes.map((n) => (
                <option key={n.id} value={n.id}>{n.name}</option>
              ))}
            </select>
          </div>
          <div>
            <Label className="text-[11px]">Name</Label>
            <Input value={name} onChange={(e) => setName(e.target.value)} className="mt-1 h-8 text-xs" />
          </div>
          <div>
            <Label className="text-[11px]">Delegated Domain</Label>
            <Input value={domain} onChange={(e) => setDomain(e.target.value)} className="mt-1 h-8 font-mono text-xs" />
          </div>
          <div>
            <Label className="text-[11px]">Target SOCKS/Xray</Label>
            <Input value={targetAddr} onChange={(e) => setTargetAddr(e.target.value)} className="mt-1 h-8 font-mono text-xs" />
          </div>
          <div>
            <Label className="text-[11px]">Resolvers (Multipath)</Label>
            <Input value={resolvers} onChange={(e) => setResolvers(e.target.value)} className="mt-1 h-8 font-mono text-xs" />
          </div>
          <Button size="sm" onClick={() => createMut.mutate()} loading={createMut.isPending}>
            <Plus className="mr-1 h-3.5 w-3.5" /> Create
          </Button>
        </CardContent>
      </Card>

      <div className="space-y-2">
        {(listQ.data ?? []).map((t) => (
          <Card key={t.id}>
            <CardContent className="flex flex-wrap items-center justify-between gap-2 p-3 text-xs">
              <div>
                <div className="font-semibold">{t.name} · <span className="font-mono text-primary">{t.domain}</span></div>
                <div className="font-mono text-[11px] text-muted-foreground">
                  {t.nodeName} :{t.listenPort} → {t.targetAddr} · resolvers: {t.resolvers.join(', ')}
                </div>
              </div>
              <div className="flex gap-1.5">
                <Button
                  size="sm"
                  variant="outline"
                  onClick={async () => {
                    const guide = await slipstreamApi.deployGuide(t.id);
                    setGuideModal(guide);
                  }}
                >
                  Deploy Guide
                </Button>
                <Button size="sm" variant="ghost" onClick={() => deleteMut.mutate(t.id)}>
                  <Trash2 className="h-3.5 w-3.5 text-destructive" />
                </Button>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>

      <Dialog open={Boolean(guideModal)} onOpenChange={(o) => !o && setGuideModal(null)}>
        <DialogContent size="2xl">
          <DialogHeader>
            <DialogTitle>Slipstream Deploy — {guideModal?.domain}</DialogTitle>
            <DialogDescription>DNS records, systemd server install, and multipath client command.</DialogDescription>
          </DialogHeader>
          {guideModal && (
            <div className="space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-2">
                {guideModal.dnsRecords.map((d, i) => (
                  <div key={i} className="sable-inset p-2 font-mono">
                    <Badge variant="outline" className="mr-1.5">{d.type}</Badge>
                    {d.name} → {d.value}
                  </div>
                ))}
              </div>
              <Label>Server Install Script</Label>
              <pre className="rack-inset max-h-48 overflow-auto p-2.5 font-mono text-[11px]">
                {guideModal.serverScript}
              </pre>
              <Label>Multipath Client Command</Label>
              <pre className="rack-inset overflow-auto p-2.5 font-mono text-[11px] text-emerald-300">
                {guideModal.clientCommand}
              </pre>
            </div>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}

export function RoutingProfilesTabSection({ squads }: { squads: ExternalSquad[] }) {
  const isRu = useUiStore((s) => s.language) === 'ru';
  const qc = useQueryClient();
  const listQ = useQuery({ queryKey: ['routing-profiles'], queryFn: routingProfilesApi.list });
  const presetsQ = useQuery({ queryKey: ['routing-profile-presets'], queryFn: routingProfilesApi.presets });

  const [name, setName] = useState('RU Smart + Wi-Fi Direct');
  const [directDomains, setDirectDomains] = useState('ru, su, gosuslugi.ru, sberbank.ru');
  const [proxyDomains, setProxyDomains] = useState('youtube.com, openai.com, chatgpt.com');
  const [blockDomains, setBlockDomains] = useState('doubleclick.net');
  const [wifiSsids, setWifiSsids] = useState('HomeWiFi_5G');
  const [proxyIcmp, setProxyIcmp] = useState(true);
  const [squadId, setSquadId] = useState('');
  const [compiled, setCompiled] = useState<{ singbox: string; xray: string; mihomo: string; happ: string } | null>(null);
  const [compileTab, setCompileTab] = useState<'singbox' | 'mihomo' | 'happ' | 'xray'>('singbox');

  const createMut = useMutation({
    mutationFn: () =>
      routingProfilesApi.create({
        name: name.trim(),
        directDomains: directDomains.split(',').map((s) => s.trim()).filter(Boolean),
        proxyDomains: proxyDomains.split(',').map((s) => s.trim()).filter(Boolean),
        blockDomains: blockDomains.split(',').map((s) => s.trim()).filter(Boolean),
        wifiSsidDirect: wifiSsids.split(',').map((s) => s.trim()).filter(Boolean),
        proxyIcmp,
        externalSquadId: squadId || undefined,
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['routing-profiles'] });
      toast({ title: isRu ? 'Профиль маршрутизации создан' : 'Routing profile saved' });
    },
  });

  const deleteMut = useMutation({
    mutationFn: (id: string) => routingProfilesApi.delete(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['routing-profiles'] }),
  });

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center gap-2 text-sm">
            <Route className="h-4 w-4 text-primary" />
            <span>Unified Client Routing Profiles (Sing-box 1.13 / Happ / Mihomo / Xray)</span>
          </CardTitle>
          <CardDescription>
            {isRu
              ? 'Компилирует единые правила (включая wifi_ssid и ICMP proxy для Sing-box 1.13+) и автоматически встраивает в подписки External Squad.'
              : 'Compiles unified split-routing presets (including wifi_ssid & ICMP proxy) and attaches them to External Squad Sing-box subscriptions.'}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap gap-1.5">
            {(presetsQ.data ?? []).map((p) => (
              <Button
                key={p.id}
                size="sm"
                variant="outline"
                onClick={() => {
                  setName(p.name);
                  setDirectDomains((p.directDomains ?? []).join(', '));
                  setProxyDomains((p.proxyDomains ?? []).join(', '));
                  setBlockDomains((p.blockDomains ?? []).join(', '));
                  setWifiSsids((p.wifiSsidDirect ?? []).join(', '));
                  setProxyIcmp(Boolean(p.proxyIcmp));
                }}
              >
                {p.name}
              </Button>
            ))}
          </div>

          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
            <div>
              <Label className="text-[11px]">Profile Name</Label>
              <Input value={name} onChange={(e) => setName(e.target.value)} className="mt-1 h-8 text-xs" />
            </div>
            <div>
              <Label className="text-[11px]">Direct Domains</Label>
              <Input value={directDomains} onChange={(e) => setDirectDomains(e.target.value)} className="mt-1 h-8 font-mono text-xs" />
            </div>
            <div>
              <Label className="text-[11px]">Proxy Domains</Label>
              <Input value={proxyDomains} onChange={(e) => setProxyDomains(e.target.value)} className="mt-1 h-8 font-mono text-xs" />
            </div>
            <div>
              <Label className="text-[11px]">Block Domains</Label>
              <Input value={blockDomains} onChange={(e) => setBlockDomains(e.target.value)} className="mt-1 h-8 font-mono text-xs" />
            </div>
            <div>
              <Label className="text-[11px] flex items-center gap-1">
                <Wifi className="h-3 w-3" /> Wi-Fi SSID Direct (Sing-box 1.13+)
              </Label>
              <Input value={wifiSsids} onChange={(e) => setWifiSsids(e.target.value)} className="mt-1 h-8 font-mono text-xs" />
            </div>
            <div className="flex items-end gap-2">
              <div className="flex-1">
                <Label className="text-[11px]">External Squad</Label>
                <select
                  value={squadId}
                  onChange={(e) => setSquadId(e.target.value)}
                  className="mt-1 h-8 w-full rounded-md border border-input bg-background px-2 text-xs"
                >
                  <option value="">Global (All)</option>
                  {squads.map((s) => (
                    <option key={s.id} value={s.id}>{s.name}</option>
                  ))}
                </select>
              </div>
              <label className="flex items-center gap-1 text-xs pb-1.5">
                <input type="checkbox" checked={proxyIcmp} onChange={(e) => setProxyIcmp(e.target.checked)} />
                <span>ICMP</span>
              </label>
              <Button size="sm" onClick={() => createMut.mutate()} loading={createMut.isPending}>
                <Plus className="mr-1 h-3.5 w-3.5" /> Save
              </Button>
            </div>
          </div>
        </CardContent>
      </Card>

      <div className="space-y-2">
        {(listQ.data ?? []).map((p) => (
          <Card key={p.id}>
            <CardContent className="flex flex-wrap items-center justify-between gap-2 p-3 text-xs">
              <div>
                <div className="flex items-center gap-2 font-semibold">
                  <span>{p.name}</span>
                  <Badge variant="outline">{p.externalSquadName || 'Global'}</Badge>
                  {p.wifiSsidDirect.length > 0 && (
                    <Badge variant="secondary">Wi-Fi: {p.wifiSsidDirect.join(', ')}</Badge>
                  )}
                </div>
                <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                  direct:{p.directDomains.length} · proxy:{p.proxyDomains.length} · block:{p.blockDomains.length}
                </div>
              </div>
              <div className="flex gap-1.5">
                <Button
                  size="sm"
                  variant="outline"
                  onClick={async () => setCompiled(await routingProfilesApi.compile(p.id))}
                >
                  Compile Preview
                </Button>
                <Button size="sm" variant="ghost" onClick={() => deleteMut.mutate(p.id)}>
                  <Trash2 className="h-3.5 w-3.5 text-destructive" />
                </Button>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>

      {compiled && (
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="flex items-center justify-between text-sm">
              <span>Compiled Multi-Client Config</span>
              <div className="flex gap-1">
                {(['singbox', 'mihomo', 'happ', 'xray'] as const).map((k) => (
                  <Button
                    key={k}
                    size="sm"
                    variant={compileTab === k ? 'default' : 'outline'}
                    onClick={() => setCompileTab(k)}
                  >
                    {k}
                  </Button>
                ))}
              </div>
            </CardTitle>
          </CardHeader>
          <CardContent>
            <pre className="rack-inset max-h-72 overflow-auto p-3 font-mono text-[11px]">
              {compiled[compileTab]}
            </pre>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
