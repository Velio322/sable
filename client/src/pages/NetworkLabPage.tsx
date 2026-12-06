import { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { QRCodeSVG } from 'qrcode.react';
import {
  ArrowRight,
  Check,
  CheckCircle2,
  Cloud,
  Copy,
  Download,
  GitBranch,
  Lock,
  Plus,
  QrCode,
  RefreshCw,
  Shield,
  Terminal,
  Trash2,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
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
import { PageHero, RackEmptyState } from '@/components/ui/PagePrimitives';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { toast } from '@/hooks/use-toast';
import { useCopyFeedback } from '@/hooks/use-copy-feedback';
import { awgApi, getApiErrorMessage, inboundsApi, networkApi, nodesApi } from '@/lib/api';
import { useUiStore } from '@/lib/store';
import type { AwgInterface, AwgPeer, CascadeLink, NodeAcmeCert } from '@/types';

const WARP_PRESET_DOMAINS = [
  'geosite:openai',
  'geosite:netflix',
  'geosite:google',
  'geosite:youtube',
  'geosite:instagram',
];

export function NetworkLabPage() {
  const qc = useQueryClient();
  const isRu = useUiStore((s) => s.language) === 'ru';
  const [tab, setTab] = useState<'cascades' | 'warp' | 'awg' | 'acme'>('cascades');
  const [copiedId, copyText] = useCopyFeedback();

  const { data: nodes = [] } = useQuery({
    queryKey: ['nodes'],
    queryFn: () => nodesApi.list(),
  });
  const { data: inbounds = [] } = useQuery({
    queryKey: ['inbounds'],
    queryFn: () => inboundsApi.list(),
  });
  const { data: cascades = [] } = useQuery({
    queryKey: ['network-cascades'],
    queryFn: () => networkApi.listCascades(),
  });
  const { data: awgInterfaces = [] } = useQuery({
    queryKey: ['awg-interfaces'],
    queryFn: () => awgApi.listInterfaces(),
  });
  const { data: acmeCerts = [] } = useQuery({
    queryKey: ['network-acme'],
    queryFn: () => networkApi.listAcme(),
  });

  // ── Cascade state ───────────────────────────────────────────────
  const [cascadeOpen, setCascadeOpen] = useState(false);
  const [casName, setCasName] = useState('');
  const [casBridgeNodeId, setCasBridgeNodeId] = useState('');
  const [casExitInboundId, setCasExitInboundId] = useState('');
  const [casBridgeTags, setCasBridgeTags] = useState('');
  const [casDomains, setCasDomains] = useState('');
  const [deleteCascadeTarget, setDeleteCascadeTarget] = useState<CascadeLink | null>(null);

  const compatibleExitInbounds = useMemo(
    () =>
      inbounds.filter(
        (ib) =>
          ib.enable &&
          ib.nodeId !== casBridgeNodeId &&
          ['VLESS', 'TROJAN', 'VMESS', 'SHADOWSOCKS'].includes(ib.protocol),
      ),
    [inbounds, casBridgeNodeId],
  );

  const createCascadeMut = useMutation({
    mutationFn: () =>
      networkApi.createCascade({
        name: casName.trim(),
        bridgeNodeId: casBridgeNodeId,
        exitInboundId: casExitInboundId,
        bridgeInboundTags: casBridgeTags
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        domains: casDomains
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['network-cascades'] });
      setCascadeOpen(false);
      setCasName('');
      setCasBridgeTags('');
      setCasDomains('');
      toast({
        title: isRu ? 'Каскад создан и отправлен на ноды' : 'Cascade created & synced to nodes',
        variant: 'success',
      });
    },
    onError: (err) =>
      toast({ title: isRu ? 'Ошибка' : 'Failed', description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const toggleCascadeMut = useMutation({
    mutationFn: (c: CascadeLink) => networkApi.updateCascade(c.id, { enabled: !c.enabled }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['network-cascades'] });
      toast({ title: isRu ? 'Каскад обновлён' : 'Cascade updated', variant: 'success' });
    },
    onError: (err) =>
      toast({ title: isRu ? 'Ошибка' : 'Failed', description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const deleteCascadeMut = useMutation({
    mutationFn: (id: string) => networkApi.deleteCascade(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['network-cascades'] });
      setDeleteCascadeTarget(null);
      toast({ title: isRu ? 'Каскад удалён' : 'Cascade deleted', variant: 'success' });
    },
    onError: (err) =>
      toast({ title: isRu ? 'Ошибка' : 'Failed', description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  // ── WARP state ──────────────────────────────────────────────────
  const [warpNodeId, setWarpNodeId] = useState('');
  useEffect(() => {
    if (!warpNodeId && nodes.length > 0) {
      setWarpNodeId(nodes[0].id);
    }
  }, [nodes, warpNodeId]);

  const { data: warpData } = useQuery({
    queryKey: ['network-warp', warpNodeId],
    queryFn: () => networkApi.getWarp(warpNodeId),
    enabled: Boolean(warpNodeId),
  });

  const [warpEnabled, setWarpEnabled] = useState(false);
  const [warpPrivKey, setWarpPrivKey] = useState('');
  const [warpPubPreview, setWarpPubPreview] = useState('');
  const [warpEndpoint, setWarpEndpoint] = useState('engage.cloudflareclient.com:2408');
  const [warpPeerPub, setWarpPeerPub] = useState('bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=');
  const [warpMtu, setWarpMtu] = useState('1280');
  const [warpDomains, setWarpDomains] = useState<string[]>(['geosite:openai']);
  const [warpDomainsInput, setWarpDomainsInput] = useState('geosite:openai');
  const [warpRouteAll, setWarpRouteAll] = useState(false);

  useEffect(() => {
    if (!warpData) return;
    setWarpEnabled(warpData.enabled);
    setWarpPrivKey('');
    setWarpPubPreview('');
    setWarpEndpoint(warpData.endpoint || 'engage.cloudflareclient.com:2408');
    setWarpPeerPub(warpData.peerPublicKey || 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=');
    setWarpMtu(String(warpData.mtu || 1280));
    setWarpDomains(warpData.domains ?? []);
    setWarpDomainsInput((warpData.domains ?? []).join(', '));
    setWarpRouteAll(warpData.routeAll);
  }, [warpData]);

  const genWarpKeysMut = useMutation({
    mutationFn: () => networkApi.warpGenerateKeys(),
    onSuccess: (res) => {
      setWarpPrivKey(res.privateKey);
      setWarpPubPreview(res.publicKey);
      toast({ title: isRu ? 'Ключи WireGuard сгенерированы' : 'WireGuard keys generated', variant: 'success' });
    },
  });

  const saveWarpMut = useMutation({
    mutationFn: () =>
      networkApi.saveWarp(warpNodeId, {
        enabled: warpEnabled,
        privateKey: warpPrivKey.trim() || undefined,
        peerPublicKey: warpPeerPub.trim() || undefined,
        endpoint: warpEndpoint.trim() || undefined,
        mtu: Number(warpMtu) || 1280,
        domains: warpDomainsInput
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        routeAll: warpRouteAll,
      }),
    onSuccess: (res) => {
      qc.invalidateQueries({ queryKey: ['network-warp', warpNodeId] });
      if (res.publicKey) setWarpPubPreview(res.publicKey);
      toast({
        title: isRu ? 'WARP сохранён и отправлен на ноду' : 'WARP config saved & pushed',
        variant: 'success',
      });
    },
    onError: (err) =>
      toast({ title: isRu ? 'Ошибка сохранения WARP' : 'Save failed', description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  // ── AmneziaWG 1.5 state ─────────────────────────────────────────
  const [selectedIfaceId, setSelectedIfaceId] = useState('');
  useEffect(() => {
    if (!selectedIfaceId && awgInterfaces.length > 0) {
      setSelectedIfaceId(awgInterfaces[0].id);
    }
  }, [awgInterfaces, selectedIfaceId]);

  const { data: awgPeers = [] } = useQuery({
    queryKey: ['awg-peers', selectedIfaceId],
    queryFn: () => awgApi.listPeers(selectedIfaceId),
    enabled: Boolean(selectedIfaceId),
  });

  const [awgModalOpen, setAwgModalOpen] = useState(false);
  const [awgNodeId, setAwgNodeId] = useState('');
  const [awgName, setAwgName] = useState('awg0');
  const [awgPort, setAwgPort] = useState('51820');
  const [awgSubnet, setAwgSubnet] = useState('10.66.66.0/24');
  const [awgEndpoint, setAwgEndpoint] = useState('');
  const [newPeerName, setNewPeerName] = useState('');
  const [serverConfModal, setServerConfModal] = useState<{ title: string; script: string; conf: string } | null>(null);
  const [peerQrModal, setPeerQrModal] = useState<{ filename: string; config: string; endpoint: string } | null>(null);
  const [deleteIfaceTarget, setDeleteIfaceTarget] = useState<AwgInterface | null>(null);

  const createIfaceMut = useMutation({
    mutationFn: () =>
      awgApi.createInterface({
        nodeId: awgNodeId || nodes[0]?.id,
        name: awgName.trim() || 'awg0',
        listenPort: Number(awgPort) || 51820,
        subnet: awgSubnet.trim() || '10.66.66.0/24',
        endpoint: awgEndpoint.trim() || undefined,
      }),
    onSuccess: (created) => {
      qc.invalidateQueries({ queryKey: ['awg-interfaces'] });
      setSelectedIfaceId(created.id);
      setAwgModalOpen(false);
      toast({ title: isRu ? 'Интерфейс AmneziaWG создан' : 'AmneziaWG interface created', variant: 'success' });
    },
    onError: (err) =>
      toast({ title: isRu ? 'Ошибка' : 'Failed', description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const deleteIfaceMut = useMutation({
    mutationFn: (id: string) => awgApi.deleteInterface(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['awg-interfaces'] });
      setSelectedIfaceId('');
      setDeleteIfaceTarget(null);
      toast({ title: isRu ? 'Интерфейс удалён' : 'Interface deleted', variant: 'success' });
    },
    onError: (err) =>
      toast({ title: isRu ? 'Ошибка' : 'Failed', description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const createPeerMut = useMutation({
    mutationFn: () => awgApi.createPeer(selectedIfaceId, { name: newPeerName.trim() }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['awg-peers', selectedIfaceId] });
      qc.invalidateQueries({ queryKey: ['awg-interfaces'] });
      setNewPeerName('');
      toast({ title: isRu ? 'Пир создан' : 'Peer created', variant: 'success' });
    },
    onError: (err) =>
      toast({ title: isRu ? 'Ошибка создания пира' : 'Failed', description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const deletePeerMut = useMutation({
    mutationFn: (peerId: string) => awgApi.deletePeer(peerId),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['awg-peers', selectedIfaceId] });
      qc.invalidateQueries({ queryKey: ['awg-interfaces'] });
      toast({ title: isRu ? 'Пир удалён' : 'Peer removed', variant: 'success' });
    },
  });

  // ── ACME state ──────────────────────────────────────────────────
  const [acmeNodeId, setAcmeNodeId] = useState('');
  useEffect(() => {
    if (!acmeNodeId && nodes.length > 0) setAcmeNodeId(nodes[0].id);
  }, [nodes, acmeNodeId]);
  const [acmeDomain, setAcmeDomain] = useState('');
  const [acmeEmail, setAcmeEmail] = useState('');
  const [acmeProvider, setAcmeProvider] = useState('letsencrypt');
  const [acmeChallenge, setAcmeChallenge] = useState('http-01');

  const createAcmeMut = useMutation({
    mutationFn: () =>
      networkApi.createAcme({
        nodeId: acmeNodeId,
        domain: acmeDomain.trim(),
        email: acmeEmail.trim(),
        provider: acmeProvider,
        challengeType: acmeChallenge,
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['network-acme'] });
      setAcmeDomain('');
      toast({ title: isRu ? 'Домен ACME добавлен' : 'ACME domain added', variant: 'success' });
    },
    onError: (err) =>
      toast({ title: isRu ? 'Ошибка ACME' : 'Failed', description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const verifyAcmeMut = useMutation({
    mutationFn: (id: string) => networkApi.verifyAcme(id),
    onSuccess: (res) => {
      qc.invalidateQueries({ queryKey: ['network-acme'] });
      toast({
        title: res.status === 'ACTIVE' ? (isRu ? 'TLS сертификат активен' : 'TLS certificate active') : (isRu ? 'Ошибка проверки TLS' : 'TLS verification failed'),
        description: res.lastError || undefined,
        variant: res.status === 'ACTIVE' ? 'success' : 'destructive',
      });
    },
  });

  const deleteAcmeMut = useMutation({
    mutationFn: (id: string) => networkApi.deleteAcme(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['network-acme'] });
      toast({ title: isRu ? 'Запись ACME удалена' : 'ACME entry deleted', variant: 'success' });
    },
  });

  const downloadText = (filename: string, text: string) => {
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      <PageHero
        title={isRu ? 'Сеть, каскады и туннели' : 'Network & Tunnels Lab'}
        subtitle={
          isRu
            ? 'Мост→Выход (Cascade), Cloudflare WARP outbound, AmneziaWG 1.5 с обфускацией и выпуск TLS-сертификатов ACME'
            : 'Bridge->Exit Cascade chaining, Cloudflare WARP outbound wizard, AmneziaWG 1.5 VPN tunnels, and ACME TLS automation.'
        }
        icon={<GitBranch className="h-4 w-4" />}
        badge={
          <Badge variant="outline" className="font-mono text-xs tabular-nums">
            {cascades.length} cascades · {awgInterfaces.length} AWG · {acmeCerts.length} ACME
          </Badge>
        }
      />

      <Tabs value={tab} onValueChange={(v) => setTab(v as typeof tab)}>
        <TabsList className="flex-wrap">
          <TabsTrigger value="cascades" className="gap-1.5">
            <GitBranch className="h-3.5 w-3.5" />
            <span>{isRu ? 'Каскад (Bridge → Exit)' : 'Cascade (Bridge → Exit)'}</span>
          </TabsTrigger>
          <TabsTrigger value="warp" className="gap-1.5">
            <Cloud className="h-3.5 w-3.5" />
            <span>WARP Wizard</span>
          </TabsTrigger>
          <TabsTrigger value="awg" className="gap-1.5">
            <Shield className="h-3.5 w-3.5" />
            <span>AmneziaWG 1.5</span>
          </TabsTrigger>
          <TabsTrigger value="acme" className="gap-1.5">
            <Lock className="h-3.5 w-3.5" />
            <span>Auto-ACME TLS</span>
          </TabsTrigger>
        </TabsList>

        {/* 1. CASCADE */}
        <TabsContent value="cascades" className="mt-4 space-y-4">
          <div className="flex justify-end">
            <Button
              size="sm"
              disabled={nodes.length < 2}
              onClick={() => {
                if (nodes.length > 0 && !casBridgeNodeId) setCasBridgeNodeId(nodes[0].id);
                setCascadeOpen(true);
              }}
            >
              <Plus className="h-4 w-4" />
              {isRu ? 'Создать каскадную связку' : 'New Cascade Chain'}
            </Button>
          </div>
          {cascades.length === 0 ? (
            <RackEmptyState
              icon={GitBranch}
              title={isRu ? 'Нет настроенных каскадов' : 'No Cascade chains configured'}
              description={
                isRu
                  ? 'Свяжите входную ноду (Bridge) с зарубежной выходной нодой (Exit) для маршрутизации трафика через два хопа.'
                  : 'Chain a Bridge ingress node to an Exit egress node over VLESS/Reality, Trojan, VMess, or Shadowsocks.'
              }
            />
          ) : (
            <div className="grid gap-3 md:grid-cols-2">
              {cascades.map((c) => (
                <Card key={c.id} className="sable-card">
                  <CardHeader className="pb-2">
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <CardTitle className="flex items-center gap-2 text-base">
                          <span>{c.name}</span>
                          <Badge variant={c.enabled ? 'success' : 'secondary'} className="text-[10px]">
                            {c.enabled ? (isRu ? 'Активен' : 'Enabled') : (isRu ? 'Выкл' : 'Disabled')}
                          </Badge>
                        </CardTitle>
                        <CardDescription className="mt-1 flex items-center gap-1.5 font-mono text-xs">
                          <span className="text-foreground font-semibold">{c.bridgeNodeName}</span>
                          <ArrowRight className="h-3 w-3 text-primary" />
                          <span className="text-emerald-400 font-semibold">{c.exitNodeName}</span>
                          <span>({c.exitInboundTag} · {c.exitProtocol}:{c.exitPort})</span>
                        </CardDescription>
                      </div>
                      <div className="flex items-center gap-1.5">
                        <Switch checked={c.enabled} onCheckedChange={() => toggleCascadeMut.mutate(c)} />
                        <Button
                          size="icon"
                          variant="ghost"
                          className="h-8 w-8 text-red-400"
                          onClick={() => setDeleteCascadeTarget(c)}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </div>
                  </CardHeader>
                  <CardContent className="flex flex-wrap gap-1.5 text-[11px]">
                    <Badge variant="outline" className="font-mono">outbound: {c.outboundTag}</Badge>
                    {c.bridgeInboundTags.length > 0 && (
                      <Badge variant="outline" className="font-mono">
                        in: {c.bridgeInboundTags.join(', ')}
                      </Badge>
                    )}
                    {c.domains.length > 0 && (
                      <Badge variant="outline" className="font-mono">
                        domains: {c.domains.join(', ')}
                      </Badge>
                    )}
                  </CardContent>
                </Card>
              ))}
            </div>
          )}
        </TabsContent>

        {/* 2. WARP WIZARD */}
        <TabsContent value="warp" className="mt-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <Cloud className="h-4 w-4 text-orange-400" />
                <span>{isRu ? 'Мастер Cloudflare WARP для Xray-ноды' : 'Cloudflare WARP Outbound Wizard'}</span>
              </CardTitle>
              <CardDescription>
                {isRu
                  ? 'Автоматически добавляет wireguard-outbound "warp" и правила маршрутизации выбранных доменов в xrayProfile ноды.'
                  : 'Injects a managed "warp" WireGuard outbound and domain routing rules into the node Xray profile.'}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label>{isRu ? 'Целевая нода' : 'Target Node'}</Label>
                  <Select value={warpNodeId} onValueChange={setWarpNodeId}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {nodes.map((n) => (
                        <SelectItem key={n.id} value={n.id}>
                          {n.name} ({n.host})
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="flex items-center justify-between rounded-lg border px-3 py-2">
                  <Label>{isRu ? 'Включить WARP на ноде' : 'Enable WARP Outbound'}</Label>
                  <Switch checked={warpEnabled} onCheckedChange={setWarpEnabled} />
                </div>
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between">
                    <Label>{isRu ? 'Приватный ключ (PrivateKey)' : 'WireGuard Private Key'}</Label>
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      className="h-6 text-xs"
                      onClick={() => genWarpKeysMut.mutate()}
                    >
                      <RefreshCw className="h-3 w-3" /> {isRu ? 'Сгенерировать' : 'Generate Keys'}
                    </Button>
                  </div>
                  <Input
                    value={warpPrivKey}
                    onChange={(e) => setWarpPrivKey(e.target.value)}
                    placeholder={
                      warpData?.hasPrivateKey
                        ? isRu
                          ? 'Сохранён (оставьте пустым чтобы не менять)'
                          : 'Stored on panel (leave blank to keep)'
                        : isRu
                          ? 'Оставьте пустым для автогенерации'
                          : 'Leave blank to auto-generate'
                    }
                  />
                  {warpPubPreview && (
                    <p className="font-mono text-[11px] text-emerald-400 break-all">
                      Public Key: {warpPubPreview}
                    </p>
                  )}
                </div>
                <div className="space-y-1.5">
                  <Label>WARP Endpoint</Label>
                  <Input value={warpEndpoint} onChange={(e) => setWarpEndpoint(e.target.value)} />
                </div>
                <div className="space-y-1.5">
                  <Label>Peer Public Key</Label>
                  <Input value={warpPeerPub} onChange={(e) => setWarpPeerPub(e.target.value)} />
                </div>
                <div className="space-y-1.5">
                  <Label>MTU</Label>
                  <Input type="number" value={warpMtu} onChange={(e) => setWarpMtu(e.target.value)} />
                </div>
              </div>

              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <Label>{isRu ? 'Домены / Geosite через WARP' : 'Domains routed via WARP'}</Label>
                  <label className="flex items-center gap-2 text-xs">
                    <Switch checked={warpRouteAll} onCheckedChange={setWarpRouteAll} />
                    <span>{isRu ? 'Весь трафик (0.0.0.0/0)' : 'Route ALL traffic'}</span>
                  </label>
                </div>
                <Input
                  value={warpDomainsInput}
                  onChange={(e) => setWarpDomainsInput(e.target.value)}
                  placeholder="geosite:openai, geosite:netflix"
                />
                <div className="flex flex-wrap gap-1.5">
                  {WARP_PRESET_DOMAINS.map((preset) => (
                    <Button
                      key={preset}
                      type="button"
                      size="sm"
                      variant="outline"
                      className="h-7 font-mono text-[11px]"
                      onClick={() => {
                        const list = warpDomainsInput
                          .split(',')
                          .map((s) => s.trim())
                          .filter(Boolean);
                        if (!list.includes(preset)) {
                          const next = [...list, preset];
                          setWarpDomains(next);
                          setWarpDomainsInput(next.join(', '));
                        }
                      }}
                    >
                      + {preset}
                    </Button>
                  ))}
                </div>
                {warpDomains.length > 0 && <span className="sr-only">{warpDomains.length}</span>}
              </div>

              <div className="flex justify-end">
                <Button
                  disabled={!warpNodeId}
                  loading={saveWarpMut.isPending}
                  onClick={() => saveWarpMut.mutate()}
                >
                  {isRu ? 'Сохранить и применить на ноде' : 'Save & Push to Node'}
                </Button>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* 3. AMNEZIAWG 1.5 */}
        <TabsContent value="awg" className="mt-4 space-y-4">
          <div className="flex justify-end">
            <Button
              size="sm"
              disabled={nodes.length === 0}
              onClick={() => {
                if (nodes.length > 0 && !awgNodeId) setAwgNodeId(nodes[0].id);
                setAwgModalOpen(true);
              }}
            >
              <Plus className="h-4 w-4" />
              {isRu ? 'Создать интерфейс AmneziaWG' : 'New AmneziaWG Interface'}
            </Button>
          </div>

          {awgInterfaces.length === 0 ? (
            <RackEmptyState
              icon={Shield}
              title={isRu ? 'Нет интерфейсов AmneziaWG 1.5' : 'No AmneziaWG 1.5 interfaces'}
              description={
                isRu
                  ? 'Создайте интерфейс WireGuard с обфускацией Jc/Jmin/Jmax/S1/S2/H1..H4 и выдавайте клиентам готовые .conf и QR-коды.'
                  : 'Create an obfuscated AmneziaWG 1.5 interface and issue .conf profiles & QR codes to peers.'
              }
            />
          ) : (
            <div className="grid gap-4 lg:grid-cols-2">
              <div className="space-y-3">
                {awgInterfaces.map((iface) => (
                  <Card
                    key={iface.id}
                    className={`cursor-pointer transition-colors ${
                      selectedIfaceId === iface.id ? 'border-primary' : ''
                    }`}
                    onClick={() => setSelectedIfaceId(iface.id)}
                  >
                    <CardHeader className="pb-2">
                      <div className="flex items-start justify-between gap-2">
                        <div>
                          <CardTitle className="flex items-center gap-2 text-sm">
                            <span className="font-mono">{iface.name}</span>
                            <Badge variant="outline" className="font-mono text-[10px]">
                              :{iface.listenPort}/udp
                            </Badge>
                            <Badge variant="secondary" className="text-[10px]">
                              {iface.peerCount} peers
                            </Badge>
                          </CardTitle>
                          <CardDescription className="text-xs">
                            {iface.nodeName} ({iface.endpoint || iface.nodeHost}) · {iface.subnet}
                          </CardDescription>
                        </div>
                        <div className="flex items-center gap-1" onClick={(e) => e.stopPropagation()}>
                          <Button
                            size="sm"
                            variant="outline"
                            className="h-7 text-xs"
                            onClick={async () => {
                              const res = await awgApi.getServerConfig(iface.id);
                              setServerConfModal({
                                title: `${iface.nodeName} · ${res.interfaceName}.conf`,
                                conf: res.config,
                                script: res.installScript,
                              });
                            }}
                          >
                            <Terminal className="h-3.5 w-3.5" />
                            {isRu ? 'Сервер конфиг' : 'Server Config'}
                          </Button>
                          <Button
                            size="icon"
                            variant="ghost"
                            className="h-7 w-7 text-red-400"
                            onClick={() => setDeleteIfaceTarget(iface)}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        </div>
                      </div>
                    </CardHeader>
                    <CardContent className="flex flex-wrap gap-1 font-mono text-[10px] text-muted-foreground">
                      <span>Jc={iface.jc}</span>
                      <span>Jmin={iface.jmin}</span>
                      <span>Jmax={iface.jmax}</span>
                      <span>S1={iface.s1}</span>
                      <span>S2={iface.s2}</span>
                      <span>H1={iface.h1}</span>
                    </CardContent>
                  </Card>
                ))}
              </div>

              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm">
                    {isRu ? 'Клиентские пиры (.conf / QR)' : 'Interface Peers (.conf / QR)'}
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-3">
                  {selectedIfaceId ? (
                    <>
                      <div className="flex gap-2">
                        <Input
                          value={newPeerName}
                          onChange={(e) => setNewPeerName(e.target.value)}
                          placeholder={isRu ? 'Имя пира (напр. iphone-alice)' : 'Peer name (e.g. iphone-alice)'}
                        />
                        <Button
                          size="sm"
                          disabled={!newPeerName.trim()}
                          loading={createPeerMut.isPending}
                          onClick={() => createPeerMut.mutate()}
                        >
                          <Plus className="h-4 w-4" />
                          {isRu ? 'Добавить' : 'Add Peer'}
                        </Button>
                      </div>
                      {awgPeers.length === 0 ? (
                        <p className="text-xs text-muted-foreground">
                          {isRu ? 'Пиров пока нет' : 'No peers on this interface yet'}
                        </p>
                      ) : (
                        <div className="space-y-2">
                          {awgPeers.map((peer: AwgPeer) => (
                            <div
                              key={peer.id}
                              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border px-2.5 py-2 text-xs"
                            >
                              <div>
                                <div className="font-semibold">{peer.name}</div>
                                <div className="font-mono text-[11px] text-muted-foreground">
                                  {peer.assignedIp}
                                </div>
                              </div>
                              <div className="flex items-center gap-1">
                                <Button
                                  size="icon"
                                  variant="outline"
                                  className="h-7 w-7"
                                  title="QR Code"
                                  onClick={async () => {
                                    const res = await awgApi.getPeerConfig(peer.id);
                                    setPeerQrModal(res);
                                  }}
                                >
                                  <QrCode className="h-3.5 w-3.5" />
                                </Button>
                                <Button
                                  size="icon"
                                  variant="outline"
                                  className="h-7 w-7"
                                  title={isRu ? 'Скачать .conf' : 'Download .conf'}
                                  onClick={async () => {
                                    const res = await awgApi.getPeerConfig(peer.id);
                                    downloadText(res.filename, res.config);
                                  }}
                                >
                                  <Download className="h-3.5 w-3.5" />
                                </Button>
                                <Button
                                  size="icon"
                                  variant="ghost"
                                  className="h-7 w-7 text-red-400"
                                  onClick={() => deletePeerMut.mutate(peer.id)}
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
                                </Button>
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </>
                  ) : (
                    <p className="text-xs text-muted-foreground">
                      {isRu ? 'Выберите интерфейс слева' : 'Select an interface on the left'}
                    </p>
                  )}
                </CardContent>
              </Card>
            </div>
          )}
        </TabsContent>

        {/* 4. AUTO-ACME TLS */}
        <TabsContent value="acme" className="mt-4 space-y-4">
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm">
                {isRu ? 'Выпуск и контроль TLS-сертификатов ACME' : 'ACME TLS Certificate Automation'}
              </CardTitle>
            </CardHeader>
            <CardContent className="grid gap-2.5 sm:grid-cols-5 items-end">
              <div className="space-y-1">
                <Label>{isRu ? 'Нода' : 'Node'}</Label>
                <Select value={acmeNodeId} onValueChange={setAcmeNodeId}>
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
              </div>
              <div className="space-y-1">
                <Label>{isRu ? 'Домен' : 'Domain'}</Label>
                <Input value={acmeDomain} onChange={(e) => setAcmeDomain(e.target.value)} placeholder="edge.example.com" />
              </div>
              <div className="space-y-1">
                <Label>Email</Label>
                <Input value={acmeEmail} onChange={(e) => setAcmeEmail(e.target.value)} placeholder="admin@example.com" />
              </div>
              <div className="space-y-1">
                <Label>CA / Challenge</Label>
                <div className="flex gap-1">
                  <Select value={acmeProvider} onValueChange={setAcmeProvider}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="letsencrypt">Let&apos;s Encrypt</SelectItem>
                      <SelectItem value="zerossl">ZeroSSL</SelectItem>
                    </SelectContent>
                  </Select>
                  <Select value={acmeChallenge} onValueChange={setAcmeChallenge}>
                    <SelectTrigger className="w-28">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="http-01">HTTP-01</SelectItem>
                      <SelectItem value="tls-alpn-01">ALPN-01</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
              <Button
                disabled={!acmeNodeId || !acmeDomain.trim() || !acmeEmail.trim()}
                loading={createAcmeMut.isPending}
                onClick={() => createAcmeMut.mutate()}
              >
                <Plus className="h-4 w-4" />
                {isRu ? 'Добавить' : 'Register'}
              </Button>
            </CardContent>
          </Card>

          <div className="space-y-2">
            {acmeCerts.map((cert: NodeAcmeCert) => (
              <Card key={cert.id} className="sable-card">
                <CardContent className="p-3 flex flex-wrap items-center justify-between gap-3 text-xs">
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono font-bold text-sm">{cert.domain}</span>
                      <Badge variant={cert.status === 'ACTIVE' ? 'success' : cert.status === 'ERROR' ? 'destructive' : 'warning'}>
                        {cert.status}
                      </Badge>
                      <Badge variant="outline" className="font-mono text-[10px]">
                        {cert.nodeName} · {cert.provider} ({cert.challengeType})
                      </Badge>
                    </div>
                    <div className="font-mono text-[11px] text-muted-foreground">
                      cert: {cert.certPath} · key: {cert.keyPath}
                    </div>
                    {cert.lastError && <div className="text-red-400">{cert.lastError}</div>}
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => copyText(cert.installCommand, `acme-${cert.id}`)}
                    >
                      {copiedId === `acme-${cert.id}` ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                      {isRu ? 'Команда acme.sh' : 'Copy acme.sh'}
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      loading={verifyAcmeMut.isPending}
                      onClick={() => verifyAcmeMut.mutate(cert.id)}
                    >
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      {isRu ? 'Проверить TLS' : 'Verify TLS'}
                    </Button>
                    <Button
                      size="icon"
                      variant="ghost"
                      className="h-8 w-8 text-red-400"
                      onClick={() => deleteAcmeMut.mutate(cert.id)}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>
      </Tabs>

      {/* Cascade Dialog */}
      <Dialog open={cascadeOpen} onOpenChange={setCascadeOpen}>
        <DialogContent size="lg">
          <DialogHeader>
            <DialogTitle>{isRu ? 'Новый каскадный туннель (Bridge → Exit)' : 'New Cascade Chain'}</DialogTitle>
            <DialogDescription>
              {isRu
                ? 'Входящий трафик на Bridge-ноду будет автоматически маршрутизироваться через выбранный инбаунд Exit-ноды.'
                : 'Bridge node Xray profile will automatically dial the selected Exit node inbound.'}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="space-y-1">
              <Label>{isRu ? 'Название' : 'Name'}</Label>
              <Input value={casName} onChange={(e) => setCasName(e.target.value)} placeholder="RU-Bridge -> DE-Exit" />
            </div>
            <div className="grid gap-2 sm:grid-cols-2">
              <div className="space-y-1">
                <Label>{isRu ? 'Bridge нода (вход)' : 'Bridge Node (Ingress)'}</Label>
                <Select value={casBridgeNodeId} onValueChange={setCasBridgeNodeId}>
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
              </div>
              <div className="space-y-1">
                <Label>{isRu ? 'Exit инбаунд (выход)' : 'Exit Inbound (Egress)'}</Label>
                <Select value={casExitInboundId} onValueChange={setCasExitInboundId}>
                  <SelectTrigger>
                    <SelectValue placeholder={isRu ? 'Выберите инбаунд...' : 'Select inbound...'} />
                  </SelectTrigger>
                  <SelectContent>
                    {compatibleExitInbounds.map((ib) => (
                      <SelectItem key={ib.id} value={ib.id}>
                        {ib.node?.name ?? ib.nodeId}: {ib.tag} ({ib.protocol}:{ib.port})
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="grid gap-2 sm:grid-cols-2">
              <div className="space-y-1">
                <Label>{isRu ? 'Теги инбаундов Bridge (через запятую)' : 'Bridge Inbound Tags (optional)'}</Label>
                <Input value={casBridgeTags} onChange={(e) => setCasBridgeTags(e.target.value)} placeholder="vless-in-1" />
              </div>
              <div className="space-y-1">
                <Label>{isRu ? 'Домены / Geosite (через запятую)' : 'Domains Filter (optional)'}</Label>
                <Input value={casDomains} onChange={(e) => setCasDomains(e.target.value)} placeholder="geosite:youtube, openai.com" />
              </div>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setCascadeOpen(false)}>
              {isRu ? 'Отмена' : 'Cancel'}
            </Button>
            <Button
              disabled={!casName.trim() || !casBridgeNodeId || !casExitInboundId}
              loading={createCascadeMut.isPending}
              onClick={() => createCascadeMut.mutate()}
            >
              {isRu ? 'Создать и применить' : 'Create & Push'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* AWG Create Interface Dialog */}
      <Dialog open={awgModalOpen} onOpenChange={setAwgModalOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{isRu ? 'Новый интерфейс AmneziaWG 1.5' : 'New AmneziaWG 1.5 Interface'}</DialogTitle>
          </DialogHeader>
          <div className="grid gap-2 sm:grid-cols-2">
            <div className="space-y-1 sm:col-span-2">
              <Label>{isRu ? 'Нода' : 'Node'}</Label>
              <Select value={awgNodeId} onValueChange={setAwgNodeId}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {nodes.map((n) => (
                    <SelectItem key={n.id} value={n.id}>
                      {n.name} ({n.host})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1">
              <Label>{isRu ? 'Имя интерфейса' : 'Interface Name'}</Label>
              <Input value={awgName} onChange={(e) => setAwgName(e.target.value)} />
            </div>
            <div className="space-y-1">
              <Label>UDP Port</Label>
              <Input type="number" value={awgPort} onChange={(e) => setAwgPort(e.target.value)} />
            </div>
            <div className="space-y-1">
              <Label>Subnet (/24)</Label>
              <Input value={awgSubnet} onChange={(e) => setAwgSubnet(e.target.value)} />
            </div>
            <div className="space-y-1">
              <Label>Endpoint Host (optional)</Label>
              <Input value={awgEndpoint} onChange={(e) => setAwgEndpoint(e.target.value)} placeholder="auto from node" />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setAwgModalOpen(false)}>
              {isRu ? 'Отмена' : 'Cancel'}
            </Button>
            <Button loading={createIfaceMut.isPending} onClick={() => createIfaceMut.mutate()}>
              {isRu ? 'Создать' : 'Create'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* AWG Server Install Modal */}
      <Dialog open={Boolean(serverConfModal)} onOpenChange={(o) => !o && setServerConfModal(null)}>
        <DialogContent size="xl">
          <DialogHeader>
            <DialogTitle>{serverConfModal?.title}</DialogTitle>
            <DialogDescription>
              {isRu ? 'Выполните команду установки на сервере ноды:' : 'Run the install script on the target node host:'}
            </DialogDescription>
          </DialogHeader>
          {serverConfModal && (
            <div className="space-y-3">
              <pre className="max-h-64 overflow-auto rounded-lg border bg-muted/40 p-3 font-mono text-[11px]">
                {serverConfModal.conf}
              </pre>
              <Button
                size="sm"
                variant="outline"
                onClick={() => copyText(serverConfModal.script, 'awg-srv-script')}
              >
                {copiedId === 'awg-srv-script' ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                {isRu ? 'Копировать скрипт установки' : 'Copy Install Script'}
              </Button>
            </div>
          )}
        </DialogContent>
      </Dialog>

      {/* AWG Peer QR & Config Modal */}
      <Dialog open={Boolean(peerQrModal)} onOpenChange={(o) => !o && setPeerQrModal(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{peerQrModal?.filename}</DialogTitle>
            <DialogDescription>{peerQrModal?.endpoint}</DialogDescription>
          </DialogHeader>
          {peerQrModal && (
            <div className="space-y-3 flex flex-col items-center">
              <div className="rounded-xl bg-white p-3">
                <QRCodeSVG value={peerQrModal.config} size={220} />
              </div>
              <pre className="w-full max-h-48 overflow-auto rounded-lg border bg-muted/40 p-2 font-mono text-[11px]">
                {peerQrModal.config}
              </pre>
              <div className="flex gap-2">
                <Button size="sm" variant="outline" onClick={() => copyText(peerQrModal.config, 'peer-conf')}>
                  {copiedId === 'peer-conf' ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                  {isRu ? 'Копировать .conf' : 'Copy .conf'}
                </Button>
                <Button size="sm" onClick={() => downloadText(peerQrModal.filename, peerQrModal.config)}>
                  <Download className="h-3.5 w-3.5" />
                  {isRu ? 'Скачать' : 'Download'}
                </Button>
              </div>
            </div>
          )}
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={Boolean(deleteCascadeTarget)}
        onOpenChange={(v) => !v && setDeleteCascadeTarget(null)}
        title={isRu ? 'Удалить каскад?' : 'Delete cascade chain?'}
        description={deleteCascadeTarget?.name}
        confirmLabel={isRu ? 'Удалить' : 'Delete'}
        cancelLabel={isRu ? 'Отмена' : 'Cancel'}
        loading={deleteCascadeMut.isPending}
        onConfirm={() => deleteCascadeTarget && deleteCascadeMut.mutate(deleteCascadeTarget.id)}
      />

      <ConfirmDialog
        open={Boolean(deleteIfaceTarget)}
        onOpenChange={(v) => !v && setDeleteIfaceTarget(null)}
        title={isRu ? 'Удалить интерфейс AmneziaWG?' : 'Delete AmneziaWG interface?'}
        description={deleteIfaceTarget ? `${deleteIfaceTarget.name} (${deleteIfaceTarget.nodeName})` : undefined}
        confirmLabel={isRu ? 'Удалить' : 'Delete'}
        cancelLabel={isRu ? 'Отмена' : 'Cancel'}
        loading={deleteIfaceMut.isPending}
        onConfirm={() => deleteIfaceTarget && deleteIfaceMut.mutate(deleteIfaceTarget.id)}
      />
    </div>
  );
}
