import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Edit, Globe, Layers, Plus, Search, Sparkles, Trash2, Users } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Checkbox } from '@/components/ui/checkbox';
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
import { Skeleton } from '@/components/ui/skeleton';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Textarea } from '@/components/ui/textarea';
import { toast } from '@/hooks/use-toast';
import { getApiErrorMessage, inboundsApi, squadsApi, templatesApi } from '@/lib/api';
import { PROTOCOL_COLORS, cn } from '@/lib/core-utils';
import { useUiStore } from '@/lib/store';
import type { ExternalSquad, Inbound, InternalSquad } from '@/types';

export function SquadsPage() {
  const qc = useQueryClient();
  const isRu = useUiStore((s) => s.language) === 'ru';
  const [tab, setTab] = useState<'internal' | 'external'>('internal');

  const { data: internalSquads = [], isLoading: loadingInternal } = useQuery({
    queryKey: ['internal-squads'],
    queryFn: () => squadsApi.listInternal(),
  });
  const { data: externalSquads = [], isLoading: loadingExternal } = useQuery({
    queryKey: ['external-squads'],
    queryFn: () => squadsApi.listExternal(),
  });
  const { data: inbounds = [] } = useQuery({
    queryKey: ['inbounds'],
    queryFn: () => inboundsApi.list(),
  });
  const { data: templates = [] } = useQuery({
    queryKey: ['templates'],
    queryFn: () => templatesApi.list(),
  });

  // Internal Squad Modal
  const [intModalOpen, setIntModalOpen] = useState(false);
  const [editingInt, setEditingInt] = useState<InternalSquad | null>(null);
  const [intName, setIntName] = useState('');
  const [intDesc, setIntDesc] = useState('');
  const [intInboundIds, setIntInboundIds] = useState<string[]>([]);
  const [intSearch, setIntSearch] = useState('');
  const [deleteIntTarget, setDeleteIntTarget] = useState<InternalSquad | null>(null);

  // External Squad Modal
  const [extModalOpen, setExtModalOpen] = useState(false);
  const [editingExt, setEditingExt] = useState<ExternalSquad | null>(null);
  const [extName, setExtName] = useState('');
  const [extDesc, setExtDesc] = useState('');
  const [extProfileTitle, setExtProfileTitle] = useState('');
  const [extUpdateInterval, setExtUpdateInterval] = useState('');
  const [extSupportUrl, setExtSupportUrl] = useState('');
  const [extAnnounce, setExtAnnounce] = useState('');
  const [extRoutingUrl, setExtRoutingUrl] = useState('');
  const [extTemplateId, setExtTemplateId] = useState('none');
  const [extHostTags, setExtHostTags] = useState('');
  const [extCustomHeadersJson, setExtCustomHeadersJson] = useState('{}');
  const [deleteExtTarget, setDeleteExtTarget] = useState<ExternalSquad | null>(null);

  const groupedInbounds = useMemo(() => {
    const q = intSearch.trim().toLowerCase();
    const filtered = inbounds.filter((ib) => {
      if (!q) return true;
      const nodeName = ib.node?.name ?? ib.nodeId;
      return `${ib.tag} ${ib.protocol} ${nodeName} ${ib.port}`.toLowerCase().includes(q);
    });
    const map = new Map<string, { nodeName: string; items: Inbound[] }>();
    for (const ib of filtered) {
      const nodeName = ib.node?.name ?? ib.nodeId;
      const group = map.get(ib.nodeId) ?? { nodeName, items: [] };
      group.items.push(ib);
      map.set(ib.nodeId, group);
    }
    return Array.from(map.entries())
      .map(([nodeId, g]) => ({
        nodeId,
        nodeName: g.nodeName,
        items: g.items.sort((a, b) => a.port - b.port),
      }))
      .sort((a, b) => a.nodeName.localeCompare(b.nodeName));
  }, [inbounds, intSearch]);

  const openCreateInternal = () => {
    setEditingInt(null);
    setIntName('');
    setIntDesc('');
    setIntInboundIds([]);
    setIntSearch('');
    setIntModalOpen(true);
  };

  const openEditInternal = (sq: InternalSquad) => {
    setEditingInt(sq);
    setIntName(sq.name);
    setIntDesc(sq.description ?? '');
    setIntInboundIds(sq.inboundIds ?? []);
    setIntSearch('');
    setIntModalOpen(true);
  };

  const saveInternalMut = useMutation({
    mutationFn: async () => {
      const payload = {
        name: intName.trim(),
        description: intDesc.trim() || null,
        inboundIds: intInboundIds,
      };
      if (editingInt) {
        await squadsApi.updateInternal(editingInt.id, payload);
      } else {
        await squadsApi.createInternal(payload);
      }
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['internal-squads'] });
      qc.invalidateQueries({ queryKey: ['clients'] });
      setIntModalOpen(false);
      toast({
        title: isRu ? 'Внутренний сквад сохранён' : 'Internal squad saved',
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

  const deleteInternalMut = useMutation({
    mutationFn: (id: string) => squadsApi.deleteInternal(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['internal-squads'] });
      qc.invalidateQueries({ queryKey: ['clients'] });
      setDeleteIntTarget(null);
      toast({ title: isRu ? 'Сквад удалён' : 'Squad deleted', variant: 'success' });
    },
    onError: (err) =>
      toast({
        title: isRu ? 'Ошибка удаления' : 'Delete failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const openCreateExternal = () => {
    setEditingExt(null);
    setExtName('');
    setExtDesc('');
    setExtProfileTitle('');
    setExtUpdateInterval('');
    setExtSupportUrl('');
    setExtAnnounce('');
    setExtRoutingUrl('');
    setExtTemplateId('none');
    setExtHostTags('');
    setExtCustomHeadersJson('{}');
    setExtModalOpen(true);
  };

  const openEditExternal = (sq: ExternalSquad) => {
    setEditingExt(sq);
    setExtName(sq.name);
    setExtDesc(sq.description ?? '');
    setExtProfileTitle(sq.profileTitle ?? '');
    setExtUpdateInterval(sq.updateInterval != null ? String(sq.updateInterval) : '');
    setExtSupportUrl(sq.supportUrl ?? '');
    setExtAnnounce(sq.announce ?? '');
    setExtRoutingUrl(sq.routingUrl ?? '');
    setExtTemplateId(sq.templateId || 'none');
    setExtHostTags((sq.hostTags ?? []).join(', '));
    setExtCustomHeadersJson(JSON.stringify(sq.customHeaders ?? {}, null, 2));
    setExtModalOpen(true);
  };

  const saveExternalMut = useMutation({
    mutationFn: async () => {
      let parsedHeaders: Record<string, string> = {};
      if (extCustomHeadersJson.trim()) {
        const raw = JSON.parse(extCustomHeadersJson);
        if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
          throw new Error(isRu ? 'Заголовки должны быть JSON-объектом' : 'Custom headers must be a JSON object');
        }
        parsedHeaders = raw as Record<string, string>;
      }
      const intervalNum = extUpdateInterval.trim() ? Number(extUpdateInterval) : null;
      const tags = extHostTags
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const payload = {
        name: extName.trim(),
        description: extDesc.trim() || null,
        profileTitle: extProfileTitle.trim() || null,
        updateInterval:
          intervalNum != null && Number.isFinite(intervalNum) && intervalNum > 0
            ? Math.round(intervalNum)
            : null,
        supportUrl: extSupportUrl.trim() || null,
        announce: extAnnounce.trim() || null,
        routingUrl: extRoutingUrl.trim() || null,
        templateId: extTemplateId !== 'none' ? extTemplateId : null,
        customHeaders: parsedHeaders,
        hostTags: tags,
      };
      if (editingExt) {
        await squadsApi.updateExternal(editingExt.id, payload);
      } else {
        await squadsApi.createExternal(payload);
      }
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['external-squads'] });
      qc.invalidateQueries({ queryKey: ['clients'] });
      setExtModalOpen(false);
      toast({
        title: isRu ? 'External Squad сохранён' : 'External squad saved',
        variant: 'success',
      });
    },
    onError: (err) =>
      toast({
        title: isRu ? 'Ошибка сохранения' : 'Save failed',
        description: err instanceof Error ? err.message : getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const deleteExternalMut = useMutation({
    mutationFn: (id: string) => squadsApi.deleteExternal(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['external-squads'] });
      qc.invalidateQueries({ queryKey: ['clients'] });
      setDeleteExtTarget(null);
      toast({ title: isRu ? 'External Squad удалён' : 'External squad deleted', variant: 'success' });
    },
    onError: (err) =>
      toast({
        title: isRu ? 'Ошибка удаления' : 'Delete failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  return (
    <div className="space-y-5">
      <PageHero
        title={isRu ? 'Сквады доступа и подписок' : 'Access & Subscription Squads'}
        subtitle={
          isRu
            ? 'Internal Squads группируют инбаунды на нодах для клиентов, а External Squads задают брендинг и заголовки подписок.'
            : 'Group node inbounds into Internal Squads and customize per-segment subscription profiles, headers, and templates via External Squads.'
        }
        icon={<Layers className="h-4 w-4" />}
        badge={
          <Badge variant="outline" className="font-mono text-xs tabular-nums">
            {internalSquads.length} int / {externalSquads.length} ext
          </Badge>
        }
        actions={
          <Button
            size="sm"
            onClick={tab === 'internal' ? openCreateInternal : openCreateExternal}
          >
            <Plus className="h-4 w-4" />
            <span>
              {tab === 'internal'
                ? isRu
                  ? 'Новый Internal Squad'
                  : 'New Internal Squad'
                : isRu
                  ? 'Новый External Squad'
                  : 'New External Squad'}
            </span>
          </Button>
        }
      />

      <Tabs value={tab} onValueChange={(v) => setTab(v as 'internal' | 'external')}>
        <TabsList>
          <TabsTrigger value="internal" className="gap-1.5">
            <Layers className="h-3.5 w-3.5" />
            <span>{isRu ? 'Internal Squads (инбаунды)' : 'Internal Squads'}</span>
          </TabsTrigger>
          <TabsTrigger value="external" className="gap-1.5">
            <Sparkles className="h-3.5 w-3.5" />
            <span>{isRu ? 'External Squads (подписки)' : 'External Squads'}</span>
          </TabsTrigger>
        </TabsList>

        <TabsContent value="internal" className="mt-4">
          {loadingInternal ? (
            <div className="grid gap-3 md:grid-cols-2">
              <Skeleton className="h-36 w-full rounded-xl" />
              <Skeleton className="h-36 w-full rounded-xl" />
            </div>
          ) : internalSquads.length === 0 ? (
            <RackEmptyState
              icon={Layers}
              title={isRu ? 'Нет Internal Squads' : 'No Internal Squads yet'}
              description={
                isRu
                  ? 'Создайте группу инбаундов, чтобы быстро выдавать тарифные наборы нод клиентам.'
                  : 'Create an inbound group to assign curated node bundles to clients in one click.'
              }
              action={
                <Button size="sm" onClick={openCreateInternal}>
                  <Plus className="h-4 w-4" />
                  {isRu ? 'Создать Internal Squad' : 'Create Internal Squad'}
                </Button>
              }
            />
          ) : (
            <div className="grid gap-3 md:grid-cols-2">
              {internalSquads.map((sq) => (
                <Card key={sq.id} className="sable-card">
                  <CardHeader className="pb-2">
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <CardTitle className="flex items-center gap-2 text-base">
                          <span>{sq.name}</span>
                          <Badge variant="secondary" className="font-mono text-[10px]">
                            <Users className="mr-1 h-3 w-3" />
                            {sq.clientCount}
                          </Badge>
                        </CardTitle>
                        {sq.description && (
                          <CardDescription className="mt-0.5 text-xs">{sq.description}</CardDescription>
                        )}
                      </div>
                      <div className="flex items-center gap-1">
                        <Button size="icon" variant="ghost" className="h-8 w-8" onClick={() => openEditInternal(sq)}>
                          <Edit className="h-3.5 w-3.5" />
                        </Button>
                        <Button
                          size="icon"
                          variant="ghost"
                          className="h-8 w-8 text-red-400 hover:text-red-500"
                          onClick={() => setDeleteIntTarget(sq)}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </div>
                  </CardHeader>
                  <CardContent className="space-y-2">
                    <div className="text-[11px] font-medium text-muted-foreground">
                      {isRu ? `Инбаунды (${sq.inboundIds.length})` : `Inbounds (${sq.inboundIds.length})`}
                    </div>
                    {sq.inbounds && sq.inbounds.length > 0 ? (
                      <div className="flex flex-wrap gap-1.5">
                        {sq.inbounds.map((ib) => (
                          <span
                            key={ib.id}
                            className={cn(
                              'inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[11px]',
                              PROTOCOL_COLORS[ib.protocol] ?? 'border-border bg-muted/40',
                            )}
                          >
                            <span>{ib.nodeName}:</span>
                            <span className="font-semibold">{ib.tag}</span>
                            <span className="opacity-75">:{ib.port}</span>
                          </span>
                        ))}
                      </div>
                    ) : (
                      <p className="text-xs text-muted-foreground">
                        {isRu ? 'Инбаунды не выбраны' : 'No inbounds attached'}
                      </p>
                    )}
                  </CardContent>
                </Card>
              ))}
            </div>
          )}
        </TabsContent>

        <TabsContent value="external" className="mt-4">
          {loadingExternal ? (
            <div className="grid gap-3 md:grid-cols-2">
              <Skeleton className="h-36 w-full rounded-xl" />
              <Skeleton className="h-36 w-full rounded-xl" />
            </div>
          ) : externalSquads.length === 0 ? (
            <RackEmptyState
              icon={Globe}
              title={isRu ? 'Нет External Squads' : 'No External Squads yet'}
              description={
                isRu
                  ? 'Настройте профили выдачи подписок (название, анонс, шаблон, кастомные заголовки и hostTags) для разных групп пользователей.'
                  : 'Create external subscription profiles with custom profile titles, support links, templates, headers, and host tags.'
              }
              action={
                <Button size="sm" onClick={openCreateExternal}>
                  <Plus className="h-4 w-4" />
                  {isRu ? 'Создать External Squad' : 'Create External Squad'}
                </Button>
              }
            />
          ) : (
            <div className="grid gap-3 md:grid-cols-2">
              {externalSquads.map((sq) => {
                const headerCount = Object.keys(sq.customHeaders ?? {}).length;
                return (
                  <Card key={sq.id} className="sable-card">
                    <CardHeader className="pb-2">
                      <div className="flex items-start justify-between gap-2">
                        <div>
                          <CardTitle className="flex items-center gap-2 text-base">
                            <span>{sq.name}</span>
                            <Badge variant="secondary" className="font-mono text-[10px]">
                              <Users className="mr-1 h-3 w-3" />
                              {sq.clientCount}
                            </Badge>
                          </CardTitle>
                          {sq.description && (
                            <CardDescription className="mt-0.5 text-xs">{sq.description}</CardDescription>
                          )}
                        </div>
                        <div className="flex items-center gap-1">
                          <Button size="icon" variant="ghost" className="h-8 w-8" onClick={() => openEditExternal(sq)}>
                            <Edit className="h-3.5 w-3.5" />
                          </Button>
                          <Button
                            size="icon"
                            variant="ghost"
                            className="h-8 w-8 text-red-400 hover:text-red-500"
                            onClick={() => setDeleteExtTarget(sq)}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        </div>
                      </div>
                    </CardHeader>
                    <CardContent className="space-y-1.5 text-xs">
                      <div className="flex flex-wrap gap-1.5">
                        {sq.profileTitle && (
                          <Badge variant="outline" className="font-mono text-[10px]">
                            Title: {sq.profileTitle}
                          </Badge>
                        )}
                        {sq.updateInterval != null && (
                          <Badge variant="outline" className="font-mono text-[10px]">
                            Interval: {sq.updateInterval}h
                          </Badge>
                        )}
                        {headerCount > 0 && (
                          <Badge variant="outline" className="font-mono text-[10px]">
                            Headers: {headerCount}
                          </Badge>
                        )}
                        {(sq.hostTags ?? []).map((tag) => (
                          <Badge key={tag} variant="secondary" className="font-mono text-[10px]">
                            #{tag}
                          </Badge>
                        ))}
                      </div>
                      {sq.announce && (
                        <p className="text-muted-foreground line-clamp-2">{sq.announce}</p>
                      )}
                    </CardContent>
                  </Card>
                );
              })}
            </div>
          )}
        </TabsContent>
      </Tabs>

      {/* Internal Squad Dialog */}
      <Dialog open={intModalOpen} onOpenChange={setIntModalOpen}>
        <DialogContent size="xl">
          <DialogHeader>
            <DialogTitle>
              {editingInt
                ? isRu
                  ? 'Редактировать Internal Squad'
                  : 'Edit Internal Squad'
                : isRu
                  ? 'Создать Internal Squad'
                  : 'Create Internal Squad'}
            </DialogTitle>
            <DialogDescription>
              {isRu
                ? 'Клиенты в этом скваде автоматически получат доступ ко всем выбранным инбаундам.'
                : 'Clients attached to this squad automatically gain access to all checked inbounds.'}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="grid gap-2 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label>{isRu ? 'Название' : 'Name'}</Label>
                <Input
                  value={intName}
                  onChange={(e) => setIntName(e.target.value)}
                  placeholder="VIP Europe"
                />
              </div>
              <div className="space-y-1.5">
                <Label>{isRu ? 'Описание' : 'Description'}</Label>
                <Input
                  value={intDesc}
                  onChange={(e) => setIntDesc(e.target.value)}
                  placeholder={isRu ? 'Опционально' : 'Optional'}
                />
              </div>
            </div>

            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <Label>{isRu ? `Инбаунды (${intInboundIds.length})` : `Inbounds (${intInboundIds.length})`}</Label>
                <div className="relative w-56">
                  <Search className="absolute left-2.5 top-2 h-3.5 w-3.5 text-muted-foreground" />
                  <Input
                    value={intSearch}
                    onChange={(e) => setIntSearch(e.target.value)}
                    placeholder={isRu ? 'Поиск инбаунда...' : 'Search inbounds...'}
                    className="h-8 pl-8 text-xs"
                  />
                </div>
              </div>
              <div className="max-h-72 space-y-2 overflow-y-auto rounded-lg border p-2">
                {groupedInbounds.map((grp) => (
                  <div key={grp.nodeId} className="space-y-1">
                    <div className="text-[11px] font-semibold text-muted-foreground px-1">
                      {grp.nodeName}
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {grp.items.map((ib) => {
                        const checked = intInboundIds.includes(ib.id);
                        return (
                          <label
                            key={ib.id}
                            className="flex cursor-pointer items-center gap-1.5 rounded border px-2 py-1 text-xs hover:bg-accent/40"
                          >
                            <Checkbox
                              checked={checked}
                              onCheckedChange={() =>
                                setIntInboundIds((prev) =>
                                  prev.includes(ib.id) ? prev.filter((x) => x !== ib.id) : [...prev, ib.id],
                                )
                              }
                            />
                            <span className="font-mono">{ib.tag}</span>
                            <span className="text-[10px] text-muted-foreground">
                              {ib.protocol}:{ib.port}
                            </span>
                          </label>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setIntModalOpen(false)}>
              {isRu ? 'Отмена' : 'Cancel'}
            </Button>
            <Button
              disabled={!intName.trim()}
              loading={saveInternalMut.isPending}
              onClick={() => saveInternalMut.mutate()}
            >
              {isRu ? 'Сохранить' : 'Save'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* External Squad Dialog */}
      <Dialog open={extModalOpen} onOpenChange={setExtModalOpen}>
        <DialogContent size="xl">
          <DialogHeader>
            <DialogTitle>
              {editingExt
                ? isRu
                  ? 'Редактировать External Squad'
                  : 'Edit External Squad'
                : isRu
                  ? 'Создать External Squad'
                  : 'Create External Squad'}
            </DialogTitle>
            <DialogDescription>
              {isRu
                ? 'Переопределяет заголовки подписки, шаблон и фильтры хостов для выбранного сегмента клиентов.'
                : 'Overrides subscription headers, landing title, template, and host tag filtering for assigned clients.'}
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-2.5 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label>{isRu ? 'Название' : 'Name'}</Label>
              <Input value={extName} onChange={(e) => setExtName(e.target.value)} placeholder="Enterprise Brand" />
            </div>
            <div className="space-y-1.5">
              <Label>{isRu ? 'Описание' : 'Description'}</Label>
              <Input value={extDesc} onChange={(e) => setExtDesc(e.target.value)} />
            </div>
            <div className="space-y-1.5">
              <Label>Profile Title</Label>
              <Input
                value={extProfileTitle}
                onChange={(e) => setExtProfileTitle(e.target.value)}
                placeholder="Sable Premium"
              />
            </div>
            <div className="space-y-1.5">
              <Label>{isRu ? 'Интервал обновления (ч)' : 'Update Interval (hours)'}</Label>
              <Input
                type="number"
                min={1}
                max={168}
                value={extUpdateInterval}
                onChange={(e) => setExtUpdateInterval(e.target.value)}
                placeholder="12"
              />
            </div>
            <div className="space-y-1.5">
              <Label>Support URL</Label>
              <Input
                value={extSupportUrl}
                onChange={(e) => setExtSupportUrl(e.target.value)}
                placeholder="https://t.me/support"
              />
            </div>
            <div className="space-y-1.5">
              <Label>Routing URL</Label>
              <Input
                value={extRoutingUrl}
                onChange={(e) => setExtRoutingUrl(e.target.value)}
                placeholder="https://..."
              />
            </div>
            <div className="space-y-1.5">
              <Label>{isRu ? 'Шаблон подписки' : 'Subscription Template'}</Label>
              <Select value={extTemplateId} onValueChange={setExtTemplateId}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="none">{isRu ? 'По умолчанию' : 'Default'}</SelectItem>
                  {templates.map((tpl) => (
                    <SelectItem key={tpl.id} value={tpl.id}>
                      {tpl.name} ({tpl.templateType})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label>{isRu ? 'Теги хостов (через запятую)' : 'Host Tags (comma-separated)'}</Label>
              <Input
                value={extHostTags}
                onChange={(e) => setExtHostTags(e.target.value)}
                placeholder="cdn, direct, vip"
              />
            </div>
            <div className="space-y-1.5 sm:col-span-2">
              <Label>Announce</Label>
              <Input
                value={extAnnounce}
                onChange={(e) => setExtAnnounce(e.target.value)}
                placeholder={isRu ? 'Объявление в клиенте (Happ / FlClash)' : 'Client announcement banner'}
              />
            </div>
            <div className="space-y-1.5 sm:col-span-2">
              <Label>{isRu ? 'Дополнительные HTTP заголовки (JSON)' : 'Custom HTTP Headers (JSON)'}</Label>
              <Textarea
                rows={4}
                className="font-mono text-xs"
                value={extCustomHeadersJson}
                onChange={(e) => setExtCustomHeadersJson(e.target.value)}
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setExtModalOpen(false)}>
              {isRu ? 'Отмена' : 'Cancel'}
            </Button>
            <Button
              disabled={!extName.trim()}
              loading={saveExternalMut.isPending}
              onClick={() => saveExternalMut.mutate()}
            >
              {isRu ? 'Сохранить' : 'Save'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={Boolean(deleteIntTarget)}
        onOpenChange={(v) => !v && setDeleteIntTarget(null)}
        title={isRu ? 'Удалить Internal Squad?' : 'Delete Internal Squad?'}
        description={
          deleteIntTarget
            ? isRu
              ? `Сквад «${deleteIntTarget.name}» будет удалён у всех связанных клиентов.`
              : `Squad "${deleteIntTarget.name}" will be detached from all assigned clients.`
            : undefined
        }
        confirmLabel={isRu ? 'Удалить' : 'Delete'}
        cancelLabel={isRu ? 'Отмена' : 'Cancel'}
        loading={deleteInternalMut.isPending}
        onConfirm={() => {
          if (deleteIntTarget) deleteInternalMut.mutate(deleteIntTarget.id);
        }}
      />

      <ConfirmDialog
        open={Boolean(deleteExtTarget)}
        onOpenChange={(v) => !v && setDeleteExtTarget(null)}
        title={isRu ? 'Удалить External Squad?' : 'Delete External Squad?'}
        description={
          deleteExtTarget
            ? isRu
              ? `External Squad «${deleteExtTarget.name}» будет отвязан от всех клиентов.`
              : `External Squad "${deleteExtTarget.name}" will be detached from all assigned clients.`
            : undefined
        }
        confirmLabel={isRu ? 'Удалить' : 'Delete'}
        cancelLabel={isRu ? 'Отмена' : 'Cancel'}
        loading={deleteExternalMut.isPending}
        onConfirm={() => {
          if (deleteExtTarget) deleteExternalMut.mutate(deleteExtTarget.id);
        }}
      />
    </div>
  );
}
