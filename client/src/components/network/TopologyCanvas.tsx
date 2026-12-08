import { useMemo, useState } from 'react';
import { Link2, Maximize2, Minimize2, Plus, RotateCcw, Server, ShieldAlert } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { useTelemetryStream } from '@/hooks/use-telemetry-stream';
import type { SniRelay } from '@/lib/api';
import { useUiStore } from '@/lib/store';
import type { NodeItem } from '@/types';

interface CascadeLinkItem {
  id: string;
  name: string;
  bridgeNodeId: string;
  exitNodeId: string;
  enabled: boolean;
}

interface TopologyCanvasProps {
  nodes: NodeItem[];
  relays: SniRelay[];
  cascades: CascadeLinkItem[];
  blockedNodeIds: Set<string>;
  onCreateRelay?: (entryNodeId: string, exitNodeId?: string) => void;
  onInspectNode?: (nodeId: string) => void;
}

interface NodePos {
  x: number;
  y: number;
}

export function TopologyCanvas({
  nodes,
  relays,
  cascades,
  blockedNodeIds,
  onCreateRelay,
  onInspectNode,
}: TopologyCanvasProps) {
  const isRu = useUiStore((s) => s.language) === 'ru';
  const [zoom, setZoom] = useState(1);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [connectFromId, setConnectFromId] = useState<string | null>(null);
  const [dragOverrides, setDragOverrides] = useState<Record<string, NodePos>>({});
  const [draggingId, setDraggingId] = useState<string | null>(null);
  const [liveThroughputMbps, setLiveThroughputMbps] = useState(0);

  useTelemetryStream(undefined, true, (payload) => {
    const bps = (payload.host?.network?.downloadBps ?? 0) + (payload.host?.network?.uploadBps ?? 0);
    setLiveThroughputMbps((bps * 8) / (1024 * 1024));
  });

  const entryIds = useMemo(() => new Set(relays.map((r) => r.entryNodeId)), [relays]);
  const bridgeIds = useMemo(() => new Set(cascades.map((c) => c.bridgeNodeId)), [cascades]);
  const exitIds = useMemo(
    () =>
      new Set([
        ...relays.map((r) => r.exitNodeId).filter((v): v is string => Boolean(v)),
        ...cascades.map((c) => c.exitNodeId),
      ]),
    [relays, cascades],
  );

  const layout = useMemo(() => {
    const positions = new Map<string, NodePos>();
    const colEntry: NodeItem[] = [];
    const colBridge: NodeItem[] = [];
    const colExit: NodeItem[] = [];

    for (const n of nodes) {
      if (entryIds.has(n.id) && !exitIds.has(n.id)) colEntry.push(n);
      else if (bridgeIds.has(n.id)) colBridge.push(n);
      else colExit.push(n);
    }

    const placeCol = (list: NodeItem[], x: number) => {
      list.forEach((n, idx) => {
        positions.set(n.id, dragOverrides[n.id] ?? { x, y: 85 + idx * 105 });
      });
    };
    placeCol(colEntry, 270);
    placeCol(colBridge, 470);
    placeCol(colExit, 690);
    return positions;
  }, [nodes, entryIds, bridgeIds, exitIds, dragOverrides]);

  const height = Math.max(380, nodes.length * 95 + 120);
  const selectedNode = nodes.find((n) => n.id === selectedNodeId) ?? null;
  const animDuration = liveThroughputMbps > 5 ? '1.1s' : liveThroughputMbps > 0.5 ? '2.2s' : '4s';

  return (
    <div className="space-y-3">
      <div className="sable-card flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-3">
          <span className="font-semibold">
            {isRu ? 'Интерактивная карта сети' : 'Live Network Topology'}
          </span>
          <span className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
            <span className="h-2 w-2 rounded-full bg-emerald-400" /> Online
          </span>
          <span className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
            <span className="h-2 w-2 rounded-full bg-amber-400" /> Blocked ASN
          </span>
          <span className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
            <span className="h-2 w-2 rounded-full bg-cyan-400" /> SNI Relay / Cascade
          </span>
        </div>

        <div className="flex items-center gap-1.5">
          {connectFromId && (
            <Badge variant="secondary" className="text-[11px]">
              {isRu ? 'Выберите Exit-ноду для релея...' : 'Click Exit node for relay...'}
              <button
                type="button"
                className="ml-2 underline"
                onClick={() => setConnectFromId(null)}
              >
                {isRu ? 'Отмена' : 'Cancel'}
              </button>
            </Badge>
          )}
          <Button size="sm" variant="outline" onClick={() => setZoom((z) => Math.max(0.7, z - 0.15))}>
            <Minimize2 className="h-3.5 w-3.5" />
          </Button>
          <Button size="sm" variant="outline" onClick={() => setZoom((z) => Math.min(1.5, z + 0.15))}>
            <Maximize2 className="h-3.5 w-3.5" />
          </Button>
          <Button size="sm" variant="outline" onClick={() => { setDragOverrides({}); setZoom(1); }}>
            <RotateCcw className="h-3.5 w-3.5" />
          </Button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="sable-card relative overflow-auto p-2 lg:col-span-9">
          <svg
            viewBox={`0 0 980 ${height}`}
            style={{ transform: `scale(${zoom})`, transformOrigin: 'top left' }}
            className="min-w-[820px] w-full select-none"
            onPointerMove={(e) => {
              if (!draggingId) return;
              const rect = e.currentTarget.getBoundingClientRect();
              const x = ((e.clientX - rect.left) / rect.width) * 980;
              const y = ((e.clientY - rect.top) / rect.height) * height;
              setDragOverrides((prev) => ({
                ...prev,
                [draggingId]: { x: Math.max(120, Math.min(860, x)), y: Math.max(50, Math.min(height - 50, y)) },
              }));
            }}
            onPointerUp={() => setDraggingId(null)}
            onPointerLeave={() => setDraggingId(null)}
          >
            <defs>
              <pattern id="sable-grid" width="24" height="24" patternUnits="userSpaceOnUse">
                <circle cx="1" cy="1" r="1" fill="rgba(148,163,184,0.12)" />
              </pattern>
            </defs>
            <rect width="980" height={height} fill="url(#sable-grid)" rx="10" />

            {/* Column headers */}
            <text x="70" y="34" fill="#94a3b8" fontSize="11" fontWeight="600">CLIENTS / SQUADS</text>
            <text x="235" y="34" fill="#94a3b8" fontSize="11" fontWeight="600">ENTRY / RELAY</text>
            <text x="435" y="34" fill="#94a3b8" fontSize="11" fontWeight="600">BRIDGE / MESH</text>
            <text x="655" y="34" fill="#94a3b8" fontSize="11" fontWeight="600">EXIT NODES</text>
            <text x="875" y="34" fill="#94a3b8" fontSize="11" fontWeight="600">EGRESS</text>

            {/* Static Squads Hub & Internet Egress Hub */}
            <g transform={`translate(75, ${height / 2})`}>
              <rect x="-55" y="-26" width="110" height="52" rx="10" fill="#0f172a" stroke="#34d399" strokeOpacity="0.45" />
              <text x="0" y="-2" textAnchor="middle" fill="#e2e8f0" fontSize="11" fontWeight="600">Subscribers</text>
              <text x="0" y="14" textAnchor="middle" fill="#6ee7b7" fontSize="10">OpenWrt · Happ</text>
            </g>

            <g transform={`translate(905, ${height / 2})`}>
              <rect x="-52" y="-26" width="104" height="52" rx="10" fill="#0f172a" stroke="#38bdf8" strokeOpacity="0.45" />
              <text x="0" y="-2" textAnchor="middle" fill="#e2e8f0" fontSize="11" fontWeight="600">Internet / WARP</text>
              <text x="0" y="14" textAnchor="middle" fill="#7dd3fc" fontSize="10">Direct / CDN</text>
            </g>

            {/* Edges: Subscribers -> Every Node */}
            {nodes.map((n) => {
              const p = layout.get(n.id);
              if (!p) return null;
              const blocked = blockedNodeIds.has(n.id);
              const offline = n.status !== 'ONLINE';
              return (
                <g key={`sub-${n.id}`}>
                  <path
                    d={`M 130 ${height / 2} C 180 ${height / 2}, ${p.x - 100} ${p.y}, ${p.x - 68} ${p.y}`}
                    fill="none"
                    stroke={offline ? '#ef4444' : blocked ? '#f59e0b' : '#10b981'}
                    strokeOpacity={offline ? 0.35 : 0.45}
                    strokeWidth={offline ? 1.5 : 2}
                    strokeDasharray={offline || blocked ? '5 5' : '8 6'}
                  >
                    {!offline && (
                      <animate
                        attributeName="stroke-dashoffset"
                        from="28"
                        to="0"
                        dur={animDuration}
                        repeatCount="indefinite"
                      />
                    )}
                  </path>
                  <path
                    d={`M ${p.x + 68} ${p.y} C ${p.x + 110} ${p.y}, 810 ${height / 2}, 853 ${height / 2}`}
                    fill="none"
                    stroke={offline ? '#475569' : '#38bdf8'}
                    strokeOpacity={0.35}
                    strokeWidth="1.5"
                    strokeDasharray="6 6"
                  />
                </g>
              );
            })}

            {/* Edges: SNI Relays */}
            {relays.map((r) => {
              const from = layout.get(r.entryNodeId);
              const to = r.exitNodeId ? layout.get(r.exitNodeId) : undefined;
              if (!from || !to) return null;
              return (
                <path
                  key={`relay-${r.id}`}
                  d={`M ${from.x + 68} ${from.y} C ${(from.x + to.x) / 2} ${from.y - 40}, ${(from.x + to.x) / 2} ${to.y - 40}, ${to.x - 68} ${to.y}`}
                  fill="none"
                  stroke="#06b6d4"
                  strokeWidth="2.5"
                  strokeDasharray="7 5"
                >
                  <animate attributeName="stroke-dashoffset" from="24" to="0" dur="1.4s" repeatCount="indefinite" />
                </path>
              );
            })}

            {/* Edges: Cascades */}
            {cascades.map((c) => {
              const from = layout.get(c.bridgeNodeId);
              const to = layout.get(c.exitNodeId);
              if (!from || !to) return null;
              return (
                <path
                  key={`cas-${c.id}`}
                  d={`M ${from.x + 68} ${from.y} L ${to.x - 68} ${to.y}`}
                  fill="none"
                  stroke="#a855f7"
                  strokeWidth="2.2"
                  strokeDasharray="5 5"
                />
              );
            })}

            {/* Node Cards */}
            {nodes.map((n) => {
              const p = layout.get(n.id);
              if (!p) return null;
              const online = n.status === 'ONLINE';
              const blocked = blockedNodeIds.has(n.id);
              const isSelected = selectedNodeId === n.id || connectFromId === n.id;
              const borderColor = !online
                ? '#ef4444'
                : blocked
                  ? '#f59e0b'
                  : isSelected
                    ? '#34d399'
                    : '#334155';

              return (
                <g
                  key={n.id}
                  transform={`translate(${p.x}, ${p.y})`}
                  className="cursor-grab active:cursor-grabbing"
                  onPointerDown={() => {
                    setDraggingId(n.id);
                    if (connectFromId && connectFromId !== n.id && onCreateRelay) {
                      onCreateRelay(connectFromId, n.id);
                      setConnectFromId(null);
                    } else {
                      setSelectedNodeId(n.id);
                    }
                  }}
                >
                  <rect
                    x="-68"
                    y="-32"
                    width="136"
                    height="64"
                    rx="10"
                    fill="#0b1220"
                    stroke={borderColor}
                    strokeWidth={isSelected ? 2.2 : 1.4}
                  />
                  <circle cx="-52" cy="-14" r="4" fill={online ? '#10b981' : '#ef4444'} />
                  <text x="-42" y="-10" fill="#f1f5f9" fontSize="11.5" fontWeight="600">
                    {n.name.slice(0, 14)}
                  </text>
                  <text x="-54" y="8" fill="#94a3b8" fontSize="9.5" fontFamily="monospace">
                    {n.host}
                  </text>
                  <text x="-54" y="23" fill="#6ee7b7" fontSize="9.5" fontFamily="monospace">
                    {n.lastPingMs != null ? `${n.lastPingMs} ms` : n.status}
                    {blocked ? ' · DPI!' : ''}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>

        <div className="sable-card space-y-3 p-3.5 lg:col-span-3">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
            <Server className="h-3.5 w-3.5 text-primary" />
            <span>{isRu ? 'Инспектор узла' : 'Node Inspector'}</span>
          </div>

          {!selectedNode ? (
            <div className="text-xs text-muted-foreground">
              {isRu
                ? 'Нажмите на узел на карте, чтобы увидеть статус, блокировки или создать SNI-релей.'
                : 'Click any node on the canvas to inspect metrics or wire an SNI Relay.'}
            </div>
          ) : (
            <div className="space-y-3 text-xs">
              <div>
                <div className="text-sm font-semibold">{selectedNode.name}</div>
                <div className="font-mono text-[11px] text-muted-foreground">{selectedNode.host}</div>
              </div>
              <div className="flex flex-wrap gap-1.5">
                <Badge variant={selectedNode.status === 'ONLINE' ? 'default' : 'destructive'}>
                  {selectedNode.status}
                </Badge>
                {blockedNodeIds.has(selectedNode.id) && (
                  <Badge variant="destructive" className="gap-1">
                    <ShieldAlert className="h-3 w-3" />
                    ASN DPI Block
                  </Badge>
                )}
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div className="sable-inset p-2">
                  <div className="text-[10px] text-muted-foreground">CPU</div>
                  <div className="font-mono font-semibold">
                    {selectedNode.cpuUsage != null ? `${selectedNode.cpuUsage.toFixed(0)}%` : '—'}
                  </div>
                </div>
                <div className="sable-inset p-2">
                  <div className="text-[10px] text-muted-foreground">Ping</div>
                  <div className="font-mono font-semibold">
                    {selectedNode.lastPingMs != null ? `${selectedNode.lastPingMs} ms` : '—'}
                  </div>
                </div>
              </div>
              <div className="flex flex-col gap-2 pt-1">
                {onCreateRelay && (
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => setConnectFromId(selectedNode.id)}
                  >
                    <Link2 className="mr-1.5 h-3.5 w-3.5" />
                    {isRu ? 'Протянуть SNI Релей отсюда' : 'Create SNI Relay From Here'}
                  </Button>
                )}
                {onInspectNode && (
                  <Button size="sm" onClick={() => onInspectNode(selectedNode.id)}>
                    <Plus className="mr-1.5 h-3.5 w-3.5" />
                    {isRu ? 'Открыть карточку ноды' : 'Open Node Detail'}
                  </Button>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
