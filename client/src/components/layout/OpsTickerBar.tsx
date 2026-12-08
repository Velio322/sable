import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { Activity, AlertTriangle, Server, Sparkles, X } from 'lucide-react';
import { useTelemetryStream } from '@/hooks/use-telemetry-stream';
import { probesApi, sessionsApi } from '@/lib/api';
import { useUiStore } from '@/lib/store';

function formatBps(bps: number): string {
  if (!bps || bps < 1024) return `${Math.round(bps)} B/s`;
  if (bps < 1024 * 1024) return `${(bps / 1024).toFixed(1)} KB/s`;
  return `${((bps * 8) / (1024 * 1024)).toFixed(1)} Mbps`;
}

export function OpsTickerBar({
  onlineNodes,
  totalNodes,
  onOpenCopilot,
}: {
  onlineNodes: number;
  totalNodes: number;
  onOpenCopilot: () => void;
}) {
  const navigate = useNavigate();
  const enabled = useUiStore((s) => s.opsTickerEnabled);
  const toggleOpsTicker = useUiStore((s) => s.toggleOpsTicker);
  const [liveRates, setLiveRates] = useState<{ rx: number; tx: number }>({ rx: 0, tx: 0 });

  const streamConnected = useTelemetryStream(undefined, enabled, (payload) => {
    const rx = payload.host?.network?.downloadBps ?? 0;
    const tx = payload.host?.network?.uploadBps ?? 0;
    setLiveRates({ rx, tx });
  });

  const sessionsQuery = useQuery({
    queryKey: ['ticker-sessions'],
    queryFn: () => sessionsApi.list(),
    enabled,
    refetchInterval: 20_000,
  });

  const probeQuery = useQuery({
    queryKey: ['ticker-probes'],
    queryFn: () => probesApi.matrix(),
    enabled,
    refetchInterval: 60_000,
  });

  if (!enabled) return null;

  const activeSessions = sessionsQuery.data?.length ?? 0;
  const blockedAsns = (probeQuery.data?.matrix ?? []).filter((m) => m.blocked).length;

  return (
    <div className="sticky bottom-0 z-30 flex h-8 items-center justify-between border-t border-border/80 bg-background/95 px-3 text-[11px] backdrop-blur">
      <div className="flex items-center gap-4 overflow-x-auto whitespace-nowrap">
        <span className="flex items-center gap-1.5 font-mono">
          <span
            className={`h-1.5 w-1.5 rounded-full ${
              streamConnected ? 'bg-emerald-400 animate-pulse' : 'bg-muted-foreground'
            }`}
          />
          <Activity className="h-3 w-3 text-primary" />
          <span>RX {formatBps(liveRates.rx)}</span>
          <span className="text-muted-foreground">/</span>
          <span>TX {formatBps(liveRates.tx)}</span>
        </span>

        <button
          type="button"
          onClick={() => navigate('/nodes')}
          className="flex items-center gap-1 font-mono text-muted-foreground hover:text-foreground"
        >
          <Server className="h-3 w-3" />
          <span>
            {onlineNodes}/{totalNodes} nodes
          </span>
        </button>

        <button
          type="button"
          onClick={() => navigate('/sessions')}
          className="font-mono text-muted-foreground hover:text-foreground"
        >
          {activeSessions} tunnels
        </button>

        {blockedAsns > 0 && (
          <button
            type="button"
            onClick={() => navigate('/network')}
            className="flex items-center gap-1 rounded bg-destructive/15 px-1.5 py-0.5 font-mono text-destructive hover:bg-destructive/25"
          >
            <AlertTriangle className="h-3 w-3" />
            <span>{blockedAsns} ASN DPI block</span>
          </button>
        )}
      </div>

      <div className="flex items-center gap-2">
        <button
          type="button"
          onClick={onOpenCopilot}
          className="flex items-center gap-1 rounded px-1.5 py-0.5 text-primary hover:bg-primary/10"
        >
          <Sparkles className="h-3 w-3" />
          <span className="hidden sm:inline">Copilot (Ctrl+J)</span>
        </button>
        <button
          type="button"
          onClick={toggleOpsTicker}
          title="Hide telemetry bar"
          className="text-muted-foreground hover:text-foreground"
        >
          <X className="h-3 w-3" />
        </button>
      </div>
    </div>
  );
}
