import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Bot, Check, Send, Settings2, Sparkles, Wrench } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Sheet, SheetContent, SheetHeader, SheetTitle } from '@/components/ui/sheet';
import { toast } from '@/hooks/use-toast';
import { copilotApi, getApiErrorMessage } from '@/lib/api';
import { useUiStore } from '@/lib/store';

interface CopilotMsg {
  role: 'user' | 'assistant';
  content: string;
  toolCalls?: Array<{ name: string; summary: string }>;
  proposedActions?: Array<{
    id: string;
    label: string;
    actionType: string;
    args: Record<string, unknown>;
  }>;
}

const QUICK_PROMPTS_RU = [
  'Проверь ноды и совместимость OpenWrt / sing-box',
  'Покажи блокировки ASN и состояние probe-датчиков',
  'Какие SNI релеи и активные сессии сейчас есть?',
];

const QUICK_PROMPTS_EN = [
  'Check all nodes & OpenWrt / sing-box compatibility',
  'Show ASN DPI blocks & probe reports',
  'List SNI relays & active sessions',
];

export function CopilotDrawer({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const isRu = useUiStore((s) => s.language) === 'ru';
  const [showConfig, setShowConfig] = useState(false);
  const [input, setInput] = useState('');
  const [messages, setMessages] = useState<CopilotMsg[]>([
    {
      role: 'assistant',
      content: isRu
        ? 'Привет! Я AI Ops Copilot поверх MCP-сервера Sable. Могу диагностировать OpenWrt/sing-box конфликты, блокировки по ASN, ноды и предлагать 1-click фиксы.'
        : 'Hi! I am Sable AI Ops Copilot powered by your MCP server. Ask about OpenWrt/sing-box compatibility, ASN blocks, or node health.',
    },
  ]);

  const cfgQuery = useQuery({
    queryKey: ['copilot-config'],
    queryFn: copilotApi.getConfig,
    enabled: open,
  });

  const [provider, setProvider] = useState('local');
  const [apiUrl, setApiUrl] = useState('');
  const [model, setModel] = useState('');
  const [apiKey, setApiKey] = useState('');

  const saveCfgMut = useMutation({
    mutationFn: () =>
      copilotApi.saveConfig({
        provider,
        apiUrl: apiUrl || undefined,
        model: model || undefined,
        apiKey: apiKey || undefined,
      }),
    onSuccess: () => {
      setShowConfig(false);
      cfgQuery.refetch();
      toast({ title: isRu ? 'Настройки Copilot сохранены' : 'Copilot config saved' });
    },
    onError: (err) => {
      toast({ title: 'Error', description: getApiErrorMessage(err, 'Failed'), variant: 'destructive' });
    },
  });

  const chatMut = useMutation({
    mutationFn: (nextMessages: CopilotMsg[]) =>
      copilotApi.chat(nextMessages.map((m) => ({ role: m.role, content: m.content }))),
    onSuccess: (res) => {
      setMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          content: res.reply,
          toolCalls: res.toolCalls,
          proposedActions: res.proposedActions,
        },
      ]);
    },
    onError: (err) => {
      toast({
        title: isRu ? 'Ошибка Copilot' : 'Copilot error',
        description: getApiErrorMessage(err, 'Failed'),
        variant: 'destructive',
      });
    },
  });

  const execMut = useMutation({
    mutationFn: ({ actionType, args }: { actionType: string; args: Record<string, unknown> }) =>
      copilotApi.executeAction(actionType, args),
    onSuccess: (_res, vars) => {
      toast({ title: isRu ? `Выполнено: ${vars.actionType}` : `Applied: ${vars.actionType}` });
    },
    onError: (err) => {
      toast({
        title: isRu ? 'Не удалось выполнить' : 'Action failed',
        description: getApiErrorMessage(err, 'Failed'),
        variant: 'destructive',
      });
    },
  });

  const sendMessage = (text: string) => {
    const clean = text.trim();
    if (!clean || chatMut.isPending) return;
    const next = [...messages, { role: 'user' as const, content: clean }];
    setMessages(next);
    setInput('');
    chatMut.mutate(next);
  };

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent size="lg" className="p-0">
        <SheetHeader className="border-b border-border px-4 py-3 pr-10">
          <SheetTitle className="flex items-center justify-between text-sm">
            <span className="flex items-center gap-2">
              <Sparkles className="h-4 w-4 text-primary" />
              <span>AI Ops Copilot</span>
              <Badge variant="outline" className="font-mono text-[10px]">
                {cfgQuery.data?.provider ?? 'local'}
              </Badge>
            </span>
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                if (cfgQuery.data) {
                  setProvider(cfgQuery.data.provider || 'local');
                  setApiUrl(cfgQuery.data.apiUrl || '');
                  setModel(cfgQuery.data.model || '');
                }
                setShowConfig((v) => !v);
              }}
            >
              <Settings2 className="h-3.5 w-3.5" />
            </Button>
          </SheetTitle>
        </SheetHeader>

        {showConfig && (
          <div className="space-y-2.5 border-b border-border bg-secondary/20 p-3.5 text-xs">
            <div className="grid grid-cols-2 gap-2">
              <div>
                <Label className="text-[11px]">Provider</Label>
                <select
                  value={provider}
                  onChange={(e) => setProvider(e.target.value)}
                  className="mt-1 h-8 w-full rounded-md border border-input bg-background px-2 text-xs"
                >
                  <option value="local">Local MCP Engine (No Key)</option>
                  <option value="openai">OpenAI Compatible</option>
                  <option value="ollama">Ollama Local</option>
                </select>
              </div>
              <div>
                <Label className="text-[11px]">Model</Label>
                <Input
                  value={model}
                  onChange={(e) => setModel(e.target.value)}
                  placeholder="gpt-4o-mini / qwen2.5"
                  className="mt-1 h-8 text-xs"
                />
              </div>
            </div>
            <div>
              <Label className="text-[11px]">API Base URL</Label>
              <Input
                value={apiUrl}
                onChange={(e) => setApiUrl(e.target.value)}
                placeholder="https://api.openai.com/v1 or http://127.0.0.1:11434/v1"
                className="mt-1 h-8 font-mono text-xs"
              />
            </div>
            <div>
              <Label className="text-[11px]">
                API Key {cfgQuery.data?.hasApiKey ? '(stored encrypted)' : ''}
              </Label>
              <Input
                type="password"
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
                placeholder="sk-..."
                className="mt-1 h-8 font-mono text-xs"
              />
            </div>
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onClick={() => setShowConfig(false)}>
                {isRu ? 'Отмена' : 'Cancel'}
              </Button>
              <Button size="sm" onClick={() => saveCfgMut.mutate()} loading={saveCfgMut.isPending}>
                <Check className="mr-1 h-3.5 w-3.5" />
                {isRu ? 'Сохранить' : 'Save'}
              </Button>
            </div>
          </div>
        )}

        <div className="flex-1 space-y-3 overflow-y-auto p-4">
          {messages.map((m, i) => (
            <div
              key={i}
              className={`rounded-lg p-3 text-xs ${
                m.role === 'user'
                  ? 'ml-8 border border-primary/30 bg-primary/10'
                  : 'mr-4 border border-border/70 bg-secondary/30'
              }`}
            >
              <div className="mb-1 flex items-center gap-1.5 text-[10px] font-semibold uppercase text-muted-foreground">
                <Bot className="h-3 w-3" />
                <span>{m.role === 'user' ? 'You' : 'Sable Copilot'}</span>
              </div>
              {m.toolCalls && m.toolCalls.length > 0 && (
                <div className="mb-2 flex flex-wrap gap-1">
                  {m.toolCalls.map((tc, j) => (
                    <Badge key={j} variant="outline" className="font-mono text-[10px]">
                      mcp:{tc.name}
                    </Badge>
                  ))}
                </div>
              )}
              <div className="whitespace-pre-wrap leading-relaxed">{m.content}</div>
              {m.proposedActions && m.proposedActions.length > 0 && (
                <div className="mt-2.5 flex flex-wrap gap-1.5 border-t border-border/50 pt-2">
                  {m.proposedActions.map((act) => (
                    <Button
                      key={act.id}
                      size="sm"
                      variant="outline"
                      loading={execMut.isPending}
                      onClick={() =>
                        execMut.mutate({ actionType: act.actionType, args: act.args })
                      }
                    >
                      <Wrench className="mr-1 h-3 w-3 text-primary" />
                      {act.label}
                    </Button>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>

        <div className="border-t border-border bg-card/80 p-3 space-y-2">
          <div className="flex flex-wrap gap-1.5">
            {(isRu ? QUICK_PROMPTS_RU : QUICK_PROMPTS_EN).map((q) => (
              <button
                key={q}
                type="button"
                onClick={() => sendMessage(q)}
                className="rounded-md border border-border bg-secondary/40 px-2 py-1 text-[10px] text-muted-foreground hover:border-primary/40 hover:text-foreground"
              >
                {q}
              </button>
            ))}
          </div>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              sendMessage(input);
            }}
            className="flex gap-2"
          >
            <Input
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder={isRu ? 'Спросить Copilot (Ctrl+J)...' : 'Ask Ops Copilot (Ctrl+J)...'}
              className="h-9 text-xs"
            />
            <Button type="submit" size="sm" className="h-9 px-3" loading={chatMut.isPending}>
              <Send className="h-3.5 w-3.5" />
            </Button>
          </form>
        </div>
      </SheetContent>
    </Sheet>
  );
}
