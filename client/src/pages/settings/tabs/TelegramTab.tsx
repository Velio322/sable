import { useState } from 'react';
import { Send, Webhook } from 'lucide-react';
import { getApiErrorMessage, settingsApi } from '@/lib/api';
import { toast } from '@/hooks/use-toast';
import { useTranslation } from '@/lib/i18n';
import { useAuthStore } from '@/lib/store';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import { TabsContent } from '@/components/ui/tabs';

interface TelegramTabProps {
  formSettings: Record<string, string>;
  setSetting: (key: string, val: string) => void;
  onSave: () => void;
  saving: boolean;
}

export function SettingsTelegramTab({
  formSettings,
  setSetting,
  onSave,
  saving,
}: TelegramTabProps) {
  const { language } = useTranslation();
  const isRu = language === 'ru';
  const isSuperAdmin = useAuthStore((s) => s.user?.role === 'SUPER_ADMIN');
  const [testingTg, setTestingTg] = useState(false);
  const [settingWebhook, setSettingWebhook] = useState(false);

  const handleSetWebhook = async () => {
    setSettingWebhook(true);
    try {
      const res = await settingsApi.setTelegramWebhook();
      if (res.success) {
        toast({
          title: isRu ? 'Webhook бота зарегистрирован' : 'Interactive Bot Webhook registered',
          description: res.webhookUrl,
          variant: 'success',
        });
      } else {
        toast({
          title: isRu ? 'Не удалось зарегистрировать webhook' : 'Webhook setup failed',
          description: res.error,
          variant: 'destructive',
        });
      }
    } catch (err) {
      toast({
        title: isRu ? 'Ошибка webhook' : 'Webhook error',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    } finally {
      setSettingWebhook(false);
    }
  };

  const handleTestTelegram = async () => {
    setTestingTg(true);
    try {
      const res = await settingsApi.testTelegram();
      if (res.success) {
        toast({
          title: isRu ? 'Тест Telegram отправлен' : 'Telegram test sent',
          description: isRu
            ? `Доставлено администраторам: ${res.sent ?? 1}/${res.total ?? 1}`
            : `Delivered to ${res.sent ?? 1}/${res.total ?? 1} admin chat(s)`,
          variant: 'success',
        });
      } else {
        toast({
          title: isRu ? 'Не удалось отправить тест' : 'Telegram test failed',
          description: res.error || (isRu ? 'Проверьте токен и Chat ID' : 'Check bot token and admin IDs'),
          variant: 'destructive',
        });
      }
    } catch (err) {
      toast({
        title: isRu ? 'Ошибка теста Telegram' : 'Telegram test error',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    } finally {
      setTestingTg(false);
    }
  };

  return (
        <TabsContent value="telegram">
          <Card>
            <CardHeader>
              <CardTitle>{isRu ? 'Telegram-бот и уведомления' : 'Telegram Bot & Notifications'}</CardTitle>
              <CardDescription>
                {isRu
                  ? 'Скрытые токены (********) сохраняются без изменений, если поле не перезаписано.'
                  : 'Masked tokens (********) are preserved unless replaced.'}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid gap-2 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label>Bot Token</Label>
                  <Input
                    type="password"
                    value={formSettings.telegram_bot_token ?? ''}
                    onChange={(e) => setSetting('telegram_bot_token', e.target.value)}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label>{isRu ? 'Username бота (для Telegram OAuth)' : 'Bot Username (for Telegram OAuth Widget)'}</Label>
                  <Input
                    placeholder="my_proxy_bot"
                    value={formSettings.telegram_bot_username ?? ''}
                    onChange={(e) => setSetting('telegram_bot_username', e.target.value)}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label>{isRu ? 'Chat ID администраторов (через запятую)' : 'Admin Chat IDs (comma-separated)'}</Label>
                  <Input
                    value={formSettings.telegram_admin_ids ?? ''}
                    onChange={(e) => setSetting('telegram_admin_ids', e.target.value)}
                  />
                </div>
                <div className="flex items-center justify-between rounded-lg border px-3 py-2">
                  <Label>{isRu ? 'Уведомления включены' : 'Notifications Enabled'}</Label>
                  <Switch
                    checked={formSettings.telegram_notifications === 'true'}
                    onCheckedChange={(v) => setSetting('telegram_notifications', String(v))}
                  />
                </div>
              </div>
              <div className="rounded-lg border border-border/70 bg-muted/30 p-3 text-xs text-muted-foreground space-y-1">
                <div className="font-semibold text-foreground">
                  {isRu ? 'Интерактивный бот (Webhook):' : 'Interactive Bot Commands (via Webhook):'}
                </div>
                <div className="font-mono text-[11px]">
                  Admin: /status · /nodes · /client &lt;user&gt; · /extend &lt;user&gt; &lt;days&gt; · /ban · /unban · /kick
                </div>
                <div className="font-mono text-[11px]">
                  User: /my · /sub
                </div>
              </div>

              {isSuperAdmin && (
                <div className="flex flex-wrap justify-end gap-2">
                  <Button
                    type="button"
                    variant="outline"
                    onClick={handleSetWebhook}
                    loading={settingWebhook}
                    disabled={saving}
                  >
                    <Webhook className="h-4 w-4" />
                    {isRu ? 'Активировать Webhook бота' : 'Register Bot Webhook'}
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    onClick={handleTestTelegram}
                    loading={testingTg}
                    disabled={saving}
                  >
                    <Send className="h-4 w-4" />
                    {isRu ? 'Тестовое уведомление' : 'Test Notification'}
                  </Button>
                  <Button onClick={onSave} loading={saving}>
                    {isRu ? 'Сохранить настройки Telegram' : 'Save Telegram Settings'}
                  </Button>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>
  );
}
