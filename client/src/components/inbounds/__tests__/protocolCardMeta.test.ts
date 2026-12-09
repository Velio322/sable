import { describe, expect, it } from 'vitest';
import { extractProtocolCardMeta } from '@/components/inbounds/protocolCardMeta';
import { getProtocolModalConfig } from '@/components/inbounds/protocolModalConfig';
import type { Inbound } from '@/types';

describe('protocolCardMeta', () => {
  it('extracts REALITY metadata and core label for VLESS+Reality inbound', () => {
    const inbound: Inbound = {
      id: 'ib-1',
      nodeId: 'node-1',
      protocol: 'VLESS',
      tag: 'vless-reality-443',
      port: 443,
      listen: '0.0.0.0',
      settings: { flow: 'xtls-rprx-vision' },
      stream: {
        network: 'tcp',
        security: 'reality',
        realitySettings: {
          dest: 'www.microsoft.com:443',
          serverNames: ['www.microsoft.com'],
          shortIds: ['1a2b3c4d'],
          fingerprint: 'chrome',
          publicKey: 'pub123',
          privateKey: 'priv123',
        },
      },
      sniffing: true,
      enable: true,
      node: { id: 'node-1', name: 'DE-1', host: '1.2.3.4', status: 'ONLINE' },
    };

    const meta = extractProtocolCardMeta(inbound, false);
    expect(meta.protocol).toBe('VLESS');
    expect(meta.icon).toBe('reality');
    expect(meta.coreLabel.toLowerCase()).toContain('xray');
    expect(meta.searchText).toContain('www.microsoft.com');
    expect(meta.endpoint.display).toContain('443');
  });

  it('extracts NaiveProxy card metadata', () => {
    const inbound: Inbound = {
      id: 'ib-2',
      nodeId: 'node-2',
      protocol: 'NAIVEPROXY',
      tag: 'naive-443',
      port: 443,
      listen: '0.0.0.0',
      settings: { proto: 'https', domain: 'cdn.example.com' },
      stream: {},
      sniffing: true,
      enable: true,
    };

    const meta = extractProtocolCardMeta(inbound, true);
    expect(meta.protocol).toBe('NAIVEPROXY');
    expect(meta.icon).toBe('naiveproxy');
    expect(meta.searchText).toContain('cdn.example.com');
  });

  it('extracts Sable Core card metadata and anti-16KB flags', () => {
    const inbound: Inbound = {
      id: 'ib-sable',
      nodeId: 'node-hz',
      protocol: 'SABLE',
      tag: 'sable-hetzner',
      port: 8443,
      listen: '0.0.0.0',
      settings: { mode: 'short-tcp', maxCarrierBytes: 10500, obfs: 'tls-fake', decoySni: 'www.google.com' },
      stream: {},
      sniffing: false,
      enable: true,
    };

    const meta = extractProtocolCardMeta(inbound, true);
    expect(meta.protocol).toBe('SABLE');
    expect(meta.icon).toBe('sable');
    expect(meta.coreLabel).toBe('Sable Core');
    expect(meta.flags.some((f) => f.label === 'Anti-16KB')).toBe(true);
  });
});

describe('protocolModalConfig', () => {
  it('returns xray security mode and shares tab count for VLESS', () => {
    const cfg = getProtocolModalConfig('VLESS', false, 2);
    expect(cfg.isXray).toBe(true);
    expect(cfg.securityMode).toBe('xray');
    expect(cfg.tabs.some((t) => t.id === 'shares' && t.label.includes('2'))).toBe(true);
  });

  it('returns localized labels when isRu is true', () => {
    const cfg = getProtocolModalConfig('NAIVEPROXY', true, 0);
    expect(cfg.isXray).toBe(false);
    expect(cfg.tabs[0]?.label).toBe('Основные');
  });
});
