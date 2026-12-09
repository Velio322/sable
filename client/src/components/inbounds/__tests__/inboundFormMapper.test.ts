import { describe, expect, it } from 'vitest';
import {
  applyRawInboundJsonToForm,
  createDefaultInboundForm,
  formToPayload,
  inboundToForm,
} from '@/components/inbounds/inboundFormMapper';
import type { Inbound } from '@/types';

describe('inboundFormMapper', () => {
  it('creates a valid default VLESS+Reality form and round-trips to payload', () => {
    const form = createDefaultInboundForm('node-123');
    expect(form.nodeId).toBe('node-123');
    expect(form.protocol).toBe('VLESS');
    expect(form.port).toBe('443');

    const payload = formToPayload(form);
    expect(payload.nodeId).toBe('node-123');
    expect(payload.protocol).toBe('VLESS');
    expect(payload.port).toBe(443);
    expect(payload.listen).toBe('0.0.0.0');
  });

  it('clamps out-of-range ports cleanly', () => {
    const form = createDefaultInboundForm('node-1');
    form.port = '99999';
    const payload = formToPayload(form);
    expect(payload.port).toBe(65535);
  });

  it('maps existing NaiveProxy inbound into form state', () => {
    const inbound: Inbound = {
      id: 'ib-naive',
      nodeId: 'node-fi',
      protocol: 'NAIVEPROXY',
      tag: 'naive-edge',
      port: 8443,
      listen: '127.0.0.1',
      settings: {
        proto: 'https',
        domain: 'naivecdn.example.com',
        hideIp: true,
      },
      stream: {},
      sniffing: true,
      enable: true,
    };

    const form = inboundToForm(inbound);
    expect(form.protocol).toBe('NAIVEPROXY');
    expect(form.port).toBe('8443');
    expect(form.naiveDomain).toBe('naivecdn.example.com');
    expect(form.naiveHideIp).toBe(true);
  });

  it('rejects non-object raw JSON safely', () => {
    const base = createDefaultInboundForm('node-1');
    const bad = applyRawInboundJsonToForm('["not-an-object"]', base);
    expect(bad.error).toBeTruthy();

    const good = applyRawInboundJsonToForm(
      JSON.stringify({ protocol: 'TROJAN', tag: 'trojan-443', port: 8443 }),
      base,
    );
    expect(good.error).toBeUndefined();
    expect(good.form.protocol).toBe('TROJAN');
    expect(good.form.tag).toBe('trojan-443');
    expect(good.form.port).toBe('8443');
  });

  it('round-trips SABLE protocol settings into payload', () => {
    const form = createDefaultInboundForm('node-hz');
    form.protocol = 'SABLE';
    form.tag = 'SABLE_DIRECT';
    form.port = '8443';
    form.sableMode = 'short-tcp';
    form.sableMaxCarrierBytes = '10500';
    form.sableObfs = 'tls-fake';
    form.sableDecoySni = 'www.google.com';
    const payload = formToPayload(form);
    expect(payload.protocol).toBe('SABLE');
    expect(payload.port).toBe(8443);
    const settings = payload.settings as Record<string, unknown>;
    expect(settings.mode).toBe('short-tcp');
    expect(settings.maxCarrierBytes).toBe(10500);
    expect(settings.decoySni).toBe('www.google.com');
  });
});
