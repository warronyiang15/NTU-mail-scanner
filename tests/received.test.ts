import { describe, expect, it } from 'vitest';
import { findEntryIndex, isInNetworks, parseReceived } from '../src/core/parse/received';

const NTU = ['140.112.0.0/16'];
const rcv = (value: string) => ({ key: 'received', value });

describe('parseReceived', () => {
  it('reads real NTU lines', () => {
    expect(parseReceived('from mailgw2.ntu.edu.tw (mailgw2.ntu.edu.tw [140.112.254.34]) by msa.ntu.edu.tw (Postfix) with ESMTP id SYNTHETIC-EXTERNAL-02')).toEqual({
      fromHost: 'mailgw2.ntu.edu.tw',
      fromIp: '140.112.254.34',
      byHost: 'msa.ntu.edu.tw',
    });
    expect(parseReceived('from mail-pg1-f177.google.com ([209.85.215.177]) by mailgw2.ntu.edu.tw with ESMTP/TLS')?.fromIp).toBe('209.85.215.177');
    expect(parseReceived('from msa.ntu.edu.tw by msa.ntu.edu.tw with LMTP id x')).toEqual({
      fromHost: 'msa.ntu.edu.tw',
      fromIp: null,
      byHost: 'msa.ntu.edu.tw',
    });
  });

  it('uses the IP the server recorded, not one hidden in the HELO name', () => {
    expect(parseReceived('from [127.0.0.1] (ec2-54-249-201-151.compute.amazonaws.com. [54.249.201.151]) by smtp.gmail.com')?.fromIp).toBe('54.249.201.151');
    expect(parseReceived('from x([140.112.1.1]) ([198.51.100.7]) by mailgw1.ntu.edu.tw')?.fromIp).toBe('198.51.100.7');
  });

  it('returns null for lines without from', () => {
    expect(parseReceived('by mail-pg1-f177.google.com with SMTP id 41be')).toBeNull();
  });
});

describe('isInNetworks', () => {
  it('checks IPv4 CIDR ranges', () => {
    expect(isInNetworks('140.112.254.33', NTU)).toBe(true);
    expect(isInNetworks('140.113.0.1', NTU)).toBe(false);
    expect(isInNetworks('209.85.215.177', NTU)).toBe(false);
  });

  it('never treats IPv6 or garbage as internal', () => {
    expect(isInNetworks('2001:288::1', NTU)).toBe(false);
    expect(isInNetworks('140.112.999.1', NTU)).toBe(false);
  });
});

describe('findEntryIndex', () => {
  it('finds the first hop from an outside IP', () => {
    const headers = [
      rcv('from msa.ntu.edu.tw by msa.ntu.edu.tw with LMTP'),
      rcv('from mailgw2.ntu.edu.tw (mailgw2.ntu.edu.tw [140.112.254.34]) by msa.ntu.edu.tw'),
      { key: 'authentication-results', value: 'mailgw2.ntu.edu.tw; spf=pass' },
      rcv('from mail-pg1-f177.google.com ([209.85.215.177]) by mailgw2.ntu.edu.tw'),
    ];
    expect(findEntryIndex(headers, NTU)).toBe(3);
  });

  it('returns the header count when every hop is inside NTU', () => {
    const headers = [rcv('from mx1.cool.ntu.edu.tw ([140.112.168.82]) by mailgw1.ntu.edu.tw'), { key: 'from', value: 'x' }];
    expect(findEntryIndex(headers, NTU)).toBe(2);
  });

  it('does not accept a no-IP hop between different servers', () => {
    expect(findEntryIndex([rcv('from mx1.cool.ntu.edu.tw by mailgw1.ntu.edu.tw with ESMTP')], NTU)).toBe(0);
  });

  it('returns 0 when there is no Received line', () => {
    expect(findEntryIndex([{ key: 'from', value: 'x' }], NTU)).toBe(0);
  });
});
