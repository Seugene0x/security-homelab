/*
 * Capture parser and traffic analysis for the lab traffic dashboard.
 * No DOM and no dependencies: index.html loads it in the browser, test.js loads it in Node.
 */
(function (root) {
  'use strict';

  const SERVICES = {
    20: 'ftp-data', 21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns', 67: 'dhcp', 68: 'dhcp', 69: 'tftp', 80: 'http',
    110: 'pop3', 111: 'rpcbind', 123: 'ntp', 137: 'netbios-ns', 138: 'netbios-dgm', 139: 'netbios-ssn', 143: 'imap', 161: 'snmp',
    443: 'https', 445: 'smb', 512: 'rexec', 513: 'rlogin', 514: 'rsh', 1099: 'java-rmi', 1524: 'ingreslock', 2049: 'nfs',
    2121: 'ftp', 3306: 'mysql', 3389: 'rdp', 3632: 'distccd', 4444: 'metasploit', 5432: 'postgresql', 5900: 'vnc', 6000: 'x11',
    6200: 'vsftpd-backdoor', 6667: 'irc', 8009: 'ajp13', 8080: 'http-alt', 8180: 'tomcat',
  };
  const LINKTYPES = { 0: 'Loopback', 1: 'Ethernet', 101: 'Raw IP', 113: 'Linux cooked', 276: 'Linux cooked v2' };

  const SYN = 2, RST = 4, ACK = 16;
  const STREAM_CAP = 16384; // payload bytes kept per conversation for the stream viewer
  const SCAN_PORTS = 20;    // ports one host probes on another before it counts as a scan
  const latin1 = new TextDecoder('latin1');

  const RULES = {
    scan:      { severity: 'serious',  title: 'Port scan', attack: 'T1046' },
    vsftpd:    { severity: 'critical', title: 'vsftpd 2.3.4 backdoor trigger', cve: 'CVE-2011-2523', attack: 'T1190' },
    bdshell:   { severity: 'critical', title: 'vsftpd backdoor shell on port 6200', cve: 'CVE-2011-2523', attack: 'T1190' },
    unreal:    { severity: 'critical', title: 'UnrealIRCd backdoor command', cve: 'CVE-2010-2075', attack: 'T1190' },
    samba:     { severity: 'critical', title: 'Samba usermap_script injection', cve: 'CVE-2007-2447', attack: 'T1190' },
    rootout:   { severity: 'critical', title: 'Root shell output in cleartext', attack: 'T1059.004' },
    revshell:  { severity: 'serious',  title: 'Reverse shell command', attack: 'T1059.004' },
    port4444:  { severity: 'serious',  title: 'Connection to port 4444 (Metasploit default)', attack: 'T1571' },
    shadow:    { severity: 'serious',  title: 'Password hashes in cleartext', attack: 'T1003.008' },
    cleartext: { severity: 'warning',  title: 'Cleartext login' },
  };

  // ---- capture formats ----

  function readCapture(input) {
    const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (bytes.length < 24) throw new Error('Not a pcap or pcapng file (too small)');
    const magic = dv.getUint32(0, false);
    if (magic === 0x0a0d0d0a) return readPcapng(bytes, dv);
    const fmt = { 0xa1b2c3d4: [false, 1e-6], 0xd4c3b2a1: [true, 1e-6], 0xa1b23c4d: [false, 1e-9], 0x4d3cb2a1: [true, 1e-9] }[magic];
    if (!fmt) throw new Error('Not a pcap or pcapng file');
    const [le, unit] = fmt;
    const linktype = dv.getUint32(20, le) & 0xffff;
    const packets = [];
    for (let off = 24; off + 16 <= bytes.length;) {
      const caplen = dv.getUint32(off + 8, le), start = off + 16;
      if (start + caplen > bytes.length) break; // truncated last packet (capture still running): keep the rest
      packets.push({ ts: dv.getUint32(off, le) + dv.getUint32(off + 4, le) * unit, len: dv.getUint32(off + 12, le), linktype, data: bytes.subarray(start, start + caplen) });
      off = start + caplen;
    }
    return packets;
  }

  function readPcapng(bytes, dv) {
    const packets = [];
    let le = true, ifaces = [];
    for (let off = 0; off + 12 <= bytes.length;) {
      if (dv.getUint32(off, false) === 0x0a0d0d0a) { // section header: sets byte order for the blocks after it
        le = dv.getUint32(off + 8, true) === 0x1a2b3c4d;
        ifaces = [];
      }
      const type = dv.getUint32(off, le), blen = dv.getUint32(off + 4, le);
      if (blen < 12 || off + blen > bytes.length) break;
      if (type === 1 && blen >= 20) { // interface description: link type + timestamp resolution
        let tsres = 1e-6;
        for (let o = off + 16; o + 4 <= off + blen - 4;) {
          const code = dv.getUint16(o, le), olen = dv.getUint16(o + 2, le);
          if (code === 0) break;
          if (code === 9 && olen >= 1) { const v = bytes[o + 4]; tsres = v & 0x80 ? 2 ** -(v & 0x7f) : 10 ** -v; }
          o += 4 + ((olen + 3) & ~3);
        }
        ifaces.push({ linktype: dv.getUint16(off + 8, le), tsres });
      } else if (type === 6 && blen >= 32) { // enhanced packet
        const iface = ifaces[dv.getUint32(off + 8, le)] || { linktype: 1, tsres: 1e-6 };
        const caplen = Math.min(dv.getUint32(off + 20, le), blen - 32);
        packets.push({ ts: (dv.getUint32(off + 12, le) * 4294967296 + dv.getUint32(off + 16, le)) * iface.tsres, len: dv.getUint32(off + 24, le), linktype: iface.linktype, data: bytes.subarray(off + 28, off + 28 + caplen) });
      }
      off += blen;
    }
    return packets;
  }

  // ---- protocol decoding ----

  const ip4 = (d, o) => `${d[o]}.${d[o + 1]}.${d[o + 2]}.${d[o + 3]}`;
  const ip6 = (d, o) => Array.from({ length: 8 }, (_, i) => (d[o + 2 * i] << 8 | d[o + 2 * i + 1]).toString(16)).join(':');

  function decode(raw) {
    const d = raw.data;
    let type, off;
    switch (raw.linktype) {
      case 1: // Ethernet, with optional VLAN tags
        if (d.length < 14) return null;
        type = d[12] << 8 | d[13]; off = 14;
        while ((type === 0x8100 || type === 0x88a8) && d.length >= off + 4) { type = d[off + 2] << 8 | d[off + 3]; off += 4; }
        break;
      case 113: if (d.length < 16) return null; type = d[14] << 8 | d[15]; off = 16; break; // Linux cooked: tcpdump -i any
      case 276: if (d.length < 20) return null; type = d[0] << 8 | d[1]; off = 20; break;   // Linux cooked v2
      case 0: case 108: if (d.length < 4) return null; type = (d[0] | d[3]) === 2 ? 0x0800 : 0x86dd; off = 4; break; // BSD loopback
      case 101: case 12: case 228: case 229: if (!d.length) return null; type = d[0] >> 4 === 6 ? 0x86dd : 0x0800; off = 0; break; // raw IP
      default: return null;
    }
    const p = { ts: raw.ts, len: raw.len, proto: 'Other' };
    if (type === 0x0806) {
      p.proto = 'ARP';
      if (d.length >= off + 28) { p.src = ip4(d, off + 14); p.dst = ip4(d, off + 24); }
      return p;
    }
    let l4, ipProto;
    if (type === 0x0800 && d.length >= off + 20) {
      const ihl = (d[off] & 15) * 4, total = d[off + 2] << 8 | d[off + 3];
      p.src = ip4(d, off + 12); p.dst = ip4(d, off + 16); ipProto = d[off + 9];
      if (ihl < 20 || ((d[off + 6] & 0x1f) << 8 | d[off + 7])) return p; // malformed, or a later fragment with no transport header
      // IP total length trims Ethernet padding; it reads 0 on outbound TSO captures, so fall back to the frame end
      l4 = d.subarray(off + ihl, total >= ihl ? Math.min(d.length, off + total) : d.length);
    } else if (type === 0x86dd && d.length >= off + 40) {
      const plen = d[off + 4] << 8 | d[off + 5];
      p.src = ip6(d, off + 8); p.dst = ip6(d, off + 24); ipProto = d[off + 6];
      // shortcut: IPv6 extension headers are not walked, so those packets count as 'Other'; fine for the IPv4 lab, walk them if IPv6 matters
      l4 = d.subarray(off + 40, plen ? Math.min(d.length, off + 40 + plen) : d.length);
    } else return p;

    if (ipProto === 6 && l4.length >= 20) {
      Object.assign(p, { proto: 'TCP', sport: l4[0] << 8 | l4[1], dport: l4[2] << 8 | l4[3], flags: l4[13], payload: l4.subarray(Math.max(20, (l4[12] >> 4) * 4)) });
    } else if (ipProto === 17 && l4.length >= 8) {
      Object.assign(p, { proto: 'UDP', sport: l4[0] << 8 | l4[1], dport: l4[2] << 8 | l4[3], payload: l4.subarray(8) });
    } else if (ipProto === 1 || ipProto === 58) p.proto = 'ICMP';
    return p;
  }

  // ---- names: DNS lookups and TLS server names ----

  const concat = (a, b) => { const r = new Uint8Array(a.length + b.length); r.set(a); r.set(b, a.length); return r; };

  // A DNS name at offset o, following compression pointers: [name, offset after it], or null if malformed.
  function dnsName(d, o) {
    const labels = [];
    let after = -1;
    for (let jumps = 0; o < d.length;) {
      const len = d[o];
      if (len === 0) return [labels.join('.').toLowerCase(), after < 0 ? o + 1 : after];
      if ((len & 0xc0) === 0xc0) {
        if (o + 1 >= d.length || ++jumps > 16) return null;
        if (after < 0) after = o + 2;
        o = (len & 0x3f) << 8 | d[o + 1];
      } else {
        if (len > 63 || o + 1 + len > d.length) return null;
        labels.push(latin1.decode(d.subarray(o + 1, o + 1 + len)));
        o += 1 + len;
      }
    }
    return null;
  }

  // A DNS message's question name, whether it is a response, and the A/AAAA addresses it answers with.
  function parseDns(d) {
    if (d.length < 12 || (d[4] << 8 | d[5]) !== 1) return null; // real queries carry exactly one question
    const q = dnsName(d, 12);
    if (!q || q[1] + 4 > d.length) return null;
    const res = { name: q[0], response: (d[2] & 0x80) !== 0, addrs: [] };
    let o = q[1] + 4;
    for (let i = 0, an = d[6] << 8 | d[7]; i < an; i++) {
      const n = dnsName(d, o);
      if (!n || n[1] + 10 > d.length) break;
      o = n[1];
      const type = d[o] << 8 | d[o + 1], rdlen = d[o + 8] << 8 | d[o + 9];
      o += 10;
      if (o + rdlen > d.length) break;
      if (type === 1 && rdlen === 4) res.addrs.push(ip4(d, o));
      if (type === 28 && rdlen === 16) res.addrs.push(ip6(d, o));
      o += rdlen;
    }
    return res;
  }

  // Server name in a TLS ClientHello: the name, null if this is not a ClientHello or it names no server,
  // undefined if the hello continues in the next segment.
  // shortcut: assumes the hello fits one TLS record, as browsers send it
  function tlsSni(d) {
    if (!d.length) return undefined;
    if (d[0] !== 0x16) return null;
    if (d.length < 9) return undefined;
    if (d[1] !== 3 || d[5] !== 1) return null;
    const end = 9 + (d[6] << 16 | d[7] << 8 | d[8]);
    if (end > 9 + 65536) return null;
    if (d.length < end) return undefined;
    let o = 43;                                      // past client_version (2) and random (32)
    if (o + 1 > end) return null;
    o += 1 + d[o];                                   // session id
    if (o + 2 > end) return null;
    o += 2 + (d[o] << 8 | d[o + 1]);                 // cipher suites
    if (o + 1 > end) return null;
    o += 1 + d[o];                                   // compression methods
    if (o + 2 > end) return null;
    const extEnd = Math.min(end, o + 2 + (d[o] << 8 | d[o + 1]));
    for (o += 2; o + 4 <= extEnd;) {
      const type = d[o] << 8 | d[o + 1], len = d[o + 2] << 8 | d[o + 3];
      o += 4;
      if (type === 0) { // server_name: list length (2), name type (1; 0 = host name), name length (2), name
        if (o + 5 > extEnd || d[o + 2] !== 0) return null;
        const n = d[o + 3] << 8 | d[o + 4];
        return o + 5 + n <= extEnd ? latin1.decode(d.subarray(o + 5, o + 5 + n)).toLowerCase() : null;
      }
      o += len;
    }
    return null;
  }

  // ---- analysis ----

  const lineMatch = (text, re) => text.split(/\r?\n/).find((l) => re.test(l));

  function analyze(input, buckets = 60) {
    const protocols = new Map(), hosts = new Map(), convs = new Map(), alerts = [], seen = new Set();
    const domains = new Map(), ipNames = new Map(); // domain -> device -> counts; server IP -> name from DNS answers
    const times = [], sizes = [], linktypes = new Set();
    let packets = 0, bytes = 0, skipped = 0, start = Infinity, end = -Infinity;

    const bump = (map, k, init) => { let v = map.get(k); if (!v) map.set(k, v = init()); return v; };
    const stat = (name, device, ts) => {
      const s = bump(bump(domains, name, () => new Map()), device, () => ({ lookups: 0, connections: 0, bytes: 0, first: ts, last: ts }));
      s.first = Math.min(s.first, ts); s.last = Math.max(s.last, ts);
      return s;
    };
    const raise = (id, a) => { // one alert per rule per conversation (or per host pair)
      const key = id + '|' + (a.conv || a.src + '>' + a.dst);
      if (seen.has(key)) return;
      seen.add(key);
      alerts.push({ id, ...RULES[id], ...a, evidence: a.evidence && a.evidence.slice(0, 240) });
    };

    function track(p) {
      const a = p.src + ':' + p.sport, b = p.dst + ':' + p.dport;
      const key = p.proto + ' ' + (a < b ? a + ' ' + b : b + ' ' + a);
      let c = convs.get(key);
      if (!c) {
        const synOnly = p.proto === 'TCP' && (p.flags & (SYN | ACK)) === SYN;
        const synAck = p.proto === 'TCP' && (p.flags & (SYN | ACK)) === (SYN | ACK);
        // The client is the SYN sender; without a handshake, the side on the higher (ephemeral) port.
        const srcIsClient = synOnly || (!synAck && p.sport >= p.dport);
        c = srcIsClient ? { client: p.src, cport: p.sport, server: p.dst, sport: p.dport }
                        : { client: p.dst, cport: p.dport, server: p.src, sport: p.sport };
        Object.assign(c, { key, proto: p.proto, service: SERVICES[c.sport] || '', packets: 0, bytes: 0, start: p.ts, end: p.ts,
          toServer: 0, toClient: 0, syn: false, synAck: false, rst: false, stream: [], kept: 0 });
        convs.set(key, c);
      }
      const toServer = p.src === c.client && p.sport === c.cport;
      c.packets++; c.bytes += p.len; c.end = Math.max(c.end, p.ts);
      if (p.proto === 'TCP') {
        if ((p.flags & (SYN | ACK)) === SYN) c.syn = true;
        if ((p.flags & (SYN | ACK)) === (SYN | ACK)) {
          c.synAck = true;
          const at = { ts: p.ts, src: c.client, dst: c.server + ':' + c.sport, conv: key };
          if (c.sport === 6200) raise('bdshell', { ...at, evidence: `${c.server}:6200 accepted a connection from ${c.client}` });
          if (c.sport === 4444) raise('port4444', { ...at, evidence: `${c.client} connected to ${c.server}:4444` });
        }
        if (p.flags & RST) c.rst = true;
      }
      if (!p.payload || !p.payload.length) return;
      const first = (toServer ? c.toServer : c.toClient) === 0;
      if (toServer) c.toServer += p.payload.length; else c.toClient += p.payload.length;
      if (p.proto === 'TCP' && toServer && c.sni === undefined) { // gather the client's first bytes until the hello's server name is readable
        c.hello = c.hello ? concat(c.hello, p.payload) : p.payload;
        const sni = tlsSni(c.hello);
        if (sni !== undefined || c.hello.length > 16384) { c.sni = sni || null; c.hello = undefined; }
      }
      if (p.proto === 'UDP' && c.sport === 53) {
        const dns = parseDns(p.payload);
        if (dns && !dns.response && !/\.(in-addr|ip6)\.arpa$/.test(dns.name)) stat(dns.name, c.client, p.ts).lookups++;
        if (dns) for (const ip of dns.addrs) ipNames.set(ip, dns.name);
      }
      const text = latin1.decode(p.payload);
      // shortcut: segments are kept in capture order with no TCP reassembly (retransmits repeat); fine for lab captures
      if (c.kept < STREAM_CAP) {
        const part = text.slice(0, STREAM_CAP - c.kept);
        c.stream.push({ toServer, ts: p.ts, text: part });
        c.kept += part.length;
      }
      inspect(c, p, toServer, first, text);
    }

    function inspect(c, p, toServer, first, text) {
      const hit = (id, evidence) => raise(id, { ts: p.ts, src: c.client, dst: c.server + ':' + c.sport, conv: c.key, evidence });
      if (c.sport === 6200) hit('bdshell', `Traffic on ${c.server}:6200`);
      if (toServer) {
        if (c.sport === 21) {
          const user = lineMatch(text, /^USER /);
          if (user && user.includes(':)')) hit('vsftpd', user);
          if (user) hit('cleartext', `FTP login as ${user.slice(5)}`); // the PASS line is never copied into an alert
        }
        if (c.sport === 23) hit('cleartext', 'Telnet session: keystrokes, including the password, are unencrypted');
        if (first && text.startsWith('AB;')) hit('unreal', lineMatch(text, /^AB;/));
        if (c.sport === 139 || c.sport === 445) {
          const t = text.replace(/\0/g, ''), i = t.indexOf('/=`'); // SMB usernames may be UTF-16LE
          if (i >= 0) hit('samba', t.slice(i, i + 160));
        }
      }
      const rootLine = lineMatch(text, /uid=0\(root\)/);
      if (rootLine) hit('rootout', rootLine);
      const rev = lineMatch(text, /\bnc(at)?\b.*\s-e\s|\b(ba)?sh -i\b|\/dev\/tcp\//);
      if (rev) hit('revshell', rev);
      const hash = lineMatch(text, /^[\w.-]+:\$\w{1,2}\$/);
      if (hash) hit('shadow', hash.replace(/(\$\w{1,2}\$)[^:]*/, '$1...')); // keep the hash itself out of the alert
    }

    for (const raw of readCapture(input)) {
      linktypes.add(raw.linktype);
      const p = decode(raw);
      if (!p) { skipped++; continue; }
      packets++; bytes += p.len;
      if (p.ts < start) start = p.ts;
      if (p.ts > end) end = p.ts;
      times.push(p.ts); sizes.push(p.len);
      const pr = bump(protocols, p.proto, () => ({ name: p.proto, packets: 0, bytes: 0 }));
      pr.packets++; pr.bytes += p.len;
      if (p.src) {
        const s = bump(hosts, p.src, () => ({ ip: p.src, sent: 0, recv: 0, packets: 0 }));
        const r = bump(hosts, p.dst, () => ({ ip: p.dst, sent: 0, recv: 0, packets: 0 }));
        s.sent += p.len; r.recv += p.len; s.packets++; if (r !== s) r.packets++;
      }
      if (p.sport !== undefined) track(p);
    }

    // Port scan: SYN probes that carried no data, from one host to many ports on another.
    const probes = new Map();
    for (const c of convs.values()) {
      if (!c.syn || c.toServer || c.toClient) continue;
      const pr = bump(probes, c.client + '>' + c.server, () => ({ src: c.client, dst: c.server, ports: new Set(), open: new Set(), ts: c.start, last: c.end }));
      pr.ports.add(c.sport);
      if (c.synAck) pr.open.add(c.sport);
      pr.ts = Math.min(pr.ts, c.start); pr.last = Math.max(pr.last, c.end);
    }
    for (const pr of probes.values()) {
      if (pr.ports.size < SCAN_PORTS) continue;
      const open = [...pr.open].sort((x, y) => x - y);
      raise('scan', { ts: pr.ts, src: pr.src, dst: pr.dst, evidence: `${pr.ports.size} ports probed in ${(pr.last - pr.ts).toFixed(1)}s, open: ${open.join(', ') || 'none'}` });
    }

    // Name each connection: its HTTPS server name, else the DNS answer that pointed at its server.
    // shortcut: a CDN address shared by several names gets the last one looked up; the server name wins when present
    for (const c of convs.values()) {
      c.hello = undefined;
      c.domain = c.sni || ipNames.get(c.server) || '';
      if (!c.domain || c.sport === 53) continue; // DNS traffic itself is counted as lookups
      const s = stat(c.domain, c.client, c.start);
      s.connections++; s.bytes += c.bytes; s.last = Math.max(s.last, c.end);
    }

    const services = new Map();
    for (const c of convs.values()) {
      const v = bump(services, c.proto + '/' + c.sport, () => ({ proto: c.proto, port: c.sport, name: c.service, conversations: 0, packets: 0, bytes: 0 }));
      v.conversations++; v.packets += c.packets; v.bytes += c.bytes;
    }

    const n = packets ? buckets : 0, span = Math.max(end - start, 1e-6);
    const timeline = Array.from({ length: n }, (_, i) => ({ t0: start + span * i / n, t1: start + span * (i + 1) / n, packets: 0, bytes: 0 }));
    times.forEach((t, i) => { const b = timeline[Math.min(n - 1, Math.floor((t - start) / span * n))]; b.packets++; b.bytes += sizes[i]; });

    const desc = (k) => (x, y) => y[k] - x[k];
    return {
      packets, bytes, skipped, start: packets ? start : 0, end: packets ? end : 0,
      linktypes: [...linktypes].map((l) => LINKTYPES[l] || 'link type ' + l),
      protocols: [...protocols.values()].sort(desc('packets')),
      hosts: [...hosts.values()].sort((x, y) => y.sent + y.recv - x.sent - x.recv),
      services: [...services.values()].sort(desc('bytes')),
      conversations: [...convs.values()].sort(desc('bytes')),
      domains: [...domains].map(([domain, byDevice]) => ({ domain, byDevice: Object.fromEntries(byDevice) })),
      timeline,
      alerts: alerts.sort((x, y) => x.ts - y.ts),
    };
  }

  // ---- Suricata eve.json ----

  const EVE_SEVERITY = { 1: 'critical', 2: 'serious' }; // 3 (low) and 4 (info) show as warnings

  // Suricata writes local time with a +HHMM offset and microseconds, which Date.parse does not read in every browser.
  function eveTime(s) {
    const m = /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(\.\d+)?(?:([+-])(\d\d):?(\d\d)|Z)?$/.exec(s || '');
    if (!m) return NaN;
    const offset = m[8] ? (m[8] === '-' ? -1 : 1) * (m[9] * 3600 + m[10] * 60) : 0;
    return Date.UTC(m[1], m[2] - 1, m[3], m[4], m[5], m[6]) / 1000 + (m[7] ? +m[7] : 0) - offset;
  }

  // Alerts from Suricata's eve.json (one JSON event per line): one per rule per connection, repeats folded into a count.
  // shortcut: IPv6 alerts won't link to a conversation (Suricata compresses addresses, ip6() doesn't); fine for the IPv4 lab
  function readEve(text) {
    const seen = new Map();
    let skipped = 0;
    for (const line of text.split('\n')) {
      if (!line.trim()) continue;
      let e;
      try { e = JSON.parse(line); } catch { skipped++; continue; } // e.g. a half-written last line while Suricata runs
      if (!e || e.event_type !== 'alert' || !e.alert) continue;
      const ts = eveTime(e.timestamp);
      if (Number.isNaN(ts)) { skipped++; continue; }
      const f = e.flow && e.flow.src_ip ? e.flow : e; // the flow section names the side that opened the connection
      const a = f.src_ip + ':' + f.src_port, b = f.dest_ip + ':' + f.dest_port;
      const conv = e.proto + ' ' + (a < b ? a + ' ' + b : b + ' ' + a); // same key analyze() gives the conversation
      const key = e.alert.signature_id + '|' + conv;
      const prev = seen.get(key);
      if (prev) { prev.count++; continue; }
      const mitre = e.alert.metadata && e.alert.metadata.mitre_technique_id;
      seen.set(key, {
        id: 'suricata', source: 'suricata', sid: e.alert.signature_id, count: 1, ts, conv,
        severity: EVE_SEVERITY[e.alert.severity] || 'warning', title: String(e.alert.signature || 'Suricata alert'),
        attack: Array.isArray(mitre) ? mitre[0] : undefined,
        evidence: String(e.payload_printable || e.alert.category || '').slice(0, 240),
        src: f.src_ip, dst: f.dest_port === undefined ? f.dest_ip : f.dest_ip + ':' + f.dest_port, hosts: [f.src_ip, f.dest_ip],
      });
    }
    return { alerts: [...seen.values()].sort((x, y) => x.ts - y.ts), skipped };
  }

  const api = { analyze, readCapture, readEve, SERVICES };
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.PcapAnalyzer = api;
})(globalThis);
