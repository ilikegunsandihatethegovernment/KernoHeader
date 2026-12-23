(function (root) {
  'use strict';

  function readHeaders(text) {
    const list = [];
    const lines = text.replace(/^\s+/, '').split(/\r\n|\r|\n/);
    for (const line of lines) {
      if (line === '') break; // end of headers, the body follows
      if (/^[ \t]/.test(line) && list.length) {
        list[list.length - 1].value += ' ' + line.trim();
        continue;
      }
      const m = line.match(/^([!-9;-~]+):[ \t]*(.*)$/);
      if (m) list.push({ name: m[1].toLowerCase(), value: m[2].trim() });
    }
    return list;
  }

  // Drops (comments) and hides quoted text so neither can fake a result.
  function strip(s) {
    let out = '', depth = 0, quoted = false;
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (c === '\\' && (quoted || depth)) { i++; continue; }
      if (quoted) { if (c === '"') quoted = false; continue; }
      if (depth) { if (c === '(') depth++; else if (c === ')') depth--; continue; }
      if (c === '"') { quoted = true; out += 'q'; }
      else if (c === '(') { depth = 1; out += ' '; }
      else out += c;
    }
    return out;
  }

  function decodeWords(s) {
    return s.replace(/(\?=)\s+(?==\?)/g, '$1').replace(/=\?([^?*]+)(?:\*[^?]*)?\?([bq])\?([^?]*)\?=/gi, (all, charset, enc, data) => {
      try {
        const bin = enc.toLowerCase() === 'b'
          ? atob(data)
          : data.replace(/_/g, ' ').replace(/=([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
        return new TextDecoder(charset).decode(Uint8Array.from(bin, c => c.charCodeAt(0)));
      } catch (e) { return all; }
    });
  }

  const domainOf = a => a && a.includes('@') ? a.slice(a.lastIndexOf('@') + 1).toLowerCase().replace(/[>.\s]+$/, '') : '';
  // Strict on purpose: same domain, or one is a subdomain of the other.
  const aligned = (a, b) => !!a && !!b && a.includes('.') && b.includes('.') && (a === b || a.endsWith('.' + b) || b.endsWith('.' + a));

  function parseAddress(value) {
    const bare = strip(value || '');
    const angled = [...bare.matchAll(/<([^<>]*)>/g)].map(m => m[1].trim());
    const found = angled.length ? angled : (bare.match(/[^\s<>,;:]+@[^\s<>,;:]+/g) || []);
    const address = found[0] || '';
    const lt = (value || '').lastIndexOf('<');
    const name = lt > 0 ? decodeWords(value.slice(0, lt)).replace(/["\\]/g, '').trim() : '';
    return { address, domain: domainOf(address), name, count: found.length };
  }

  function authResults(headers) {
    // Only the topmost block is used. Lower ones may have been written by the sender.
    const start = headers.findIndex(h => h.name === 'authentication-results');
    const results = [];
    if (start < 0) return { results, server: '' };
    const serverOf = v => { const s = strip(v).split(';')[0].trim().split(/\s+/)[0]; return s.includes('=') ? '' : s.toLowerCase(); };
    const server = serverOf(headers[start].value);
    const family = s => s.split('.').slice(-2).join('.');
    for (let i = start; i < headers.length && headers[i].name === 'authentication-results'; i++) {
      if (i > start && (!server || family(serverOf(headers[i].value)) !== family(server))) break;
      for (const part of strip(headers[i].value).split(';')) {
        const m = part.match(/^\s*(spf|dkim|dmarc)\s*=\s*([a-z]+)/i);
        if (!m) continue;
        const prop = key => (part.match(new RegExp('\\b' + key + '\\s*=\\s*([^\\s;]+)', 'i')) || [])[1] || '';
        const method = m[1].toLowerCase();
        const id = method === 'spf' ? prop('smtp\\.mailfrom') || prop('smtp\\.helo')
          : method === 'dkim' ? prop('header\\.d') || prop('header\\.i')
          : prop('header\\.from');
        results.push({ method, result: m[2].toLowerCase(), domain: id.includes('@') ? domainOf(id) : id.toLowerCase() });
      }
    }
    return { results, server };
  }

  function isIP(s) {
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(s)) return s.split('.').every(n => +n < 256);
    return /^[0-9a-f:.]+$/i.test(s) && s.split(':').length > 2;
  }
  const isPrivate = ip => /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::1$|f[cd][0-9a-f]{2}:|fe80:)/i.test(ip);

  function parseHop(value) {
    const semi = value.lastIndexOf(';');
    const info = semi < 0 ? value : value.slice(0, semi);
    const time = semi < 0 ? NaN : Date.parse(value.slice(semi + 1).replace(/\([^)]*\)/g, '').trim());
    // Blank out comments, keeping positions, to find the real "by".
    let depth = 0, flat = '';
    for (const c of info) {
      if (c === '(') depth++;
      flat += depth ? ' ' : c;
      if (c === ')' && depth) depth--;
    }
    const at = flat.search(/(^|\s)by\s/i);
    const fromPart = at < 0 ? info : info.slice(0, at);
    const from = (flat.match(/^\s*from\s+(\S+)/i) || [])[1] || '';
    const by = (flat.match(/(?:^|\s)by\s+(\S+)/i) || [])[1] || '';
    let ip = '';
    for (const m of fromPart.matchAll(/[\[(]\s*(?:IPv6:)?([0-9a-f:.]+)\s*[\])]/gi)) {
      if (isIP(m[1])) { ip = m[1]; if (m[0][0] === '[') break; }
    }
    return { from, by, ip, time, private: isPrivate(ip) };
  }

  function providerIP(headers) {
    for (const h of headers) {
      if (h.name !== 'received-spf' && h.name !== 'authentication-results') continue;
      const m = h.value.match(/client-ip=([0-9a-f:.]+)/i) || h.value.match(/sender IP is ([0-9a-f:.]+)/i) || h.value.match(/designates ([0-9a-f:.]+) as/i);
      if (m && isIP(m[1])) return m[1];
    }
    return '';
  }

  function analyze(text) {
    const headers = readHeaders(text);
    const all = n => headers.filter(h => h.name === n).map(h => h.value);
    const froms = all('from');
    if (!froms.length) return { error: 'No “From” header found. Paste the full raw headers, starting from the first line.' };

    const from = parseAddress(froms[0]);
    const { results, server } = authResults(headers);
    const flags = [];
    const flag = (level, msg) => flags.push({ level, msg });

    if (froms.length > 1 || from.count > 1) flag('bad', 'There is more than one From header or address. Your mail app may show a different one from the one checked.');
    if (!from.domain) flag('bad', 'The From address is missing or malformed.');

    const dmarcs = results.filter(r => r.method === 'dmarc');
    const foreign = dmarcs.some(r => r.domain && r.domain !== from.domain);
    const dmarc = foreign ? undefined : (dmarcs.find(r => r.result === 'fail') || dmarcs.find(r => r.result === 'pass'));
    if (foreign) flag('warn', 'The DMARC result is for a different domain than the From address.');
    const passed = m => results.find(r => r.method === m && r.result === 'pass' && aligned(r.domain, from.domain));
    const via = passed('dkim') ? 'DKIM signature' : passed('spf') ? 'SPF server check' : '';

    let status = 'unknown', summary;
    if (dmarc && dmarc.result === 'fail') {
      status = 'fail';
      summary = `Failed. ${from.domain} could not be confirmed as the sender (DMARC failed). Treat it as spoofed unless you can confirm it another way.`;
    } else if (from.domain && froms.length === 1 && from.count === 1 && ((dmarc && dmarc.result === 'pass') || via)) {
      status = 'pass';
      summary = `Yes, it was sent with the authority of ${from.domain} (${dmarc && dmarc.result === 'pass' ? 'DMARC' : via} passed). This doesn’t prove the message is safe or who typed it.`;
    } else {
      summary = results.length
        ? `Not proven. Nothing that passed is tied to ${from.domain || 'the From address'}.`
        : 'Can’t tell. These headers contain no authentication results.';
    }

    const reply = all('reply-to').length ? parseAddress(all('reply-to')[0]) : null;
    if (reply && reply.domain && reply.domain !== from.domain)
      flag(aligned(reply.domain, from.domain) ? 'note' : 'warn', `Replies go to ${reply.address}, not to ${from.domain}.`);
    const bounce = parseAddress(all('return-path')[0]);
    if (bounce.domain && !aligned(bounce.domain, from.domain))
      flag('note', `Bounces go to ${bounce.domain}. This is common with mailing services.`);
    const shown = from.name.match(/[\w.+-]+@([\w-]+(?:\.[\w-]+)+)/);
    if (shown && !aligned(shown[1].toLowerCase(), from.domain))
      flag('bad', `The sender name shows ${shown[0]}, but the real address is ${from.address}.`);
    for (const d of new Set([from.domain, reply && reply.domain].filter(Boolean)))
      if (/(^|\.)xn--|[^\x00-\x7f]/.test(d)) flag('warn', `${d} uses international characters, which can imitate other domains.`);

    const hops = all('received').reverse().map(parseHop);
    hops.forEach((h, i) => {
      const prev = i ? hops[i - 1].time : NaN;
      h.delay = Math.round((h.time - prev) / 1000);
    });

    const worst = flags.some(f => f.level === 'bad') || status === 'fail' ? 'bad'
      : status !== 'pass' || flags.some(f => f.level === 'warn') ? 'warn' : 'good';

    return {
      from, subject: decodeWords(all('subject')[0] || ''), status, summary, worst,
      results, server, flags, hops, providerIP: providerIP(headers)
    };
  }

  root.analyze = analyze;
})(typeof window === 'undefined' ? globalThis : window);
