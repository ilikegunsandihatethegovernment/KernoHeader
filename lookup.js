(function (root) {
  'use strict';

  async function txt(name) {
    const res = await fetch('https://cloudflare-dns.com/dns-query?type=TXT&name=' + encodeURIComponent(name), {
      headers: { accept: 'application/dns-json' }, credentials: 'omit', referrerPolicy: 'no-referrer'
    });
    if (!res.ok) throw new Error('DNS lookup failed');
    const json = await res.json();
    if (json.Status !== 0 && json.Status !== 3) throw new Error('DNS lookup failed');
    return (json.Answer || []).filter(a => a.type === 16).map(a => {
      const parts = a.data.match(/"(?:\\.|[^"\\])*"/g);
      return parts ? parts.map(p => p.slice(1, -1).replace(/\\(.)/g, '$1')).join('') : a.data;
    });
  }

  const tags = s => Object.fromEntries(s.split(';').filter(p => p.includes('=')).map(p => {
    const i = p.indexOf('=');
    return [p.slice(0, i).trim(), p.slice(i + 1).trim()];
  }));
  const bytes = b64 => Uint8Array.from(atob(b64.replace(/\s/g, '')), c => c.charCodeAt(0));

  async function dmarcPolicy(domain) {
    const labels = domain.split('.');
    // Walk up toward the parent domain, never querying a bare top-level domain.
    for (let i = 0; i < labels.length - 1; i++) {
      const at = labels.slice(i).join('.');
      const rec = (await txt('_dmarc.' + at)).find(r => /^v=DMARC1\s*(;|$)/.test(r));
      if (rec) {
        const t = tags(rec);
        return { at, policy: (i && t.sp) || t.p || 'none' };
      }
    }
    return null;
  }

  function rawHeaders(text) {
    const list = [];
    for (const line of text.replace(/^\s+/, '').split(/\r\n|\r|\n/)) {
      if (line === '') break;
      if (/^[ \t]/.test(line) && list.length) list[list.length - 1] += '\r\n' + line;
      else if (/^[!-9;-~]+:/.test(line)) list.push(line);
    }
    return list;
  }

  // RFC 6376 "relaxed" header canonicalization.
  function relaxed(h) {
    const i = h.indexOf(':');
    return h.slice(0, i).toLowerCase() + ':' + h.slice(i + 1).replace(/\r\n/g, '').replace(/[ \t]+/g, ' ').trim();
  }
  const nameOf = h => h.slice(0, h.indexOf(':')).toLowerCase();

  // Checks the signature over the headers. The body is not pasted, so it is not checked.
  async function verify(sig, headers) {
    const value = sig.slice(sig.indexOf(':') + 1).replace(/\r\n/g, '');
    const t = tags(value);
    const out = { domain: (t.d || '').toLowerCase(), ok: false };
    const alg = (t.a || '').toLowerCase();
    if (!t.d || !t.s || !t.h || !t.b) return { ...out, why: 'the signature is incomplete' };
    if (alg !== 'rsa-sha256' && alg !== 'ed25519-sha256') return { ...out, why: 'unsupported algorithm ' + alg };
    const signed = t.h.split(':').map(n => n.trim().toLowerCase());
    if (!signed.includes('from')) return { ...out, why: 'it does not cover the From address' };

    const record = (await txt(`${t.s}._domainkey.${t.d}`)).map(tags).find(r => r.p !== undefined);
    if (!record || !record.p) return { ...out, why: 'its public key is no longer published' };

    const canon = (t.c || 'simple').split('/')[0] === 'relaxed' ? relaxed : h => h;
    const used = new Set();
    let data = '';
    for (const name of signed) {
      for (let i = headers.length - 1; i >= 0; i--) {
        if (!used.has(i) && headers[i] !== sig && nameOf(headers[i]) === name) {
          used.add(i);
          data += canon(headers[i]) + '\r\n';
          break;
        }
      }
    }
    data += canon(sig.replace(/([:;][ \t\r\n]*b[ \t\r\n]*=)[^;]*/, '$1'));

    try {
      let message = new TextEncoder().encode(data);
      const ed = alg === 'ed25519-sha256';
      const algo = ed ? { name: 'Ed25519' } : { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
      const key = await crypto.subtle.importKey(ed ? 'raw' : 'spki', bytes(record.p), algo, false, ['verify']);
      if (ed) message = await crypto.subtle.digest('SHA-256', message);
      out.ok = await crypto.subtle.verify(algo, key, bytes(t.b), message);
      if (!out.ok) out.why = 'the headers don’t match it (they may have been changed, including while copying)';
    } catch (e) {
      out.why = 'this browser couldn’t process the key';
    }
    return out;
  }

  async function lookup(text, fromDomain) {
    const headers = rawHeaders(text);
    const signatures = headers.filter(h => nameOf(h) === 'dkim-signature').slice(0, 5);
    const [dmarc, dkim] = await Promise.all([
      dmarcPolicy(fromDomain),
      Promise.all(signatures.map(s => verify(s, headers)))
    ]);
    return { dmarc, dkim };
  }

  root.lookup = lookup;
})(typeof window === 'undefined' ? globalThis : window);
