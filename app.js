'use strict';
const input = document.getElementById('input');
const out = document.getElementById('out');

// textContent only: header text is never treated as HTML.
function add(parent, tag, text, cls) {
  const el = document.createElement(tag);
  if (text) el.textContent = text;
  if (cls) el.className = cls;
  parent.appendChild(el);
  return el;
}

function render(r) {
  out.textContent = '';
  if (r.error) return add(out, 'p', r.error, 'warn');

  const verdict = { good: 'No warning signs found.', warn: 'Be careful.', bad: 'Suspicious. Don’t click or reply yet.' };
  add(out, 'p', verdict[r.worst], 'verdict ' + r.worst);
  add(out, 'p', `From: ${r.from.name ? r.from.name + ' — ' : ''}${r.from.address || 'unknown'}`, 'dim');
  if (r.subject) add(out, 'p', 'Subject: ' + r.subject, 'dim');

  add(out, 'h2', 'Is it from who it says?');
  add(out, 'p', r.summary);
  if (r.results.length) {
    add(out, 'p', r.results.map(x => `${x.method.toUpperCase()}: ${x.result}${x.domain ? ' (' + x.domain + ')' : ''}`).join(', '), 'dim');
    add(out, 'p', `Reported by ${r.server || 'the receiving server'}. This is only reliable if that is your email provider.`, 'dim');
  }

  add(out, 'h2', 'Where did it come from?');
  if (r.providerIP) add(out, 'p', 'IP address that handed it to your provider: ' + r.providerIP);
  if (!r.hops.length) add(out, 'p', 'No delivery path in these headers.');
  else {
    const list = add(out, 'ol');
    for (const h of r.hops) {
      let text = `${h.from || 'Unknown sender'} → ${h.by || 'unknown server'}`;
      if (h.ip) text += `, IP ${h.ip}${h.private ? ' (private network)' : ''}`;
      if (!isNaN(h.time)) text += `, ${new Date(h.time).toLocaleString()}`;
      if (h.delay >= 60) text += ` (${Math.round(h.delay / 60)} min after previous step)`;
      add(list, 'li', text);
    }
    add(out, 'p', 'Oldest step first. Early steps can be forged by the sender.', 'dim');
  }

  add(out, 'h2', 'Is anything shady?');
  if (!r.flags.length) return add(out, 'p', 'No mismatches found. Still check links before tapping them.');
  const ul = add(out, 'ul');
  for (const f of r.flags) add(ul, 'li', f.msg, f.level === 'note' ? 'dim' : f.level);
}

function offerLookup(text, domain) {
  const box = add(out, 'div');
  add(box, 'h2', 'Double-check it');
  add(box, 'p', 'Asks Cloudflare DNS for public records. It sends domain names and signing key labels, not your headers.', 'dim');
  const button = add(box, 'button', 'Look up', 'plain');
  const result = add(box, 'div');
  button.onclick = async () => {
    button.disabled = true;
    result.textContent = 'Looking up…';
    try {
      const { dmarc, dkim } = await lookup(text, domain);
      result.textContent = '';
      add(result, 'p', dmarc
        ? `${dmarc.at} publishes a DMARC policy of “${dmarc.policy}”.` + (dmarc.policy === 'none' ? ' It does not ask providers to block fakes.' : '')
        : `${domain} publishes no DMARC policy, so it is easier to impersonate.`);
      if (!dkim.length) add(result, 'p', 'No DKIM signature to verify.');
      for (const s of dkim) {
        const match = s.domain === domain || domain.endsWith('.' + s.domain) || s.domain.endsWith('.' + domain);
        add(result, 'p', s.ok
          ? `Signature from ${s.domain} verified on this device.` + (match ? ' It matches the From address.' : ' It does not match the From address.')
          : `Couldn’t verify the signature from ${s.domain || 'an unknown domain'}: ${s.why}.`,
          s.ok && match ? 'good' : 'warn');
      }
      add(result, 'p', 'This checks signed headers only, not the message body. DMARC records are today’s, not necessarily those at delivery.', 'dim');
      button.remove();
    } catch (e) {
      result.textContent = 'Lookup failed. Check your connection and try again.';
      button.disabled = false;
    }
  };
}

document.getElementById('check').onclick = () => {
  if (!input.value.trim()) return render({ error: 'Paste some headers first.' });
  const text = input.value;
  const report = analyze(text);
  render(report);
  if (!report.error && report.from.domain) offerLookup(text, report.from.domain);
  out.scrollIntoView({ block: 'start' });
};
input.oninput = () => { out.textContent = ''; };
document.getElementById('clear').onclick = () => { input.value = ''; out.textContent = ''; input.focus(); };
