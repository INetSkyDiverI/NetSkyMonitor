// New detections: zoom on the source and show a card with the IP details.
// Every value comes from network traffic, so it is only ever set as text.
const NSMAlerts = (() => {
  const stage = shell.querySelector('.map-stage');
  const card = document.createElement('section');
  card.className = 'alert-card';
  card.hidden = true;
  card.setAttribute('role', 'dialog');
  card.setAttribute('aria-label', 'Avviso di rilevamento');
  stage.append(card);
  ['click', 'dblclick', 'wheel', 'mousedown', 'touchstart'].forEach(type =>
    card.addEventListener(type, e => e.stopPropagation()));

  const toggle = document.getElementById('autoAlerts');
  toggle.checked = localStorage.getItem('nsmAutoAlerts') !== 'off';
  toggle.onchange = () => localStorage.setItem('nsmAutoAlerts', toggle.checked ? 'on' : 'off');

  const ring = L.layerGroup().addTo(map);
  const shown = new Map();          // ip + type -> when it last raised an alert
  let latest = null, current = null, waiting = 0, busy = false;

  function element(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }
  function point(info) {
    if (info.lat != null && info.lon != null) return [info.lat, info.lon];
    const site = window.serverSite;
    return info.local && site ? [site.lat, site.lon] : null;
  }
  function focus(info) {
    ring.clearLayers();
    const target = point(info);
    if (!target) { window.nsmFocus = null; return; }
    window.nsmFocus = target;
    L.circleMarker(target, {radius: 22, color: Atlas.riskColor(info.risk), weight: 3, fill: false,
      className: 'alert-ring', interactive: false}).addTo(ring);
    map.stop();
    map.flyTo(target, Math.max(4, map.getMinZoom()), {duration: 1.1});
  }
  function close() {
    card.hidden = true;
    current = null;
    waiting = 0;
    window.nsmFocus = null;
    ring.clearLayers();
    map.stop();
    frameMap();
  }
  function when(value) {
    return value ? new Date(value).toLocaleString('it-IT') : '';
  }
  function details(info) {
    const rows = [
      ['IP', info.ip], ['Nome host', info.hostname], ['Provenienza', info.place],
      ['Coordinate', info.lat != null ? info.lat.toFixed(3) + ', ' + info.lon.toFixed(3) : ''],
      ['Precisione', info.radius ? 'circa ' + info.radius + ' km (stima GeoIP)' : ''],
      ['Operatore di rete', info.provider], ['Destinazione', info.destination],
      ['Rilevato', info.evidence], ['Pacchetti', info.packets || ''], ['Porte distinte', info.ports || ''],
      ['Percorso HTTP', info.http_path], ['Utente SSH', info.ssh_user],
      ['Accessi SSH falliti', info.ssh_failures || ''],
      ['Eventi registrati', info.count], ['Primo evento', when(info.first_seen)],
      ['Ultimo evento', when(info.last_seen)],
    ];
    const list = element('dl', 'alert-details');
    for (const [label, value] of rows) {
      if (value === '' || value == null) continue;
      list.append(element('dt', '', label), element('dd', '', String(value)));
    }
    return list;
  }
  function open(info, expanded, title) {
    current = {info, expanded};
    card.replaceChildren();
    card.style.setProperty('--level', Atlas.riskColor(info.risk));
    card.append(element('h2', '', title || 'Attacco rilevato'));
    const kind = /^[a-z_]+$/.test(info.attack) ? info.attack : 'unknown';
    card.append(element('span', 'badge badge-type ' + kind, info.attack_label));
    card.append(element('p', 'alert-ip', info.ip));
    card.append(element('p', 'alert-place', [info.place, info.risk, when(info.last_seen)].filter(Boolean).join(' · ')));
    const list = element('div', 'alert-body');
    NSMMeasures.render(list, info);
    list.append(element('h3', 'alert-data', 'Dati tecnici'), details(info));
    list.hidden = !expanded;
    card.classList.toggle('expanded', expanded);
    card.append(list);
    const actions = element('div', 'alert-actions');
    const more = element('button', 'btn primary', expanded ? 'Nascondi info' : 'Info');
    more.type = 'button';
    more.onclick = () => {
      list.hidden = !list.hidden;
      card.classList.toggle('expanded', !list.hidden);
      current.expanded = !list.hidden;
      more.textContent = list.hidden ? 'Info' : 'Nascondi info';
    };
    const link = element('a', 'btn', 'Tutti gli eventi');
    link.href = '/ip/' + encodeURIComponent(info.ip);
    const done = element('button', 'btn', 'Chiudi');
    done.type = 'button';
    done.onclick = close;
    actions.append(more, link, done);
    card.append(actions);
    if (waiting) card.append(element('p', 'alert-more', 'Altri nuovi avvisi: ' + waiting));
    card.hidden = false;
    focus(info);
  }
  async function show(ip) {
    try {
      const response = await fetch('/api/ip/' + encodeURIComponent(ip) + '/info', {cache: 'no-store'});
      if (response.ok) { waiting = 0; open(await response.json(), true, 'Informazioni sulla sorgente'); }
    } catch { /* The next click retries. */ }
  }
  async function poll() {
    if (busy || document.hidden) return;
    busy = true;
    try {
      const query = latest === null ? '' : '?after=' + latest;
      const response = await fetch('/api/alerts' + query, {cache: 'no-store'});
      if (!response.ok) return;
      const data = await response.json();
      latest = data.latest;
      if (!toggle.checked) return;
      const now = Date.now();
      const fresh = data.events.filter(info => {
        const key = info.ip + '|' + info.attack;
        if (now - (shown.get(key) || 0) < 60000) return false;
        shown.set(key, now);
        return true;
      });
      if (!fresh.length) return;
      if (current?.expanded) {          // do not replace details being read
        waiting += fresh.length;
        let note = card.querySelector('.alert-more');
        if (!note) card.append(note = element('p', 'alert-more'));
        note.textContent = 'Altri nuovi avvisi: ' + waiting;
      } else {
        waiting = fresh.length - 1;
        open(fresh[0], false, /scan|sweep/.test(fresh[0].attack) ? 'Scansione rilevata' : 'Attacco rilevato');
      }
    } catch { /* Server restarting: try again. */ } finally { busy = false; }
  }
  window.addEventListener('keydown', e => { if (e.key === 'Escape' && !card.hidden) close(); });
  poll();
  setInterval(poll, 3000);
  return {show, close};
})();
