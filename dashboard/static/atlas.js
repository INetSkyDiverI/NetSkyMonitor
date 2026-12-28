// Local, equirectangular map. Source locations are estimates, endpoints are illustrative.
const Atlas = (() => {
  const demo = [[40.71,-74], [51.51,-0.13], [-23.55,-46.63], [35.68,139.69], [1.35,103.82]];
  const world = [[-58,-178], [79,178]];
  const palette = window.attackColors || {};
  function hue(kind) { return palette[kind] || '#88c6e8'; }
  // Lines and origin dots follow the risk level, same colours as the level filter.
  const levels = {low:'#35c46f', medium:'#f5d30f', high:'#ff7a1a', critical:'#ff2d46'};
  const order = Object.keys(levels);
  const origin = p => p.lat + ',' + p.lon;
  function riskColor(risk) { return levels[String(risk || '').toLowerCase()] || levels.low; }
  // Highest level seen at each origin, so a dot and all its lines share one colour.
  function worstByOrigin(points) {
    const worst = new Map();
    for (const p of points) {
      const risk = String(p.risk || 'low').toLowerCase();
      if (!worst.has(origin(p)) || order.indexOf(risk) > order.indexOf(worst.get(origin(p)))) worst.set(origin(p), risk);
    }
    return p => riskColor(worst.get(origin(p)) || p.risk);
  }

  function create(id, interactive) {
    const map = L.map(id, {
      crs: L.CRS.EPSG4326, zoomSnap: 0.1, minZoom: -2, maxZoom: 8,
      zoomControl: interactive, dragging: interactive, scrollWheelZoom: interactive,
      doubleClickZoom: interactive, touchZoom: interactive, keyboard: interactive,
      boxZoom: interactive, attributionControl: false
    });
    function center() {
      const size = map.getSize();
      // The splash map covers a landscape screen completely; elsewhere the whole world fits.
      if (id === 'introMap' && size.x > size.y) {
        map.options.zoomSnap = 0;
        const zoom = Math.log2(Math.max(size.y/180, size.x/360) * 180/256);
        map.setView([0, 0], zoom, {animate: false});
      } else map.fitBounds(world, {animate: false, padding: [6, 8]});
    }
    center();
    map.createPane('land').style.zIndex = 240;
    fetch('/static/vendor/land.json').then(r => r.json()).then(data => {
      L.geoJSON(data, {pane:'land', interactive:false, smoothFactor:0.35,
        style:{color:'#367093', weight:0.8, fillColor:'#153957', fillOpacity:1}}).addTo(map);
    }).catch(() => document.getElementById(id).classList.add('land-error'));
    new ResizeObserver(() => {
      map.invalidateSize();
      if (!interactive) center();
    }).observe(map.getContainer());
    return map;
  }

  function animate(group, points, destination, simulated) {
    group.clearLayers();
    const targets = new Map();
    const colorOf = worstByOrigin(points);
    let paths = 0;
    points.forEach((point,index) => {
      const color = colorOf(point);
      const target = point.target;
      const end = target ? [target.lat,target.lon] : destination;
      if (end) targets.set(target?.ip || 'manual', {target, end});
      if (point.lat == null || point.lon == null) return;
      const start = [point.lat,point.lon];
      if (simulated || point.preview) {
        L.circleMarker(start,{color, radius:4, weight:2,fillOpacity:.9, interactive:false}).addTo(group);
      }
      if (!end || (point.lat === end[0] && point.lon === end[1])) return;
      paths++;
      const lift = Math.min(37,Math.abs(point.lon-end[1])*.21);
      const path = Array.from({length:65}, (_,i) => {
        const f = i/64;
        return [point.lat + (end[0]-point.lat)*f + 4*lift*f*(1-f), point.lon + (end[1]-point.lon)*f];
      });
      L.polyline(path,{color,weight:1.2,opacity:.28,interactive:false}).addTo(group);
      // Comet: three overlaid strokes sharing one head give a tapered, fading tail.
      for (const [length,weight,opacity,tone] of [[30,1.6,.35,color],[16,2.6,.7,color],[5,3.4,1,color],[1.4,2,1,'#ffffff']]) {
        const beam = L.polyline(path,{color:tone,opacity,weight,lineCap:'butt',className:'flow-line',
          interactive:false}).addTo(group).getElement();
        beam.setAttribute('pathLength','100');
        beam.style.setProperty('--len', length);
        beam.style.setProperty('--beam', color);
        beam.style.animationDelay = -((index*.47) % 2.6)+'s';
      }
    });
    for (const {target,end} of targets.values()) {
      if (target?.radius && !points[0]?.preview) {
        L.circle(end,{radius:target.radius*1000,color:'#6af2d7',fillOpacity:.09,weight:1,
          dashArray:'3 5',interactive:false}).addTo(group);
      }
      const pin = L.circleMarker(end,{color:'#74ffda',fillColor:'#0b2433',weight:3,
        fillOpacity:1,radius:7,interactive:!points[0]?.preview,className:'target-ring'}).addTo(group);
      const text = document.createElement('span');
      text.textContent = target ? [target.ip, target.label, target.method,
        target.radius ? 'Raggio stimato ' + target.radius + ' km' : ''].filter(Boolean).join(' · ')
        : simulated ? 'Demo · Roma' : 'Posizione del server';
      pin.bindTooltip(text);
    }
    return {paths, targets:targets.size};
  }

  function savedPoint() {
    try {
      const pair = JSON.parse(localStorage.getItem('nsmDestination'));
      if (Array.isArray(pair) && pair.length === 2 && pair.every(Number.isFinite)
          && Math.abs(pair[0]) <= 90 && Math.abs(pair[1]) <= 180) return pair;
    } catch { /* Storage may be disabled. */ }
    // No manual point: use the automatically detected server position.
    const site = window.serverSite;
    return site ? [site.lat, site.lon] : null;
  }

  function preview(id) {
    const map = create(id, false);
    const group = L.layerGroup().addTo(map);
    let last, lastLabel;
    return (sources = []) => {
      const demoMode = id === 'introMap' || !sources.length;
      const points = demoMode ? demo.map(([lat,lon],i) =>
        ({lat, lon, attack:['nmap_scan','ssh_spray','http_flood','ddos','web_attack'][i],
          risk:['low','medium','high','critical','high'][i]})) : sources;
      const endpoint = demoMode ? [41.9,12.5] : savedPoint();
      const key = JSON.stringify([points,endpoint]);
      if (key === last) return lastLabel;
      last = key;
      const {paths,targets} = animate(group, points.map(p => ({...p, preview:true})), endpoint, demoMode);
      lastLabel = demoMode ? 'Demo · cinque origini simulate verso Roma · nessun punto GeoIP disponibile'
        : paths + ' percorsi illustrativi · ' + targets + ' destinazioni in mappa' +
          (endpoint ? ' · destinazioni locali sulla posizione del server' : ' · solo posizioni disponibili');
      return lastLabel;
    };
  }
  return {hue, riskColor, worstByOrigin, create, animate, preview, demo, world, savedPoint};
})();
