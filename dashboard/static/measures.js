// Explanation first, then the measures (timed, automatic, manual). Text only, never HTML.
const NSMMeasures = (() => {
  function element(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }
  function button(text, action, className) {
    const node = element('button', 'btn ' + (className || ''), text);
    node.type = 'button';
    node.onclick = action;
    return node;
  }
  async function send(body) {
    const response = await fetch('/api/mitigation', {method:'POST',
      headers:{'Content-Type':'application/json', 'X-NSM-Action':'mitigation'}, body:JSON.stringify(body)});
    const result = await response.json();
    if (!response.ok) throw Error(result.error || response.status);
    return result;
  }
  function render(container, info) {
    const box = element('div', 'measures');
    box.append(element('h3', '', 'Cosa sta succedendo'), element('p', '', info.explanation));
    box.append(element('h3', '', 'Cosa fare'));
    if (info.check) box.append(element('p', '', info.check));
    const area = element('div', '', 'Lettura dello stato…');
    box.append(area);
    container.append(box);

    async function load(message) {
      let state;
      try {
        state = await (await fetch('/api/mitigation?ip=' + encodeURIComponent(info.ip), {cache:'no-store'})).json();
      } catch { area.textContent = 'Stato del blocco non disponibile.'; return; }
      area.replaceChildren();
      if (message) area.append(element('p', 'measure-result', message));
      const act = async (body, question, success) => {
        if (question && !window.confirm(question)) return;
        try { await send(body); await load(success); }
        catch (error) { await load('Non riuscito: ' + error.message); }
      };
      if (state.protected) {
        area.append(element('p', 'measure-note', 'Blocco non proposto. ' + state.protected + ': controlla il dispositivo di persona.'));
      } else {
        area.append(element('h4', '', 'A tempo (si rimuove da solo)'));
        if (!state.can_apply) {
          area.append(element('p', 'measure-note', 'Per applicare il blocco la dashboard va avviata con sudo. Puoi usare i comandi manuali.'));
        } else {
          if (state.blocked) area.append(element('p', 'measure-result',
            state.seconds ? 'Bloccato ora, ancora ' + Math.ceil(state.seconds/60) + ' minuti.' : 'Bloccato ora.'));
          const row = element('div', 'alert-actions');
          for (const [minutes, label] of [[15,'Blocca 15 min'], [60,'Blocca 1 ora'], [1440,'Blocca 24 ore']]) {
            row.append(button(label, () => act({action:'block', ip:info.ip, minutes},
              'Bloccare ' + info.ip + ' per ' + label.replace('Blocca ','') + '?', 'Blocco applicato.'), 'danger'));
          }
          if (state.blocked) row.append(button('Sblocca', () => act({action:'unblock', ip:info.ip}, '', 'Sbloccato.')));
          area.append(row);
        }
      }
      area.append(element('h4', '', 'Automatico'));
      const label = element('label', 'measure-auto');
      const check = element('input');
      check.type = 'checkbox';
      check.checked = state.auto;
      check.disabled = !state.can_apply;
      const select = element('select');
      for (const [minutes, text] of [[15,'15 min'], [60,'1 ora'], [1440,'24 ore']]) {
        const option = element('option', '', text);
        option.value = minutes;
        option.selected = minutes === state.minutes;
        select.append(option);
      }
      select.disabled = !state.can_apply;
      const change = () => act({action:'auto', auto:check.checked, minutes:Number(select.value)},
        check.checked && !state.auto ? 'Attivare il blocco automatico? Ogni nuova sorgente esterna con rischio alto o critico verrà bloccata a tempo, senza chiedere conferma.' : '',
        check.checked ? 'Blocco automatico attivo.' : 'Blocco automatico spento.');
      check.onchange = change;
      select.onchange = change;
      label.append(check, element('span', '', 'Blocca da solo le nuove sorgenti (rischio alto o critico) per '), select);
      area.append(label);
      if (!state.protected) {
        const command = info.ip.includes(':') ? 'ip6tables' : 'iptables';
        const manual = element('details');
        manual.append(element('summary', '', 'Manuale (comandi da copiare)'),
          element('pre', '', '# blocca fino al riavvio\nsudo ' + command + ' -I INPUT -s ' + info.ip + ' -j DROP\n\n# sblocca\nsudo ' + command + ' -D INPUT -s ' + info.ip + ' -j DROP'));
        area.append(manual);
      }
    }
    load();
  }
  return {render};
})();
