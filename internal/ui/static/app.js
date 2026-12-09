(function () {
  const $ = (id) => document.getElementById(id);
  let activeTab = 'heartbeats';
  let catalog = [];

  function toast(msg) {
    const el = $('toast');
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(el._t);
    el._t = setTimeout(() => el.classList.add('hidden'), 3200);
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
      ...opts,
    });
    if (res.status === 401) {
      $('login-modal').classList.remove('hidden');
      throw new Error('Authentication required');
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || 'HTTP ' + res.status);
    return data;
  }

  function esc(s) {
    return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  function updateThemeBtn() {
    const isDark = document.documentElement.classList.contains('dark');
    $('btn-theme').textContent = isDark ? 'Light' : 'Dark';
  }

  $('btn-theme').addEventListener('click', () => {
    const next = !document.documentElement.classList.contains('dark');
    document.documentElement.classList.toggle('dark', next);
    document.documentElement.dataset.theme = next ? 'dark' : 'light';
    document.documentElement.style.colorScheme = next ? 'dark' : 'light';
    try { localStorage.setItem('g1_heartbeat_theme', next ? 'dark' : 'light'); } catch (_) {}
    updateThemeBtn();
  });
  updateThemeBtn();

  document.querySelectorAll('.nav-tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      activeTab = btn.dataset.tab;
      document.querySelectorAll('.nav-tab').forEach((b) => b.classList.toggle('active', b === btn));
      ['heartbeats', 'delegations', 'connectors', 'grants', 'evidence'].forEach((t) => {
        $('tab-' + t).classList.toggle('hidden', t !== activeTab);
      });
    });
  });

  async function loadAll() {
    try {
      const me = await api('/v1/auth/me');
      $('pill-user').textContent = `${me.email} (${me.role})`;
      $('login-modal').classList.add('hidden');

      const [ov, hbs, ags, dels, cls, cat, conns, rscheds, rissues, grs, evs, sinks] = await Promise.all([
        api('/v1/overview'),
        api('/v1/heartbeats'),
        api('/v1/agents'),
        api('/v1/delegations'),
        api('/v1/standing-classes'),
        api('/v1/connectors/catalog'),
        api('/v1/connectors'),
        api('/v1/roster/schedules'),
        api('/v1/roster/issues'),
        api('/v1/grants'),
        api('/v1/evidence?limit=100'),
        api('/v1/evidence/destinations'),
      ]);

      // KPIs & utility bar
      $('kpi-fresh').innerHTML = `${ov.fresh_heartbeats} <span class="kpi-sub">/ ${ov.total_heartbeats} tracked</span>`;
      $('kpi-grants').innerHTML = `${ov.active_grants} <span class="kpi-sub">active</span>`;
      $('kpi-connectors').innerHTML = `${ov.configured_connectors} <span class="kpi-sub">/ ${ov.catalog_connectors} catalog</span>`;
      $('kpi-evidence').innerHTML = `${ov.evidence_total} <span class="kpi-sub">${ov.evidence_valid ? 'verified' : 'TAMPERED'}</span>`;
      $('pill-key').textContent = `Key: ${ov.key_id}`;
      $('pill-sinks').textContent = `Evidence Sinks: ${ov.active_sinks} Active`;
      $('pill-deaths').textContent = `Authority Deaths: ${ov.authority_deaths}`;
      renderStandingModeSwitch(!!ov.enforce_live_session);
      $('status-pill').innerHTML = `<span class="dot dot-ok"></span> OPERATIONAL · ${ov.active_grants} Active Grants`;

      $('cnt-hb').textContent = (hbs.heartbeats || []).length;
      $('cnt-del').textContent = (dels.delegations || []).length;
      $('cnt-conn').textContent = (cat.catalog || []).length;
      $('cnt-gr').textContent = (grs.grants || []).length;
      $('cnt-ev').textContent = (evs.records || []).length;

      const issues = rissues.issues || [];
      renderHeartbeats(hbs.heartbeats || []);
      renderRosterIssues(issues);
      renderAgents(ags.agents || [], issues);
      renderDelegations(dels.delegations || [], cls.standing_classes || []);
      catalog = cat.catalog || [];
      renderConnectors(catalog, conns.connectors || [], rscheds.schedules || []);
      renderGrants(grs.grants || []);
      renderEvidence(evs.records || [], sinks.destinations || []);
    } catch (e) {
      if (e.message !== 'Authentication required') toast(e.message);
    }
  }

  function renderStandingModeSwitch(enforceLive) {
    if ($('pill-mode')) {
      $('pill-mode').textContent = enforceLive ? 'Mode: LIVE HEARTBEAT (ON WIRE)' : 'Mode: GOOD STANDING';
    }
    if ($('badge-standing-mode')) {
      $('badge-standing-mode').textContent = enforceLive ? 'LIVE HEARTBEAT ENFORCED (ON THE WIRE)' : 'COMPANY GOOD STANDING (DEFAULT)';
      $('badge-standing-mode').className = enforceLive ? 'badge badge-warn' : 'badge badge-ok';
    }
    if ($('desc-standing-mode')) {
      $('desc-standing-mode').textContent = enforceLive
        ? 'Strict mode active: the named human must be actively logged in with a fresh live IdP session ("on the wire"). Authority dies immediately on logoff, session revocation, or heartbeat TTL expiry.'
        : 'Default: Authority persists while the named human remains in active good company standing in their IdP (survives normal logoff; dies immediately on suspension, offboarding, or entitlement removal).';
    }
    if ($('btn-mode-good') && $('btn-mode-live')) {
      $('btn-mode-good').className = enforceLive ? 'btn' : 'btn btn-primary';
      $('btn-mode-live').className = enforceLive ? 'btn btn-primary' : 'btn';
    }
  }

  async function setStandingMode(enforceLive) {
    try {
      await api('/v1/policy/standing-mode', {
        method: 'POST',
        body: JSON.stringify({ enforce_live_session: enforceLive }),
      });
      renderStandingModeSwitch(enforceLive);
      toast(enforceLive
        ? 'Switched to Enforce Live Heartbeat (On the Wire) — logged in WORM Evidence Vault'
        : 'Switched to Company Good Standing (Default) — logged in WORM Evidence Vault');
      loadAll();
    } catch (err) { toast(err.message); }
  }

  $('btn-mode-good')?.addEventListener('click', () => setStandingMode(false));
  $('btn-mode-live')?.addEventListener('click', () => setStandingMode(true));

  function renderHeartbeats(list) {
    $('tbl-heartbeats').innerHTML = list.length
      ? list.map((h) => {
          let sigBadge = '<span class="badge badge-ok">idp_presence</span>';
          if (h.signal_class === 'privileged_vault_session') sigBadge = '<span class="badge badge-vault">privileged_vault_session</span>';
          else if (h.signal_class === 'oncall_roster') sigBadge = '<span class="badge badge-vault">oncall_roster</span>';
          const pollBadge = h.is_polling
            ? `<span class="badge badge-warn">POLLING · ${h.published_latency_ms}ms</span>`
            : `<span class="badge">${esc(h.transport_mode)} · ${h.published_latency_ms}ms</span>`;
          const stBadge = h.status === 'fresh'
            ? '<span class="badge badge-ok">FRESH</span>'
            : `<span class="badge badge-err">${esc(h.status.toUpperCase())}</span>`;
          return `<tr>
            <td class="mono">${esc(h.human_id)}</td>
            <td>${esc(h.source_id)} <span class="muted">(${esc(h.vendor_id)})</span></td>
            <td>${sigBadge}</td>
            <td>${pollBadge}</td>
            <td>${stBadge}</td>
            <td class="mono tabular-nums">${h.remaining_seconds}s</td>
            <td class="mono muted">${esc(h.last_event_kind)}</td>
          </tr>`;
        }).join('')
      : '<tr><td colspan="7" class="muted">No heartbeats recorded yet. Ingest a signal below or configure a connector.</td></tr>';
  }

  function renderRosterIssues(issues) {
    const card = $('card-roster-issues');
    if (!card) return;
    if (!issues || issues.length === 0) {
      card.classList.add('hidden');
      return;
    }
    card.classList.remove('hidden');
    if ($('badge-roster-issue-count')) {
      const errs = issues.filter((i) => i.severity === 'error' || i.severity === 'warn').length;
      $('badge-roster-issue-count').textContent = errs > 0 ? `${errs} issue(s) · ${issues.length} action(s)` : `${issues.length} ready to bind`;
      $('badge-roster-issue-count').className = errs > 0 ? 'badge badge-err' : 'badge badge-ok';
    }
    $('tbl-roster-issues').innerHTML = issues.map((iss) => {
      let sevBadge = '<span class="badge badge-ok">READY</span>';
      if (iss.severity === 'error') sevBadge = '<span class="badge badge-err">BLOCKED · IDP WINS</span>';
      else if (iss.severity === 'warn') sevBadge = '<span class="badge badge-warn">BLOCKED · AND POLICY</span>';
      const affected = (iss.affected_agents || []).length
        ? `<div class="mono muted" style="font-size:11px;margin-top:4px;">Affected staged agents (${iss.affected_agents.length}): ${esc(iss.affected_agents.join(', '))}</div>`
        : '';
      const btnCls = iss.severity === 'error' ? 'btn btn-danger' : 'btn btn-primary';
      const payload = esc(JSON.stringify({
        action_kind: iss.action_kind,
        source_id: iss.source_id,
        schedule_id: iss.schedule_id,
        human_id: iss.human_id,
        fallback_human_id: iss.fallback_human_id || '',
      }));
      return `<tr>
        <td>${sevBadge}</td>
        <td><div class="mono"><strong>${esc(iss.schedule_id)}</strong></div><div class="mono muted" style="font-size:12px;">${esc(iss.human_id)}</div></td>
        <td><div>${esc(iss.message)}</div>${affected}</td>
        <td><button class="${btnCls}" type="button" onclick='window.__resolveRosterIssue(${payload})'>${esc(iss.action_label)}</button></td>
      </tr>`;
    }).join('');
  }

  function renderAgents(agents, issues) {
    // Do not clobber inline sponsor email input while operator is typing
    if (document.activeElement && document.activeElement.id && document.activeElement.id.startsWith('sp-')) {
      return;
    }
    const issueByHuman = {};
    (issues || []).forEach((iss) => {
      if (iss.human_id) issueByHuman[iss.human_id.toLowerCase()] = iss;
    });
    $('tbl-agents').innerHTML = agents.length
      ? agents.map((a) => {
          const iss = a.sponsor_hint ? issueByHuman[a.sponsor_hint.toLowerCase()] : null;
          let stBadge = '<span class="badge badge-ok">ACTIVE</span>';
          if (a.status === 'staged') {
            if (iss && iss.code === 'stale_idp_revoked') {
              stBadge = `<span class="badge badge-err">ON-CALL · IDP REVOKED (${esc(iss.schedule_id)})</span>`;
            } else if (iss && iss.code === 'missing_idp_presence') {
              stBadge = `<span class="badge badge-warn">ON-CALL · NEEDS IDP (${esc(iss.schedule_id)})</span>`;
            } else if (iss && iss.code === 'ready_to_bind') {
              stBadge = `<span class="badge badge-ok">ON-CALL · READY (${esc(iss.schedule_id)})</span>`;
            } else {
              stBadge = a.sponsor_hint && a.sponsor_hint.includes('@')
                ? '<span class="badge badge-warn">STAGED (ZERO AUTHORITY)</span>'
                : '<span class="badge badge-err">HELD (NO EMAIL)</span>';
            }
          }
          else if (a.status === 'missing_at_source') stBadge = '<span class="badge badge-err">MISSING AT SOURCE</span>';
          else if (a.status === 'revoked') stBadge = '<span class="badge badge-err">REVOKED</span>';

          const invClass = a.inventory_class === 'account_or_workload'
            ? '<span class="badge">account/workload (partial)</span>'
            : `<span class="badge">${esc(a.inventory_class || 'manual')}</span>`;
          const inputId = 'sp-' + a.agent_id.replace(/[^a-zA-Z0-9_-]/g, '_');
          const sponsorCell = a.status === 'staged'
            ? `<div class="flex" style="gap:4px;flex-wrap:nowrap;">
                <input id="${inputId}" type="email" class="mono" style="min-width:190px;padding:4px 7px;font-size:12px;" value="${esc(a.sponsor_hint || '')}" placeholder="assign@corp.example" />
                <button class="btn" style="padding:4px 8px;" onclick="window.__saveSponsor('${esc(a.agent_id)}','${inputId}')">Save</button>
              </div>`
            : `<span class="mono">${esc(a.sponsor_hint || '—')}</span>`;
          let actionBtn = '—';
          if (a.status === 'staged') {
            if (iss && (iss.severity === 'error' || iss.severity === 'warn')) {
              const p = esc(JSON.stringify({
                action_kind: iss.action_kind,
                source_id: iss.source_id,
                schedule_id: iss.schedule_id,
                human_id: iss.human_id,
                fallback_human_id: iss.fallback_human_id || '',
              }));
              actionBtn = `<button class="btn ${iss.severity === 'error' ? 'btn-danger' : 'btn-primary'}" onclick='window.__resolveRosterIssue(${p})'>${esc(iss.action_label)}</button>`;
            } else {
              actionBtn = `<button class="btn btn-primary" onclick="window.__prefillDelegation('${esc(a.agent_id)}','${inputId}')">Confirm &amp; Bind</button>`;
            }
          }
          return `<tr>
            <td class="mono">${esc(a.agent_id)}</td>
            <td>${esc(a.display_name)}</td>
            <td>${esc(a.source_id || 'manual')} ${invClass}</td>
            <td>${sponsorCell}</td>
            <td>${stBadge}</td>
            <td class="mono muted">${esc(a.last_synced_at || '—')}</td>
            <td>${actionBtn}</td>
          </tr>`;
        }).join('')
      : '<tr><td colspan="7" class="muted">No agents in catalog. Configure a connector to sync or register manually above.</td></tr>';
  }

  function renderDelegations(dels, classes) {
    const classMap = {};
    (classes || []).forEach((c) => { classMap[c.class_id] = c; });
    const policyLabel = (classId) => {
      const c = classMap[classId];
      if (!c) return '';
      const joiner = c.require_all_signal_classes ? ' AND ' : ' OR ';
      const expr = (c.required_signal_classes || []).join(joiner);
      return `<span class="badge ${c.require_all_signal_classes ? 'badge-ok' : ''}" style="margin-left:4px;">${esc(expr)}</span>`;
    };
    $('tbl-delegations').innerHTML = dels.length
      ? dels.map((d) => {
          let stBadge = '<span class="badge badge-ok">ACTIVE</span>';
          if (d.status === 'suspended_source_missing') stBadge = '<span class="badge badge-warn">SUSPENDED (SOURCE MISSING)</span>';
          else if (d.status !== 'active') stBadge = `<span class="badge badge-err">${esc(d.status.toUpperCase())}</span>`;
          const target = d.roster_schedule_id
            ? `<span class="badge badge-vault">ROSTER</span> ${esc(d.roster_source_id)}/${esc(d.roster_schedule_id)} (${esc(d.roster_position || 'primary')})`
            : esc(d.human_id);
          return `<tr>
            <td class="mono">${esc(d.delegation_id)}</td>
            <td class="mono">${esc(d.agent_id)}</td>
            <td class="mono">${target}</td>
            <td><span class="badge">${esc(d.standing_class_id)}</span>${policyLabel(d.standing_class_id)}</td>
            <td class="mono">${esc((d.entitlements || []).join(', '))}</td>
            <td>${stBadge}</td>
            <td>${d.status === 'active' ? `<button class="btn btn-danger" onclick="window.__revokeDel('${esc(d.delegation_id)}')">Revoke</button>` : '—'}</td>
          </tr>`;
        }).join('')
      : '<tr><td colspan="7" class="muted">No delegations registered.</td></tr>';

    // Populate Standing Class dropdown in Tab 2 while preserving current selection
    const delClassSel = $('del-class');
    if (delClassSel && classes.length) {
      const prev = delClassSel.value;
      const ordered = [...classes].sort((a, b) => {
        if (a.class_id === 'good-standing') return -1;
        if (b.class_id === 'good-standing') return 1;
        return a.class_id.localeCompare(b.class_id);
      });
      delClassSel.innerHTML = ordered.map((c) => {
        const joiner = c.require_all_signal_classes ? ' AND ' : ' OR ';
        const policy = (c.required_signal_classes || []).join(joiner);
        const mode = c.require_active_session ? 'Live Session Opt-In' : 'Company Good Standing (Default)';
        return `<option value="${esc(c.class_id)}">${esc(c.class_id)} — ${esc(policy)} · ${mode}</option>`;
      }).join('');
      if (prev && classes.some((c) => c.class_id === prev)) {
        delClassSel.value = prev;
      } else if (classes.some((c) => c.class_id === 'good-standing')) {
        delClassSel.value = 'good-standing';
      }
    }

    $('tbl-classes').innerHTML = classes.map((c) => {
      const joiner = c.require_all_signal_classes ? ' <strong>AND</strong> ' : ' ';
      const sigBadges = (c.required_signal_classes || []).map((s) => `<span class="badge ${s === 'idp_presence' ? 'badge-ok' : 'badge-vault'}">${esc(s)}</span>`).join(joiner);
      const modeBadge = c.require_active_session
        ? '<span class="badge badge-warn" style="margin-left:4px;">LIVE SESSION (OPT-IN)</span>'
        : '<span class="badge badge-ok" style="margin-left:4px;">GOOD STANDING (DEFAULT)</span>';
      return `<tr>
        <td class="mono">${esc(c.class_id)}</td>
        <td>${esc(c.name)}</td>
        <td class="mono tabular-nums">${c.heartbeat_ttl_seconds}s</td>
        <td class="mono tabular-nums">${c.max_grant_ttl_seconds}s</td>
        <td>${sigBadges}${modeBadge}</td>
        <td class="mono">${esc((c.allowed_scopes || []).join(', '))}</td>
      </tr>`;
    }).join('');
  }

  const ROSTER_VENDOR_HINTS = {
    pagerduty: { source: 'pagerduty-prod', api: 'https://api.pagerduty.com', secret: 'env://PAGERDUTY_API_TOKEN' },
    incident_io: { source: 'incidentio-prod', api: 'https://api.incident.io', secret: 'env://INCIDENTIO_API_TOKEN' },
    rootly: { source: 'rootly-prod', api: 'https://api.rootly.com', secret: 'env://ROOTLY_API_TOKEN' },
    firehydrant: { source: 'firehydrant-prod', api: 'https://api.firehydrant.io', secret: 'env://FIREHYDRANT_API_TOKEN' },
    servicenow: { source: 'servicenow-oncall-prod', api: 'https://instance.service-now.com', secret: 'env://SERVICENOW_API_TOKEN' },
  };

  function updateRosterVendorUI() {
    const v = $('roster-vendor')?.value || 'pagerduty';
    const hint = ROSTER_VENDOR_HINTS[v] || ROSTER_VENDOR_HINTS.pagerduty;
    if ($('roster-source')) $('roster-source').placeholder = hint.source;
    if ($('roster-api')) $('roster-api').placeholder = hint.api;
    if ($('roster-secret')) $('roster-secret').placeholder = hint.secret;
    const snowBox = $('servicenow-extra-fields');
    if (snowBox) {
      const isSnow = v === 'servicenow';
      snowBox.classList.toggle('hidden', !isSnow);
      ['snow-table', 'snow-sched-field', 'snow-user-field', 'snow-start-field', 'snow-end-field', 'snow-esc-table'].forEach((id) => {
        if ($(id)) $(id).required = isSnow;
      });
    }
  }

  function renderCatalogCards(items) {
    return items.map((c) => {
      let sigBadge = '<span class="badge badge-ok">idp_presence</span>';
      if (c.signal_class === 'privileged_vault_session') sigBadge = '<span class="badge badge-vault">privileged_vault_session</span>';
      else if (c.signal_class === 'oncall_roster') sigBadge = '<span class="badge badge-vault">oncall_roster</span>';
      const modeBadge = c.is_polling
        ? '<span class="badge badge-warn">POLLING</span>'
        : `<span class="badge">${esc(c.transport_mode)} · ${c.published_latency_ms}ms (${c.latency_basis === 'design_target' ? 'design target' : 'measured'})</span>`;
      const invCls = c.agent_inventory === 'full' ? 'badge-ok' : (c.agent_inventory === 'partial' ? 'badge-warn' : '');
      const invLabel = c.signal_class === 'oncall_roster' ? 'roster catalog' : `inventory: ${c.agent_inventory}`;
      const invBadge = `<span class="badge ${invCls}">${esc(invLabel)}</span>`;
      return `<div class="card" style="margin-bottom:0;">
        <div class="flex" style="justify-content:space-between;margin-bottom:6px;">
          <strong>${esc(c.display_name)}</strong>
          ${invBadge}
        </div>
        <div class="flex" style="margin-bottom:8px;">${sigBadge} ${modeBadge}</div>
        <div class="muted" style="font-size:12px;">${esc(c.capability_notes)}</div>
      </div>`;
    }).join('');
  }

  function renderConnectors(cat, cfgs, rscheds) {
    const idpPamCat = cat.filter((c) => c.signal_class !== 'oncall_roster');
    const rosterCat = cat.filter((c) => c.signal_class === 'oncall_roster');

    const sel = $('conn-vendor');
    if (sel && sel.options.length === 0) {
      sel.innerHTML = idpPamCat.map((c) => `<option value="${esc(c.vendor_id)}">${esc(c.display_name)}</option>`).join('');
    }
    const rsel = $('roster-vendor');
    if (rsel && rsel.options.length === 0) {
      rsel.innerHTML = rosterCat.map((c) => `<option value="${esc(c.vendor_id)}">${esc(c.display_name)}</option>`).join('');
      updateRosterVendorUI();
    }

    $('connector-catalog').innerHTML = renderCatalogCards(idpPamCat);
    if ($('roster-connector-catalog')) {
      $('roster-connector-catalog').innerHTML = renderCatalogCards(rosterCat);
    }

    // Populate Tab 2 Staged On-Call Schedule dropdown
    const delSchedSel = $('del-roster-schedule');
    if (delSchedSel) {
      const prev = delSchedSel.value;
      if ((rscheds || []).length) {
        delSchedSel.innerHTML = rscheds.map((s) => {
          const val = `${s.source_id}||${s.schedule_id}`;
          return `<option value="${esc(val)}">${esc(s.source_id)} / ${esc(s.schedule_id)} — ${esc(s.schedule_name)} (${esc(s.schedule_timezone)})</option>`;
        }).join('');
        if (prev && rscheds.some((s) => `${s.source_id}||${s.schedule_id}` === prev)) {
          delSchedSel.value = prev;
        }
      } else {
        delSchedSel.innerHTML = '<option value="">— Stage an on-call roster connector in Tab 3 first —</option>';
      }
    }

    const rtbl = $('tbl-roster-schedules');
    if (rtbl) {
      rtbl.innerHTML = (rscheds || []).length
        ? rscheds.map((s) => `<tr>
            <td class="mono">${esc(s.source_id)} <span class="muted">(${esc(s.vendor_id)})</span></td>
            <td class="mono">${esc(s.schedule_id)}</td>
            <td>${esc(s.schedule_name)}</td>
            <td class="mono">${esc(s.schedule_timezone)}</td>
            <td><span class="badge ${s.status === 'bound' ? 'badge-ok' : 'badge-warn'}">${esc((s.status || 'staged').toUpperCase())}</span></td>
            <td class="mono muted">${esc(s.last_synced_at || '—')}</td>
            <td><button class="btn" onclick="window.__bindSchedule('${esc(s.source_id)}','${esc(s.schedule_id)}')">Bind to Agent</button></td>
          </tr>`).join('')
        : '<tr><td colspan="7" class="muted">No on-call schedules staged yet. Configure an on-call roster connector above (or click "Load ServiceNow Demo Config").</td></tr>';
    }

    $('tbl-connectors').innerHTML = cfgs.length
      ? cfgs.map((c) => {
          const st = c.sync_status || { state: 'idle' };
          let syncBadge = `<span class="badge">${esc(st.state.toUpperCase())}</span>`;
          if (st.state === 'running') syncBadge = `<span class="badge badge-warn">SYNCING · ${st.pages_fetched}p / ${st.agents_seen} seen</span>`;
          else if (st.state === 'succeeded') syncBadge = `<span class="badge badge-ok">SYNCED · ${st.agents_seen} seen (+${st.staged_added} staged)</span>`;
          else if (st.state === 'stale' || st.is_stale) syncBadge = `<span class="badge badge-warn">STALE</span>`;
          else if (st.state === 'failed') syncBadge = `<span class="badge badge-err">FAILED: ${esc(st.last_error || 'error')}</span>`;
          else if (st.state === 'unsupported') syncBadge = `<span class="badge">MANUAL CATALOG</span>`;
          const lastOk = st.last_success_at ? `<div class="mono muted" style="font-size:11px;margin-top:3px;">Last ok: ${esc(st.last_success_at)}</div>` : '';
          const syncBtn = st.state !== 'unsupported'
            ? `<button class="btn" onclick="window.__syncConn('${esc(c.source_id)}')">Sync Now</button> `
            : '';
          return `<tr>
            <td class="mono">${esc(c.source_id)}</td>
            <td>${esc(c.vendor_id)}</td>
            <td class="mono">${esc(c.issuer_url || c.api_base_url || '—')}</td>
            <td class="mono tabular-nums">${c.reconcile_interval_seconds || 300}s / ${c.heartbeat_ttl_seconds}s</td>
            <td>${syncBadge}${lastOk}</td>
            <td>${c.secret_configured ? '<span class="badge badge-ok">env:// configured (write-only)</span>' : '<span class="muted">none</span>'}</td>
            <td>${syncBtn}<button class="btn btn-danger" onclick="window.__delConn('${esc(c.source_id)}')">Remove</button></td>
          </tr>`;
        }).join('')
      : '<tr><td colspan="7" class="muted">No connector sources configured yet.</td></tr>';
  }

  function renderGrants(grs) {
    $('tbl-grants').innerHTML = grs.length
      ? grs.map((g) => {
          let cls = 'badge-err';
          if (g.status === 'active') cls = 'badge-ok';
          else if (g.status.startsWith('consumed')) cls = 'badge';
          return `<tr>
            <td class="mono">${esc(g.grant_id)}</td>
            <td class="mono">${esc(g.human_id)}</td>
            <td class="mono">${esc(g.agent_id)}</td>
            <td class="mono">${esc((g.attenuated_scopes || []).join(', '))}</td>
            <td><span class="badge ${g.signal_class === 'idp_presence' ? 'badge-ok' : 'badge-vault'}">${esc(g.signal_class)}</span></td>
            <td><span class="badge ${cls}">${esc(g.status)}</span> <span class="muted">${esc(g.death_reason || '')}</span></td>
            <td class="mono tabular-nums">${esc(g.expires_at)}</td>
            <td>${g.status === 'active' ? `<button class="btn btn-danger" onclick="window.__revokeGrant('${esc(g.grant_id)}')">Revoke</button>` : '—'}</td>
          </tr>`;
        }).join('')
      : '<tr><td colspan="8" class="muted">No grants minted yet.</td></tr>';
  }

  function renderEvidence(recs, sinks) {
    $('tbl-evidence').innerHTML = recs.length
      ? recs.map((r) => {
          const isDual = r.signing_profile === 'dual:ed25519+ml-dsa-65' || (r.payload && r.payload.signing_profile === 'dual:ed25519+ml-dsa-65');
          const sigBadge = isDual
            ? '<span class="badge badge-ok" title="Ed25519 + ML-DSA-65 (FIPS 204)">dual:ed25519+ml-dsa-65</span>'
            : '<span class="badge">single (legacy)</span>';
          const pqInfo = r.mldsa_key_id ? ` · pq:${esc(r.mldsa_key_id)}` : '';
          return `<tr>
          <td class="mono tabular-nums">#${r.seq}</td>
          <td class="mono tabular-nums">${esc(r.timestamp)}</td>
          <td><span class="badge ${r.event_type.includes('died') || r.event_type.includes('refused') || r.event_type.includes('revoked') ? 'badge-err' : 'badge-ok'}">${esc(r.event_type)}</span></td>
          <td class="mono">${esc(r.human_id || '—')} / ${esc(r.agent_id || '—')}</td>
          <td class="mono">${esc(r.grant_id || r.connector_id || '—')}</td>
          <td class="mono muted" style="font-size:11px;">${sigBadge} ${esc((r.entry_hash || '').slice(0, 16))}… · ed:${esc((r.signature || '').slice(0, 10))}…${pqInfo}</td>
        </tr>`;
        }).join('')
      : '<tr><td colspan="6" class="muted">Evidence log is empty.</td></tr>';

    $('tbl-sinks').innerHTML = sinks.length
      ? sinks.map((s) => `<tr>
          <td>${esc(s.name)}</td>
          <td class="mono">${esc(s.dest_type)}</td>
          <td class="mono">${esc(s.target)}</td>
          <td class="mono tabular-nums">${s.sent_count} / ${s.failed_count}</td>
          <td><button class="btn btn-danger" onclick="window.__delSink('${esc(s.dest_id)}')">Remove</button></td>
        </tr>`).join('')
      : '<tr><td colspan="5" class="muted">No external evidence destinations configured.</td></tr>';
  }

  // Event Handlers
  $('form-login').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify({ identifier: $('login-id').value, password: $('login-pw').value }),
      });
      toast('Signed in');
      loadAll();
    } catch (err) { toast(err.message); }
  });

  $('btn-logout').addEventListener('click', async () => {
    await fetch('/v1/auth/logout', { method: 'POST', credentials: 'same-origin' });
    $('login-modal').classList.remove('hidden');
  });

  $('btn-refresh').addEventListener('click', loadAll);

  function switchTab(tabName) {
    document.querySelectorAll('.nav-tab').forEach((b) => b.classList.toggle('active', b.dataset.tab === tabName));
    document.querySelectorAll('section[id^="tab-"]').forEach((s) => s.classList.toggle('hidden', s.id !== `tab-${tabName}`));
  }

  $('btn-demo-import').addEventListener('click', async () => {
    try {
      await api('/v1/demo/import-entra', { method: 'POST' });
      toast('Importing 100 Entra ID agents (10 missing humans held for review)...');
      switchTab('delegations');
      setTimeout(loadAll, 350);
      setTimeout(loadAll, 1200);
    } catch (err) { toast(err.message); }
  });

  $('btn-demo-servicenow-sync')?.addEventListener('click', async () => {
    try {
      const res = await api('/v1/demo/import-servicenow', { method: 'POST' });
      toast(`ServiceNow On-Call synced: ${res.mapped_agents || 0} missing-human agent(s) mapped to live on-call responders — review highlighted issues below`);
      switchTab('delegations');
      loadAll();
    } catch (err) { toast(err.message); }
  });

  $('btn-demo-standing')?.addEventListener('click', async () => {
    try {
      const res = await api('/v1/demo/standing-modes', { method: 'POST' });
      $('card-standing-demo-banner')?.classList.remove('hidden');
      if ($('standing-demo-summary')) {
        $('standing-demo-summary').innerHTML = `Simulated evening logoff for <code>${esc(res.human_id)}</code>: <strong>good-standing</strong> grant (<code>${esc(res.good_standing_grant_id)}</code>) stayed <strong>ACTIVE</strong>, while opt-in <strong>live-session</strong> grant (<code>${esc(res.live_session_grant_id)}</code>) died immediately.`;
      }
      toast('Good Standing vs. Live Session demo complete — inspect active vs. dead grants below');
      switchTab('grants');
      loadAll();
    } catch (err) { toast(err.message); }
  });

  $('btn-demo-offboard-alice')?.addEventListener('click', async () => {
    try {
      await api('/v1/demo/offboard-alice', { method: 'POST' });
      if ($('standing-demo-summary')) {
        $('standing-demo-summary').innerHTML = 'Alice was <strong>OFFBOARDED</strong> in IdP — her remaining <strong>good-standing</strong> grant died immediately and new mints are blocked.';
      }
      toast('Alice offboarded in IdP — good-standing grant killed immediately');
      loadAll();
    } catch (err) { toast(err.message); }
  });

  $('btn-demo-reset').addEventListener('click', async () => {
    try {
      await api('/v1/demo/reset', { method: 'POST' });
      $('card-standing-demo-banner')?.classList.add('hidden');
      toast('Demo reset complete: all stores, evidence log, and counters cleared');
      loadAll();
    } catch (err) { toast(err.message); }
  });

  $('btn-bind-all-email').addEventListener('click', async () => {
    try {
      const res = await api('/v1/delegations/bind-staged', {
        method: 'POST',
        body: JSON.stringify({
          standing_class_id: $('del-class').value || 'good-standing',
          entitlements: ($('del-ent').value || 'read:tickets').split(',').map((s) => s.trim()).filter(Boolean),
        }),
      });
      toast(`Bulk bind complete: ${res.bound} bound, ${res.held_no_email} held (no sponsor email)`);
      loadAll();
    } catch (err) { toast(err.message); }
  });

  $('btn-kill-all').addEventListener('click', async () => {
    try {
      const res = await api('/v1/grants/kill-all', { method: 'POST' });
      toast(`Emergency freeze: ${res.killed_grants} active grant(s) killed`);
      loadAll();
    } catch (err) { toast(err.message); }
  });

  $('form-signal').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/v1/heartbeats/ingest', {
        method: 'POST',
        body: JSON.stringify({
          human_id: $('sig-human').value,
          source_id: $('sig-source').value,
          vendor_id: 'manual',
          signal_class: $('sig-class').value,
          transport_mode: 'ssf_caep_push',
          published_latency_ms: 500,
          event_kind: $('sig-kind').value,
          ttl_seconds: parseInt($('sig-ttl').value, 10) || 180,
        }),
      });
      toast('Signal ingested');
      loadAll();
    } catch (err) { toast(err.message); }
  });

  $('form-agent').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/v1/agents', {
        method: 'POST',
        body: JSON.stringify({ agent_id: $('ag-id').value, display_name: $('ag-name').value }),
      });
      toast('Agent registered');
      loadAll();
    } catch (err) { toast(err.message); }
  });

  function syncDelegationModeUI() {
    const isRoster = $('del-mode')?.value === 'roster';
    $('del-human-row')?.classList.toggle('hidden', isRoster);
    $('del-roster-row')?.classList.toggle('hidden', !isRoster);
    if ($('del-human')) $('del-human').required = !isRoster;
    if ($('del-class')) {
      if (isRoster && ($('del-class').value === 'good-standing' || $('del-class').value === 'standard-idp')) $('del-class').value = 'oncall-idp';
      if (!isRoster && ($('del-class').value === 'oncall-idp' || $('del-class').value === 'oncall-only')) $('del-class').value = 'good-standing';
    }
  }
  $('del-mode')?.addEventListener('change', syncDelegationModeUI);

  $('form-delegation').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const isRoster = $('del-mode')?.value === 'roster';
      const payload = {
        agent_id: $('del-agent').value,
        standing_class_id: $('del-class').value,
        entitlements: $('del-ent').value.split(',').map((s) => s.trim()).filter(Boolean),
      };
      if (isRoster) {
        const val = $('del-roster-schedule')?.value || '';
        const parts = val.split('||');
        if (parts.length !== 2 || !parts[0] || !parts[1]) {
          toast('Select a staged on-call schedule first (configure a roster connector in Tab 3)');
          return;
        }
        payload.roster_source_id = parts[0];
        payload.roster_schedule_id = parts[1];
        payload.roster_position = $('del-roster-position')?.value || 'primary';
      } else {
        payload.human_id = $('del-human').value;
      }
      await api('/v1/delegations', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      toast(isRoster ? 'Roster-backed delegation bound' : 'Delegation bound');
      loadAll();
    } catch (err) { toast(err.message); }
  });

  $('roster-vendor')?.addEventListener('change', updateRosterVendorUI);

  $('btn-demo-servicenow')?.addEventListener('click', () => {
    if ($('roster-vendor')) $('roster-vendor').value = 'servicenow';
    updateRosterVendorUI();
    $('roster-source').value = 'servicenow-oncall-demo';
    $('roster-api').value = 'http://127.0.0.1:8080/v1/demo/mock-servicenow';
    $('roster-secret').value = 'env://SERVICENOW_DEMO_TOKEN';
    $('roster-poll').value = '60';
    $('roster-reconcile').value = '300';
    $('roster-ttl').value = '300';
    $('snow-table').value = 'u_acme_oncall_roster';
    $('snow-sched-field').value = 'u_rota_id';
    $('snow-user-field').value = 'u_responder_email';
    $('snow-start-field').value = 'u_shift_start_utc';
    $('snow-end-field').value = 'u_shift_end_utc';
    $('snow-esc-table').value = 'u_acme_oncall_escalation';
    toast('Loaded ServiceNow On-Call demo config — click "Save & Sync On-Call Roster" to stage schedules');
  });

  $('form-roster-connector')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const vendorId = $('roster-vendor').value;
      const body = {
        vendor_id: vendorId,
        source_id: $('roster-source').value,
        enabled: true,
        api_base_url: $('roster-api').value,
        secret_ref: $('roster-secret').value,
        poll_interval_seconds: parseInt($('roster-poll').value, 10) || 60,
        reconcile_interval_seconds: parseInt($('roster-reconcile').value, 10) || 300,
        heartbeat_ttl_seconds: parseInt($('roster-ttl').value, 10) || 300,
      };
      if (vendorId === 'servicenow') {
        body.extra_config = {
          table_name: $('snow-table').value.trim(),
          schedule_field: $('snow-sched-field').value.trim(),
          user_field: $('snow-user-field').value.trim(),
          start_field: $('snow-start-field').value.trim(),
          end_field: $('snow-end-field').value.trim(),
          escalation_table: $('snow-esc-table').value.trim(),
        };
      }
      await api('/v1/connectors', {
        method: 'POST',
        body: JSON.stringify(body),
      });
      toast('On-call roster source saved — syncing schedules...');
      loadAll();
      setTimeout(loadAll, 600);
    } catch (err) { toast(err.message); }
  });

  $('form-connector').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/v1/connectors', {
        method: 'POST',
        body: JSON.stringify({
          vendor_id: $('conn-vendor').value,
          source_id: $('conn-source').value,
          enabled: true,
          issuer_url: $('conn-issuer').value,
          api_base_url: $('conn-api').value,
          secret_ref: $('conn-secret').value,
          poll_interval_seconds: parseInt($('conn-poll').value, 10) || 60,
          reconcile_interval_seconds: parseInt($('conn-reconcile').value, 10) || 300,
          heartbeat_ttl_seconds: parseInt($('conn-ttl').value, 10) || 300,
        }),
      });
      toast('Connector source saved');
      loadAll();
    } catch (err) { toast(err.message); }
  });

  $('form-mint').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const g = await api('/v1/grants/mint', {
        method: 'POST',
        body: JSON.stringify({
          delegation_id: $('gr-del').value,
          agent_id: $('gr-agent').value,
          requested_scopes: $('gr-scopes').value.split(',').map((s) => s.trim()).filter(Boolean),
          ttl_seconds: parseInt($('gr-ttl').value, 10) || 120,
        }),
      });
      const box = $('mint-result');
      box.className = 'badge badge-ok mono';
      box.style.display = 'block';
      box.style.wordBreak = 'break-all';
      box.textContent = `Minted ${g.grant_id} · Token: ${g.token}`;
      toast('Grant minted');
      loadAll();
    } catch (err) { toast(err.message); }
  });

  $('btn-verify-chain').addEventListener('click', async () => {
    try {
      const rep = await api('/v1/evidence/verify');
      const b = $('verify-banner');
      b.className = rep.valid ? 'badge badge-ok' : 'badge badge-err';
      b.style.display = 'inline-flex';
      b.textContent = rep.valid
        ? `CHAIN VERIFIED [${rep.signature_basis || 'dual-verified'}]: ${rep.total_records} records intact (Key ${rep.key_id}, Head ${rep.last_entry_hash.slice(0, 16)}...)`
        : `TAMPER DETECTED [${rep.signature_basis || 'invalid'}] at seq #${rep.failed_seq}: ${rep.failure_reason}`;
    } catch (err) { toast(err.message); }
  });

  $('form-sink').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/v1/evidence/destinations', {
        method: 'POST',
        body: JSON.stringify({
          name: $('sink-name').value,
          dest_type: $('sink-type').value,
          target: $('sink-target').value,
          secret_ref: $('sink-secret').value,
          enabled: true,
        }),
      });
      toast('Evidence destination added');
      loadAll();
    } catch (err) { toast(err.message); }
  });

  window.__revokeDel = async (id) => {
    await api(`/v1/delegations/${id}/revoke`, { method: 'POST', body: '{}' });
    toast('Delegation revoked'); loadAll();
  };
  window.__revokeGrant = async (id) => {
    await api(`/v1/grants/${id}/revoke`, { method: 'POST' });
    toast('Grant revoked'); loadAll();
  };
  window.__syncConn = async (id) => {
    await api(`/v1/connectors/${id}/sync`, { method: 'POST' });
    toast('Background inventory sync started');
    setTimeout(loadAll, 600);
  };
  window.__saveSponsor = async (agentId, inputId) => {
    const email = ($(inputId)?.value || '').trim();
    try {
      await api(`/v1/agents/${encodeURIComponent(agentId)}/sponsor`, {
        method: 'PATCH',
        body: JSON.stringify({ sponsor_hint: email }),
      });
      toast(`Assigned ${email} to ${agentId}`);
      if (document.activeElement) document.activeElement.blur();
      loadAll();
    } catch (err) { toast(err.message); }
  };
  window.__prefillDelegation = (agentId, inputId) => {
    const email = ($(inputId)?.value || '').trim();
    if ($('del-mode')) $('del-mode').value = 'human';
    syncDelegationModeUI();
    $('del-agent').value = agentId;
    $('del-human').value = email;
    $('del-human').focus();
    toast('Prefilled agent & sponsor email — submit delegation to confirm');
  };
  window.__resolveRosterIssue = async (req) => {
    try {
      const res = await api('/v1/roster/resolve', {
        method: 'POST',
        body: JSON.stringify(req),
      });
      if (res.action === 'failover_escalation') {
        toast(`Failover complete: ${res.schedule_id} rotated to ${res.new_primary} (${res.reassigned_agents} agent(s) updated, RFC 8417 SET logged)`);
      } else if (res.action === 'ingest_idp_fresh') {
        toast(`Fresh IdP presence ingested for ${res.human_id} — oncall-idp AND policy now satisfied`);
      } else if (res.action === 'bind_oncall_agents') {
        toast(`Bound ${res.bound_agents} staged agent(s) to ${res.schedule_id} under oncall-idp`);
      }
      loadAll();
    } catch (err) { toast(err.message); }
  };
  window.__bindSchedule = (sourceId, scheduleId) => {
    switchTab('delegations');
    if ($('del-mode')) $('del-mode').value = 'roster';
    syncDelegationModeUI();
    if ($('del-roster-schedule')) $('del-roster-schedule').value = `${sourceId}||${scheduleId}`;
    if ($('del-class')) $('del-class').value = 'oncall-idp';
    $('del-agent')?.focus();
    toast(`Selected ${sourceId}/${scheduleId} with oncall-idp — enter Agent ID and submit`);
  };
  window.__delConn = async (id) => {
    await api(`/v1/connectors/${id}`, { method: 'DELETE' });
    toast('Connector removed'); loadAll();
  };
  window.__delSink = async (id) => {
    await api(`/v1/evidence/destinations/${id}`, { method: 'DELETE' });
    toast('Destination removed'); loadAll();
  };

  loadAll();
  setInterval(loadAll, 8000);
})();
