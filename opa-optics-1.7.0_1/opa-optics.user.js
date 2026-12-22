// ==UserScript==
// @name         OPA Optics
// @namespace    opa-optics
// @version      1.7.0
// @description  Grouped server list with access addresses and projects, links to policies, rules and projects, team health checks, resource unit estimate, per-server access explanations (who has access, and checks for any user), and per-user server access and enrolled clients, for Okta Privileged Access.
// @match        https://*.pam.okta.com/t/*
// @match        https://*.pam.oktapreview.com/t/*
// @homepageURL  https://github.com/JayToll/opa-optics
// @supportURL   https://github.com/JayToll/opa-optics/issues
// @updateURL    https://raw.githubusercontent.com/JayToll/opa-optics/main/opa-optics.user.js
// @downloadURL  https://raw.githubusercontent.com/JayToll/opa-optics/main/opa-optics.user.js
// @grant        none
// @run-at       document-idle
// ==/UserScript==

/*
 * OPA Optics
 *
 * Unofficial: not made or supported by Okta.
 *
 * Features for the Okta Privileged Access console:
 *   1. Home page (/t/{team}/home): a drawer listing servers grouped by project, server type, name prefix, label
 *      or (for security admins) your access, with search. It opens automatically on the home page (switchable in
 *      the drawer) and can be reopened with the "Grouped servers" button. Clicking a server opens its Accounts page.
 *      For admins, a Health tab checks server agents (not seen recently, behind the latest version) and admin roles,
 *      and for security admins also policies (inactive, matching no servers, nobody in their groups, servers no
 *      policy covers), with CSV exports.
 *   2. Server pages (/t/{team}/servers/{id}/...), security admins: shown inside the page under the server's name
 *      (or as a banner or side panel): which security policy rules cover the server, which grant you access and why,
 *      who has access through each rule (with a CSV export), and a check of whether any named user has access.
 *   3. User pages (/t/{team}/users/u/{user}): for security admins, the servers that user can reach, split into
 *      standing access and access that needs an approved request, with the granting policy, rule and group, and a
 *      CSV export for access reviews. For admins, the devices (clients) the user has enrolled, flagging active
 *      clients on disabled or deleted users. Shown inside the page under the username, or as a side panel.
 *   4. For admins, a Licence tab in the home drawer estimates resource units (users, servers, SaaS apps, Active
 *      Directory accounts) using the resource unit calculator's rates, and compares them with the number bought.
 *      An estimate only: not a quote, and Okta's own count is what is billed.
 *   5. For security admins, Connect / Request / No access badges next to server names in the console's own lists.
 *   6. Access addresses (the address clients connect to, set by the server agent's AccessAddress option) and each
 *      server's project: shown in the grouped server list (addresses searchable there), next to server names in the
 *      console's own lists, and on server and user pages. Shown to anyone who can list the server; they aren't policy
 *      data. Admins who can list resource groups get the project's resource group and a link to the project.
 *   7. Wherever a policy or rule is named, it links to that policy or rule in the console.
 *   8. For admins, an API explorer on every console page (API button, or Alt+Shift+A): runs API calls with your
 *      session and shows the response. Calls that change data need "Allow changes" ticked and a confirmation each time.
 *
 * Project page: https://github.com/JayToll/opa-optics
 *
 * How to run:
 *   - Install it in a userscript manager (Violentmonkey or Tampermonkey) so it runs automatically and updates itself, or
 *   - Use the bookmarklet from https://jaytoll.github.io/opa-optics/, or
 *   - Paste the whole file into the browser DevTools console on any /t/{team}/ page.
 *
 * Security and data handling:
 *   - Read-only, except the API explorer when you allow changes. Every request goes to the same Okta Privileged Access
 *     host only. The explorer accepts paths under /v1/ on this host only. It sends POST, PUT, PATCH or DELETE only after
 *     "Allow changes" is ticked (lasts until the page reloads, never saved) and you confirm that call. Never retried.
 *   - Authenticates with the signed-in user's console session token, read from the cookie
 *     SFT_logged-in_store_{team} on every call. The token is never stored, logged or sent elsewhere.
 *   - Policy-derived features are shown only to users holding the security_admin role (POLICY_VIEWER_ROLES below).
 *     Roles are read from the user's groups. Other users never trigger the security policy API call, and if roles
 *     can't be read the policy features stay hidden. This is a display rule, not an access control: Okta's role
 *     assignments decide who can read policies through the API.
 *   - CSV exports contain usernames, server names and access details. Cells that start with =, +, - or @ are
 *     prefixed with an apostrophe so spreadsheet programs don't treat them as formulas.
 *   - Access results are reconstructed from policy data, not Okta's own evaluation. Server rules and Active
 *     Directory account rules (RDP and SSH servers) are evaluated. System labels are derived from server fields
 *     (hostname, canonical name, OS, OS type, cloud provider and AWS or GCP details); cloud details are read from
 *     /all_servers. Rules on labels that can't be derived (system.azure_location) show as "might also have access".
 *   - API explorer requests, bodies and responses are kept in memory only and cleared when the page reloads.
 *   - Saves display choices (grouping, positions) in this site's localStorage under "opa-optics.grouped", and the
 *     number of resource units bought (per team) under "opa-optics.licence".
 *   - Relies on an undocumented cookie name and console URL structure, which Okta may change without notice. Links
 *     into the console use page addresses read from the console (see CONSOLE below).
 *   - Inline display adds elements to the console's page: one isolated container (shadow root) after the heading
 *     that shows the server or user name, and small badges inside table cells that show a server name. It finds
 *     them by their text, not by the console's class names, and never changes or removes the console's own content.
 *     Access address chips are added the same way, in the same cells.
 */
(() => {
  // Only alert when run on the wrong site (a bookmarklet click). On console pages without a team in the path,
  // the page watcher waits quietly until one is opened.
  if (!/\.pam\.(okta|oktapreview)\.com$/.test(location.hostname)) {
    alert('OPA Optics: open your Okta Privileged Access console (https://{org}.pam.okta.com/t/{team}/...) and try again.');
    return;
  }
  if (window.opaOptics) { window.opaOptics.start(); return; }

  // ---------- Shared helpers ----------
  const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
  const team = () => decodeURIComponent((location.pathname.match(/^\/t\/([^\/]+)\//) || [])[1] || '');
  const base = () => `/v1/teams/${encodeURIComponent(team())}`;
  const onHome = () => /^\/t\/[^\/]+\/home\/?$/.test(location.pathname);
  const serverIdFromUrl = () => (location.pathname.match(new RegExp(`/servers/(${UUID})`)) || [])[1];
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
  const cap = s => s ? s[0].toUpperCase() + s.slice(1) : s;
  // The address clients use to reach a server (the agent's AccessAddress setting, or what Okta recorded for it).
  // Empty when the server record has none.
  const accessAddress = s => String(s?.access_address ?? '').trim();
  // For display next to the hostname: an address that just repeats the hostname adds nothing, so it's left out.
  const shownAddress = s => { const a = accessAddress(s); return a.toLowerCase() == String(s?.hostname ?? '').trim().toLowerCase() ? '' : a; };

  // ---------- Links into the console ----------
  // Console page addresses, read from the console itself (21 December 2026); they aren't documented and may change.
  // A rule's page is its position in the policy's rule list, counting every rule type, starting at 0 (the same order
  // as the API's rules array). Each returns null when an ID is missing, and the name is then shown without a link.
  const tpath = () => `/t/${encodeURIComponent(team())}`, seg = encodeURIComponent;
  const CONSOLE = {
    project: (rgId, projectId) => rgId && projectId ? `${tpath()}/resource_groups/${seg(rgId)}/projects/${seg(projectId)}/servers` : null,
    resourceGroup: rgId => rgId ? `${tpath()}/resource_groups/${seg(rgId)}` : null,
    policy: policyId => policyId ? `${tpath()}/policy/${seg(policyId)}` : null,
    rule: (policyId, index) => policyId && Number.isInteger(index) ? `${tpath()}/policy/${seg(policyId)}/${index}` : null
  };
  const linkTo = (href, text, title) => href ? `<a class="olink" href="${esc(href)}" title="${esc(title)}">${esc(text)}</a>` : esc(text);
  const policyLink = (id, name) => linkTo(CONSOLE.policy(id), name, 'Open this policy in the console');
  const ruleLink = (id, index, name) => linkTo(CONSOLE.rule(id, index), name, 'Open this rule in the console');
  // "Project, in resource group" with links where the IDs are known. p is a server's _project.
  const projectHtml = (p, withRg = true) => !p ? '' : linkTo(CONSOLE.project(p.rgId, p.id), p.name, 'Open this project in the console')
    + (withRg && p.rgName ? ` <span class="rgname">(resource group ${linkTo(CONSOLE.resourceGroup(p.rgId), p.rgName, 'Open this resource group in the console')})</span>` : '');
  const FONT = '-apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif';

  // Width of the console's left-hand menu, so panels placed on the left or along the bottom sit beside it, not over it.
  // The console's markup isn't documented, so this measures the tall element at the left edge of the page.
  // If nothing suitable is found it returns 0 and panels use the full window.
  function navWidth() {
    const vw = innerWidth, vh = innerHeight;
    let best = 0;
    for (const y of [0.3, 0.5, 0.7]) for (const el of document.elementsFromPoint(4, vh * y)) {
      if (el == document.body || el == document.documentElement || String(el.id).startsWith('opa-optics')) continue;
      const r = el.getBoundingClientRect();
      if (r.left <= 1 && r.height >= vh * 0.6 && r.right > best && r.right <= Math.min(400, vw * 0.4)) best = r.right;
    }
    return Math.round(best);
  }
  const applyLayout = () => { const w = `${navWidth()}px`; for (const h of [panel.host, drawer.host, userView.host, explorer.host]) if (h) h.style.setProperty('--nav', w); };
  const posSelect = (key, opts) => `<select class="pos" data-set="${key}" aria-label="Panel position" title="Panel position">${
    opts.map(([v, l]) => `<option value="${v}" ${settings[key] == v ? 'selected' : ''}>${l}</option>`).join('')}</select>`;
  const SIDES = [['right', 'Right'], ['left', 'Left']];
  const INLINE = ['inline', 'In the page'];

  // ---------- Inline placement ----------
  // An inline view goes just below the console's heading that shows the server or user name. The console's markup
  // isn't documented, so the heading is found by its text, never by class names. If no heading is found within a
  // few seconds, the view shows as a floating panel instead, and moves into the page if the heading appears later.
  const SKIP_ANCHOR = 'a,button,option,select,textarea,input,label,td,th,li,nav,[role=cell],[role=gridcell],[role=row],[role=option],[role=menuitem],[role=tab],[role=link],[role=button]';
  function pinned(el) {
    for (let e = el; e && e != document.body; e = e.parentElement) if (/fixed|sticky/.test(getComputedStyle(e).position)) return true;
    return false;
  }
  function findAnchor(text) {
    const want = String(text || '').trim().toLowerCase();
    if (!want || !document.body) return null;
    const nav = navWidth();
    let best = null, bestScore = -1;
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      const v = n.nodeValue;
      if (v.length > want.length + 40 || !v.toLowerCase().includes(want)) continue;
      // The element whose whole text is the name (text can be split across a few nodes).
      let el = n.parentElement;
      for (let i = 0; el && i < 3 && el.textContent.trim().toLowerCase() != want; i++) el = el.parentElement;
      if (!el || el == document.body || el.textContent.trim().toLowerCase() != want) continue;
      if (el.closest(SKIP_ANCHOR)) continue;
      const r = el.getBoundingClientRect();
      if (!r.width || !r.height || r.left < nav - 1 || pinned(el)) continue;
      const heading = el.closest('h1,h2,h3,h4,[role=heading]');
      const level = heading ? Number((heading.tagName.match(/^H(\d)$/) || [])[1] || heading.getAttribute('aria-level') || 3) : 9;
      const score = (10 - level) * 100 + (parseFloat(getComputedStyle(el).fontSize) || 0);
      if (score > bestScore) { best = heading || el; bestScore = score; }
    }
    return best;
  }
  // The block goes after the heading's row, not inside it: climb out of rows (flex rows, grids with columns,
  // inline elements) so it lands below the heading in the page's top-to-bottom flow.
  function insertionPoint(anchor) {
    let el = anchor;
    for (let i = 0; i < 6 && el.parentElement && el.parentElement != document.body; i++) {
      const cs = getComputedStyle(el.parentElement);
      const row = (cs.display.includes('flex') && !cs.flexDirection.startsWith('column')) || cs.display.startsWith('inline')
        || (cs.display.includes('grid') && cs.gridTemplateColumns.trim().split(/\s+/).length > 1);
      if (!row && !getComputedStyle(el).display.startsWith('inline')) break;
      el = el.parentElement;
    }
    return el;
  }
  // Puts a view's host where its chosen position says. Returns the position actually used:
  // 'inline', 'waiting' (not shown yet, giving the page a moment to draw its heading), or a floating dock.
  function positionView(view, mode, text, fallback) {
    const h = view.host;
    if (!h) return null;
    if (mode == 'inline') {
      const placed = h.isConnected && h.parentElement != document.body && view.after?.isConnected && view.anchor?.isConnected
        && h.previousElementSibling == view.after;
      if (placed) { view.missSince = 0; return 'inline'; }
      const anchor = findAnchor(text), after = anchor && insertionPoint(anchor);
      // A heading directly under <body> isn't part of a page layout the block can sit in; use a panel instead.
      if (after && after.parentElement != document.body) { view.anchor = anchor; view.after = after; after.after(h); view.missSince = 0; return 'inline'; }
      view.missSince ||= Date.now();
      if (Date.now() - view.missSince < 3000 && !(h.isConnected && h.parentElement == document.body)) { h.remove(); return 'waiting'; }
      mode = fallback;
    }
    if (h.parentElement != document.body) document.body.appendChild(h);
    return mode;
  }

  // ---------- Who sees policy detail ----------
  // Okta's role permissions are the real control over who can read security policies. This keeps OPA Optics' own
  // display in step with them: policy-derived features show only to users holding one of these roles, and other
  // users never call the security policy API. Widen it in your own copy if needed, for example
  // ['security_admin', 'delegated_security_admin'].
  const POLICY_VIEWER_ROLES = ['security_admin'];
  // Roles that make someone an admin of some kind: they get the Health and Licence tabs and enrolled clients.
  const ADMIN_ROLES = ['pam_admin', 'resource_admin', 'delegated_resource_admin', 'security_admin', 'delegated_security_admin', 'devops_admin'];

  function token() {
    const name = `SFT_logged-in_store_${team()}=`;
    const c = document.cookie.split('; ').find(c => c.startsWith(name));
    const m = c && decodeURIComponent(c.slice(name.length)).match(/eyJ[\w-]+\.[\w-]+\.[\w-]+/);
    return m ? m[0] : null;
  }
  async function get(path) {
    const t = token();
    if (!t) throw new Error('No console session found for this team. Sign in again and reload.');
    const r = await fetch(new URL(path, location.origin), {credentials: 'omit', headers: {Accept: 'application/json', Authorization: `Bearer ${t}`}});
    if (r.status == 429) {
      const reset = Number(r.headers.get('X-RateLimit-Reset')) * 1000;
      await new Promise(res => setTimeout(res, Math.max(1000, reset - Date.now())));
      return get(path);
    }
    if (!r.ok) {
      const e = new Error(`${r.status} from ${path.replace(new RegExp(UUID, 'g'), '{id}').replace(/\?.*/, '')}`);
      e.status = r.status;
      throw e;
    }
    return {body: await r.json(), link: r.headers.get('Link')};
  }
  async function all(path) {
    let url = path, items = [];
    while (url) {
      const r = await get(url);
      items.push(...(r.body.list || []));
      const next = r.link && r.link.split(/,\s*/).map(l => l.match(/<(.*)>;\s*rel="(.*)"/)).find(m => m && m[2] == 'next');
      url = next ? next[1] : null;
    }
    return items;
  }

  // CSV download. Cells starting with =, +, - or @ get an apostrophe so spreadsheets don't run them as formulas.
  function downloadCsv(filename, header, rows) {
    const cell = v => { let s = String(v ?? ''); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return `"${s.replace(/"/g, '""')}"`; };
    const text = [header, ...rows].map(r => r.map(cell).join(',')).join('\r\n');
    const url = URL.createObjectURL(new Blob(['\ufeff' + text], {type: 'text/csv;charset=utf-8'}));
    const a = Object.assign(document.createElement('a'), {href: url, download: filename});
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }

  // ---------- Team data, cached per team ----------
  let policyCache = null, serverCache = null, policyPromise = null;

  // Roles are granted only through group membership. Use the roles on the user's own groups when the API includes
  // them (it does on the teams tested), otherwise match against the team's group list, which carries them.
  async function rolesFor(myGroups) {
    if (myGroups.some(g => Array.isArray(g.roles))) return new Set(myGroups.flatMap(g => g.roles || []));
    const ids = new Set(myGroups.map(g => g.id)), names = new Set(myGroups.map(g => g.name));
    const groups = await all(`${base()}/groups`);
    return new Set(groups.filter(g => ids.has(g.id) || names.has(g.name)).flatMap(g => g.roles || []));
  }

  // access is null unless the signed-in user holds a POLICY_VIEWER_ROLES role and Okta returns the policies.
  // hidden says why: 'role' (not a security admin, policies never requested) or 'okta' (Okta refused a call).
  function policyData() {
    if (policyCache && policyCache.team == team()) return Promise.resolve(policyCache);
    if (policyPromise && policyPromise.team == team()) return policyPromise.p;
    const t = team(), p = loadPolicyData().then(d => { if (team() == t) policyCache = d; return d; })
      .finally(() => { if (policyPromise && policyPromise.p == p) policyPromise = null; });
    policyPromise = {team: t, p};
    return p;
  }
  async function loadPolicyData() {
    const b = base();
    const me = (await get(`${b}/current_user`)).body;
    let access = null, roles = new Set(), hidden = null;
    try {
      const myGroups = await all(`${b}/users/${encodeURIComponent(me.name)}/groups`);
      roles = await rolesFor(myGroups);
      if (!POLICY_VIEWER_ROLES.some(r => roles.has(r))) hidden = 'role';
      else {
        const [policies, rgs] = await Promise.all([all(`${b}/security_policy`), all(`${b}/resource_groups`)]);
        const projectToRg = {}, projects = [];
        for (const g of rgs) for (const p of await all(`${b}/resource_groups/${g.id}/projects`)) { projectToRg[p.id] = g; projects.push({id: p.id, name: p.name, rgId: g.id, rgName: g.name}); }
        access = {policies, projectToRg, projects, myGroups};
      }
    } catch (e) {
      if (e.status != 401 && e.status != 403) throw e; // Okta refused a call: policy features stay hidden
      hidden = 'okta'; access = null;
    }
    return {team: team(), me, access, roles, isAdmin: ADMIN_ROLES.some(r => roles.has(r)), hidden};
  }
  // Each server's project and resource group, for display and links. Security admins already have them from the policy
  // load. Other admins list them (resource admins can; others may be refused). Ordinary users make no calls and see
  // the project name from the server record, without a resource group or link.
  let projectCache = null;
  function projectIndex() {
    if (projectCache && projectCache.team == team()) return projectCache.p;
    const t = team(), p = (async () => {
      const map = new Map(), d = await policyData();
      if (d.access) { for (const x of d.access.projects) map.set(x.id, x); return map; }
      if (!d.isAdmin) return map;
      try {
        for (const g of await all(`${base()}/resource_groups`))
          for (const x of await all(`${base()}/resource_groups/${g.id}/projects`).catch(e => (e.status == 401 || e.status == 403) ? [] : Promise.reject(e)))
            map.set(x.id, {id: x.id, name: x.name, rgId: g.id, rgName: g.name});
      } catch {} // refused or failed: names only
      return map;
    })();
    projectCache = {team: t, p};
    return p;
  }
  async function withProjects(servers) {
    const map = await projectIndex(), list = [...map.values()];
    for (const s of servers) {
      let p = s.project_id && map.get(s.project_id);
      if (!p && s.project_name) { const same = list.filter(x => x.name == s.project_name); if (same.length == 1) p = same[0]; }
      s._project = p || (s.project_name ? {name: s.project_name} : null);
    }
    return servers;
  }
  async function serverList() {
    if (serverCache && serverCache.team == team()) return serverCache.servers;
    let servers = (await all(`${base()}/servers?count=200`)).filter(s => !s.deleted_at || s.deleted_at.startsWith('0001'));
    if ((await policyData()).access) servers = await withCloudDetails(servers);
    await withProjects(servers);
    serverCache = {team: team(), servers};
    return servers;
  }
  // Records from /servers can lack the cloud details that system labels such as system.cloud_provider come from.
  // /all_servers (an admin endpoint) has them, so security admins merge them in by server ID. If it's refused or
  // missing, the records are used as they are and rules on those labels show as "couldn't check".
  async function withCloudDetails(servers, ids) {
    let extra;
    try { extra = await all(`${base()}/all_servers${ids ? '?' + ids.map(id => `id=${encodeURIComponent(id)}`).join('&') : ''}`); }
    catch { return servers; }
    const byId = new Map(extra.map(x => [x.id, x]));
    return servers.map(s => {
      const x = byId.get(s.id);
      if (!x) return s;
      const m = {...s, labels: {...(x.labels || {}), ...(s.labels || {})}};
      for (const k of ['cloud_provider', 'instance_details', 'canonical_name', 'os', 'os_type', 'access_address', 'alt_names'])
        if ((m[k] === undefined || m[k] === null || m[k] === '' || (Array.isArray(m[k]) && !m[k].length)) && k in x) m[k] = x[k];
      return m;
    });
  }
  const clearCaches = () => { policyCache = null; policyPromise = null; serverCache = null; projectCache = null; healthCache = null; licenceCache = null; memberCache = {}; badgeData = null; };

  // ---------- Policy evaluation ----------
  const PRIVILEGE = {
    principal_account_rdp: 'RDP as your own account', principal_account_ssh: 'SSH as your own account',
    password_checkout_rdp: 'RDP with a checked-out password', password_checkout_ssh: 'SSH with a checked-out password',
    reveal_password: 'Reveal password', update_password: 'Update password', rotate_password: 'Rotate password'
  };
  const CONDITION = {access_request: 'Needs an approved access request', gateway: 'Connects through a gateway', mfa: 'Needs MFA'};

  // System labels Okta creates for every server (listed in Okta's server agent documentation), worked out from the
  // server's own details. null means the server is known not to have the label. A label that can't be worked out
  // (system.azure_location: Azure details aren't in the server data) is left out, so rules using it show as
  // "couldn't check" rather than as not matching.
  function systemLabels(server) {
    const d = {}, set = (k, v) => { if (v !== undefined && v !== null && v !== '') d[k] = String(v).toLowerCase(); };
    set('system.hostname', server.hostname);
    set('system.canonical_name', server.canonical_name);
    set('system.os', server.os);
    set('system.os_type', server.os_type);
    if ('cloud_provider' in server) {
      const cp = String(server.cloud_provider || '').toLowerCase(), i = server.instance_details || {};
      d['system.cloud_provider'] = cp || null;
      if (cp == 'aws') { set('system.aws_account_id', i.account_id); set('system.aws_availability_zone', i.availability_zone); }
      else d['system.aws_account_id'] = d['system.aws_availability_zone'] = null;
      if (cp == 'gce') set('system.gcp_project_id', i.project_id); else d['system.gcp_project_id'] = null;
      if (cp != 'azure') d['system.azure_location'] = null;
    }
    return d;
  }

  // The parts of a rule that pick servers. Server rules pick servers directly. Active Directory account rules name
  // the servers their accounts can be used on: for RDP (servers) and for SSH (ssh_servers), by name or by label.
  function serverSelectors(r) {
    if (r.resource_type == 'server_based_resource') return (r.resource_selector?.selectors || []).map(s => ({s, via: 'server'}));
    if (r.resource_type != 'active_directory_based_resource') return [];
    const out = [];
    for (const c of r.resource_selector?.selectors || []) {
      const ad = c.selector || {};
      for (const s of ad.servers?.selectors || []) out.push({s, via: 'ad_rdp', ad});
      for (const s of ad.ssh_servers?.selectors || []) out.push({s, via: 'ad_ssh', ad});
    }
    return out;
  }
  function matchSelector(s, server, stored, derived) {
    let derivedUsed = false, unknown = false;
    if (s.selector_type == 'server_label') {
      const parts = Object.entries(s.selector?.server_selector?.labels || {}).map(([k, v]) => {
        if (stored[k] === v) return {ok: true, text: `${k} = ${v}`};
        if (k in derived) return derived[k] !== null && derived[k] == String(v).toLowerCase()
          ? (derivedUsed = true, {ok: true, text: `${k} = ${v} (from the server's details)`})
          : {ok: false, text: `${k} = ${v}`};
        if (k.startsWith('system.')) { unknown = true; return {ok: false, text: `${k} = ${v} (couldn't check this label)`}; }
        return {ok: false, text: `${k} = ${v}`};
      });
      return {match: parts.length > 0 && parts.every(x => x.ok), unknown, derivedUsed, how: parts.map(x => x.text).join(', ')};
    }
    if (['individual_server', 'individual_server_account'].includes(s.selector_type))
      return {match: s.selector?.server?.id == server.id, how: `Named server${s.selector?.username ? `, account ${s.selector.username}` : ''}`};
    return {match: false, unknown: true, how: `Selector type ${s.selector_type} not checked`};
  }
  // Which Active Directory accounts a rule covers, in words.
  function adAccounts(ad) {
    const out = [], ia = ad.individual_accounts, sa = ad.shared_accounts;
    if (ia) out.push(`individual accounts${ia.by_condition?.value ? ` matching ${ia.by_condition.value}` : ''}${ia.by_domain?.length ? ` in ${ia.by_domain.join(', ')}` : ''}`);
    if (sa) {
      const names = [...(sa.specific_accounts || []).map(a => a.account_name || a.account_sid), ...(sa.by_matching_names || [])];
      out.push(`shared accounts${names.length ? `: ${names.slice(0, 5).join(', ')}${names.length > 5 ? ` and ${names.length - 5} more` : ''}` : ''}${sa.by_domain?.length ? ` in ${sa.by_domain.join(', ')}` : ''}`);
    }
    return out.join('; ');
  }
  // Privileges that apply on this server. For Active Directory account rules, RDP applies to the servers picked for
  // RDP and SSH to those picked for SSH; reveal and rotate apply to the accounts wherever they are used.
  function privilegesFor(r, vias) {
    const on = (x, t) => x.privilege_type == t && x.privilege_value?.[t] !== false;
    const list = [];
    for (const x of r.privileges || []) {
      if (r.resource_type != 'active_directory_based_resource') { list.push(PRIVILEGE[x.privilege_type] || x.privilege_type); continue; }
      const v = x.privilege_value || {};
      if (on(x, 'password_checkout_rdp') && vias.has('ad_rdp'))
        list.push(`RDP with a checked-out Active Directory account${v.admin_level_permissions ? ', added to local Administrators' : v.remote_access_permissions ? ', added to Remote Desktop Users' : ''}`);
      else if (on(x, 'password_checkout_ssh') && vias.has('ad_ssh')) list.push('SSH with a checked-out Active Directory account');
      else if (on(x, 'reveal_password')) list.push('Reveal the account password');
      else if (on(x, 'rotate_password')) list.push('Rotate the account password');
    }
    return list;
  }

  // Returns one result per rule that picks servers. A rule matches if any of its server selections matches.
  // status: grants_you | grants_others | no_match | other_rg | inactive | unknown
  function evaluateServer(server, access, groups = access.myGroups) {
    const rg = access.projectToRg[server.project_id];
    const stored = server.labels || {}, derived = systemLabels(server);
    const inMyGroups = g => groups.some(m => m.id == g.id || m.name == g.name);
    const results = [];
    for (const p of access.policies) {
      const rgOk = !p.resource_group || p.resource_group.id == rg?.id;
      const groups = p.principals?.user_groups || [];
      const mine = groups.filter(inMyGroups).map(g => g.name);
      for (const [ruleIndex, r] of (p.rules || []).entries()) {
        const sels = serverSelectors(r);
        if (!sels.length) continue;
        const checked = sels.map(x => ({...x, ...matchSelector(x.s, server, stored, derived)}));
        const hits = checked.filter(x => x.match), match = hits.length > 0, unknown = !match && checked.some(x => x.unknown);
        const shown = match ? hits : checked;
        const ad = r.resource_type == 'active_directory_based_resource';
        const status = !p.active ? 'inactive' : !rgOk ? 'other_rg' : unknown ? 'unknown'
          : !match ? 'no_match' : mine.length ? 'grants_you' : 'grants_others';
        results.push({policyId: p.id, policy: p.name, rule: r.name, ruleIndex, status, ad,
          how: [...new Set(shown.map(x => x.how))].join('; ') + (ad ? ` (Active Directory account rule${shown.every(x => x.via == 'ad_ssh') ? ', SSH' : shown.every(x => x.via == 'ad_rdp') ? ', RDP' : ''})` : ''),
          derivedUsed: hits.some(x => x.derivedUsed),
          needsRequest: (r.conditions || []).some(c => c.condition_type == 'access_request'),
          yourGroups: mine, allGroups: groups.map(g => g.name),
          accounts: ad ? [...new Set(shown.map(x => adAccounts(x.ad)).filter(Boolean))].join('; ') : '',
          privileges: privilegesFor(r, new Set(shown.map(x => x.via))),
          conditions: (r.conditions || []).map(c => CONDITION[c.condition_type] || c.condition_type)});
      }
    }
    return {rg, results};
  }
  const accessSummary = (server, access) => {
    const yours = evaluateServer(server, access).results.filter(x => x.status == 'grants_you');
    return !yours.length ? 'none' : yours.some(x => !x.needsRequest) ? 'connect' : 'request';
  };

  // =====================================================================
  // Feature 1: access panel on server pages
  // =====================================================================
  const PANEL_CSS = `
    :host { all: initial; }
    .panel { position: fixed; top: 72px; right: 16px; width: 360px; max-height: calc(100vh - 96px); overflow: auto;
      font: 13px/1.45 ${FONT}; color: #1d2533; background: #fff; border: 1px solid #d5dbe4; border-radius: 6px;
      box-shadow: 0 6px 24px rgba(29,37,51,.14); z-index: 2147483000; }
    header { display: flex; align-items: center; gap: 8px; padding: 10px 12px; border-bottom: 1px solid #e6eaf0; position: sticky; top: 0; background: #fff; }
    header h2 { flex: 1; margin: 0; font-size: 13px; font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    button { font: inherit; color: #3a4558; background: none; border: 1px solid transparent; border-radius: 4px; padding: 2px 6px; cursor: pointer; }
    button:hover { background: #f1f4f8; } button:focus-visible { outline: 2px solid #2f6fd6; outline-offset: 1px; }
    .body { padding: 12px; } .collapsed .body, .collapsed footer { display: none; }
    .answer { font-size: 15px; font-weight: 600; margin: 0 0 2px; }
    .answer.yes { color: #1f7a4d; } .answer.no { color: #8a3b12; }
    .context { color: #5b6576; margin: 0 0 12px; }
    .context .addr { font: 12px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; color: #1d2533; background: #eef1f5; padding: 1px 5px; border-radius: 3px; user-select: all; }
    .rule { border-left: 3px solid #c9d1dc; padding: 6px 0 6px 10px; margin: 0 0 10px; }
    .rule.grants_you { border-color: #1f7a4d; } .rule.grants_others { border-color: #6b85b8; } .rule.unknown { border-color: #b7791f; }
    .rule h3 { margin: 0; font-size: 13px; font-weight: 600; } .rule .r { font-weight: 400; color: #5b6576; }
    a.olink { color: #2456a6; text-decoration: none; } a.olink:hover { text-decoration: underline; } a.olink:focus-visible { outline: 2px solid #2f6fd6; outline-offset: 1px; }
    .rule p { margin: 2px 0 0; color: #3a4558; }
    .note { color: #8a5a00; }
    details { margin: 4px 0 10px; } summary { cursor: pointer; color: #3a4558; font-weight: 600; padding: 4px 0; }
    .muted { color: #5b6576; } .err { color: #8a3b12; }
    footer { padding: 8px 12px 12px; color: #5b6576; font-size: 12px; border-top: 1px solid #e6eaf0; }
    .panel.left, .panel.dock-left { left: calc(var(--nav, 0px) + 16px); right: auto; }
    select.pos { font: inherit; font-size: 12px; color: #3a4558; padding: 2px 4px; border: 1px solid #cfd6e0; border-radius: 4px; background: #fff; }`;

  // In the page: a block under the console's heading that pushes the page down instead of covering it.
  // The OPA Optics tag makes clear the content isn't the console's own.
  const INLINE_CSS = `
    .chip { display: none; font-size: 11px; font-weight: 600; letter-spacing: .05em; text-transform: uppercase; color: #4a5466;
      background: #fff; border: 1px solid #d5dbe4; border-radius: 4px; padding: 1px 6px; white-space: nowrap; }
    .pill { font-weight: 600; }
    .panel.dock-inline { position: relative; top: auto; right: auto; bottom: auto; left: auto; width: auto; max-height: none; overflow: visible;
      z-index: auto; margin: 12px 0; border-radius: 8px; box-shadow: none; background: #fafbfc; display: block; }
    .panel.dock-inline.yes { border-color: #c8dfd0; background: #f5faf7; }
    .dock-inline header { position: static; background: transparent; border-bottom: 0; padding: 8px 12px; flex-wrap: wrap; }
    .dock-inline .chip { display: inline-block; }
    .panel.dock-inline header h2 { display: none; }
    .panel.dock-inline .sum { flex: 1 1 240px; min-width: 0; white-space: normal; order: 0; }
    .panel.dock-inline header select.pos { margin-right: 0; margin-left: auto; }
    .dock-inline .pill { display: inline-block; font-size: 12px; border-radius: 999px; padding: 2px 9px; margin-right: 4px; background: #eef1f5; color: #3a4558; }
    .dock-inline .yes .pill, .dock-inline .sum.yes .pill { background: #dff0e6; color: #15623a; }
    .dock-inline .sum.req .pill { background: #f8ead0; color: #6e4609; }
    .dock-inline .sum.no .pill { background: #f6e3da; color: #7a2e0c; }
    .facts { display: none; }
    .dock-inline .facts { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 4px 18px; padding: 0 12px 10px; }
    .facts:empty { display: none !important; }
    .facts b { display: block; font-size: 11px; font-weight: 600; letter-spacing: .04em; text-transform: uppercase; color: #5b6576; }
    .dock-inline .body { border-top: 1px solid #e3e8ee; padding: 10px 12px; max-height: none; overflow: visible; }
    .dock-inline footer { background: transparent; padding: 6px 12px 10px; }
    .fallback-note { display: none; } .fallback .fallback-note { display: inline; }`;

  // Server page: a banner along the bottom of the page. Overrides the side-panel layout used by the user panel.
  // Server page: by default a banner along the bottom of the page, beside the console's left-hand menu.
  // Can also be docked as a side panel on the right or left.
  const BANNER_CSS = PANEL_CSS + `
    .sum { font-weight: 600; } .sum.yes { color: #1f7a4d; } .sum.no { color: #8a3b12; } .sum.wait { color: #5b6576; font-weight: 400; }
    .answer { display: none; }
    header { flex-wrap: wrap; }
    .panel:not(.dock-bottom) .sum { order: 5; flex: 1 1 100%; }
    .panel:not(.dock-bottom) header h2 { flex: 1 1 100%; white-space: normal; }
    .panel:not(.dock-bottom) header select.pos { margin-right: auto; }
    .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 10px 16px; }
    .grid .rule { margin: 0; }
    details .grid { margin-top: 6px; }
    .dock-bottom { top: auto; bottom: 0; left: var(--nav, 0px); right: 0; width: auto; max-height: 45vh; border-radius: 0; border-width: 1px 0 0 1px;
      box-shadow: 0 -6px 24px rgba(29,37,51,.14); display: flex; flex-direction: column; overflow: hidden; }
    .dock-bottom header { padding: 8px 16px; }
    .dock-bottom header h2 { flex: 0 1 auto; }
    .dock-bottom .sum { flex: 1 1 auto; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .dock-bottom .body { flex: 1; overflow: auto; padding: 10px 16px 4px; }
    .dock-bottom .context { margin: 0 0 8px; }
    .dock-bottom details { margin: 8px 0 6px; }
    .dock-bottom footer { padding: 6px 16px 8px; }
    @media (max-width: 640px) { .dock-bottom { max-height: 60vh; left: 0; } .dock-bottom .sum { white-space: normal; } }` + INLINE_CSS;

  const panel = {host: null, root: null, lastServer: null, collapsed: false, dismissed: null, renderId: 0, hostname: '', dock: null, server: null, who: null};
  const SERVER_DOCKS = [INLINE, ['bottom', 'Bottom'], ...SIDES];
  const SERVER_CSS = BANNER_CSS + `
    .check { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin: 12px 0 4px; }
    .check label { font-weight: 600; margin-right: 4px; }
    .check input { font: inherit; padding: 4px 8px; border: 1px solid #cfd6e0; border-radius: 4px; min-width: 180px; }
    .check button[type=submit], button.export { font-weight: 600; border: 1px solid #cfd6e0; background: #fff; padding: 3px 10px; }
    .check-result:empty { display: none; }
    .check-result { margin: 4px 0 10px; padding: 8px 10px; border: 1px solid #e3e8ee; border-radius: 6px; background: #fff; }
    .check-result .answer { display: block; font-size: 14px; }
    .warn { background: #fbf1dc; color: #6b4500; padding: 6px 10px; border-radius: 4px; margin: 6px 0; }
    h3.sub { font-size: 13px; font-weight: 600; margin: 14px 0 4px; }
    .who-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin: 6px 0; }
    .who-head p { flex: 1; margin: 0; }
    .grp { margin: 4px 0 0; } .grp b { font-weight: 600; }
    button.person { font: inherit; color: #1f4f99; background: none; border: 0; padding: 0 2px; text-decoration: underline; text-decoration-color: #b8c7e0; }
    button.person:hover { background: #eef3fb; } button.person.off { color: #8a5a00; }`;

  const serverDock = () => SERVER_DOCKS.some(([v]) => v == settings.serverDock) ? settings.serverDock : 'inline';
  const collapseLabel = (inline, collapsed) => inline ? (collapsed ? 'Why?' : 'Hide details') : (collapsed ? 'Show details' : 'Hide details');

  function mountPanel() {
    if (panel.host) return;
    panel.host = document.createElement('div');
    panel.host.id = 'opa-optics-panel';
    panel.host.style.display = 'block';
    panel.root = panel.host.attachShadow({mode: 'open'});
    panel.root.innerHTML = `<style>${SERVER_CSS}</style><section class="panel" role="complementary" aria-label="OPA Optics: access to this server">
      <header><span class="chip">OPA Optics</span><h2>Access to this server</h2><span class="sum wait" aria-live="polite">Checking policies…</span>
        ${posSelect('serverDock', SERVER_DOCKS)}
        <button data-act="refresh" title="Reload policies and groups">Refresh</button>
        <button data-act="collapse" aria-expanded="true">Hide details</button>
        <button data-act="close" title="Close" aria-label="Close">×</button></header>
      <div class="facts"></div>
      <div class="body"></div>
      <footer>Worked out from policy data, not Okta's own check. <span class="fallback-note">The server's name wasn't found on this page, so this shows as a panel.</span></footer></section>`;
    panel.root.addEventListener('click', e => {
      const btn = e.target.closest('button'), act = btn?.dataset.act;
      if (act == 'close') { panel.host.remove(); panel.lastServer = null; panel.dismissed = serverIdFromUrl(); }
      if (act == 'collapse') {
        panel.collapsed = !panel.collapsed;
        if (panel.dock == 'inline') settings.inlineOpen = !panel.collapsed; else settings.bannerCollapsed = panel.collapsed;
        saveSettings(); applyPanelState();
      }
      if (act == 'refresh') { clearCaches(); renderPanel(serverIdFromUrl(), true); }
      if (act == 'who-export' && panel.who) exportWho(panel.who);
      if (btn?.classList.contains('person')) {
        const input = panel.root.querySelector('.check input');
        input.value = btn.dataset.user;
        runCheck(input.value);
      }
    });
    panel.root.addEventListener('submit', e => {
      e.preventDefault();
      runCheck(panel.root.querySelector('.check input').value);
    });
    panel.root.addEventListener('toggle', e => {
      if (e.target.matches?.('details.who') && e.target.open && !panel.who) loadWho();
    }, true);
    panel.root.addEventListener('change', e => {
      if (e.target.dataset.set != 'serverDock') return;
      settings.serverDock = e.target.value; saveSettings();
      placePanel();
    });
  }

  // Positions the panel and sets its classes for the position actually used.
  function placePanel() {
    if (!panel.host || !panel.server) return;
    const wanted = serverDock();
    const used = positionView(panel, wanted, panel.hostname, 'bottom');
    if (!used || used == 'waiting') return;
    if (used != panel.dock) {
      panel.dock = used;
      panel.collapsed = used == 'inline' ? !settings.inlineOpen : !!settings.bannerCollapsed;
    }
    const el = panel.root.querySelector('.panel');
    el.classList.remove('dock-inline', 'dock-bottom', 'dock-right', 'dock-left');
    el.classList.add(`dock-${used}`);
    el.classList.toggle('fallback', wanted == 'inline' && used != 'inline');
    panel.root.querySelector('select.pos').value = wanted;
    applyPanelState();
    applyLayout();
  }
  function applyPanelState() {
    const el = panel.root.querySelector('.panel'), btn = panel.root.querySelector('[data-act=collapse]');
    el.classList.toggle('collapsed', panel.collapsed);
    btn.textContent = btn.title = collapseLabel(panel.dock == 'inline', panel.collapsed);
    btn.setAttribute('aria-expanded', String(!panel.collapsed));
  }

  const ruleHtml = (x, who = 'your') => `<div class="rule ${x.status}">
      <h3>${policyLink(x.policyId, x.policy)} <span class="r">/ ${ruleLink(x.policyId, x.ruleIndex, x.rule)}</span></h3>
      <p>Matches on ${esc(x.how)}</p>
      ${x.status == 'grants_you' ? `<p>Through ${who} group${x.yourGroups.length > 1 ? 's' : ''}: ${esc(x.yourGroups.join(', '))}</p>`
        : x.allGroups.length ? `<p>Groups: ${esc(x.allGroups.join(', '))}</p>` : ''}
      ${x.accounts ? `<p>Active Directory accounts: ${esc(x.accounts)}</p>` : ''}
      <p>${esc(x.privileges.join(', ') || 'No privileges listed')}</p>
      ${x.conditions.length ? `<p class="note">${esc(x.conditions.join('. '))}</p>` : ''}
      ${x.derivedUsed ? `<p class="muted">Matched using a system label derived from the server's details.</p>` : ''}</div>`;
  const REASON = {no_match: "Doesn't match this server", other_rg: 'Policy belongs to another resource group', inactive: 'Policy is inactive'};
  const rulesWord = n => `${n} ${n == 1 ? 'policy rule' : 'policy rules'}`;
  const uniq = list => [...new Set(list)];
  const uniqBy = (list, key) => [...new Map(list.map(x => [key(x), x])).values()];

  async function renderPanel(serverId, force) {
    if (!serverId || serverId === panel.dismissed) return;
    if (serverId === panel.lastServer && !force) return;
    if (serverId !== panel.lastServer) { panel.host?.remove(); panel.server = null; }
    panel.lastServer = serverId;
    const id = ++panel.renderId;
    try {
      const d = await policyData();
      if (id !== panel.renderId) return;
      // Policy detail is for security admins only. Everyone else sees nothing on server pages.
      if (!d.access) { panel.host?.remove(); panel.server = null; return; }
      const [server] = await withProjects(await withCloudDetails([(await get(`${base()}/servers/${serverId}`)).body], [serverId]));
      if (id !== panel.renderId) return; // moved to another server while loading
      mountPanel();
      panel.server = server; panel.hostname = server.hostname; panel.who = null; panel.dock = null; panel.missSince = 0;
      panel.root.querySelector('h2').textContent = `Access to ${server.hostname}`;
      const {rg, results} = evaluateServer(server, d.access);
      const yours = results.filter(x => x.status == 'grants_you');
      const unknown = results.filter(x => x.status == 'unknown');
      const out = results.filter(x => REASON[x.status]);
      const covering = results.filter(x => x.status == 'grants_you' || x.status == 'grants_others');
      const standing = yours.some(x => !x.needsRequest);
      const sum = panel.root.querySelector('.sum');
      const viaPolicies = uniqBy(yours, x => x.policyId);
      sum.className = `sum ${!yours.length ? 'no' : standing ? 'yes' : 'yes req'}`;
      sum.innerHTML = !yours.length ? `<span class="pill">No access</span> No policy gives you access to this server.`
        : `<span class="pill">${standing ? 'You can connect' : 'You can request access'}</span> through ${esc(rulesWord(yours.length))}: ${viaPolicies.map(x => policyLink(x.policyId, x.policy)).join(', ')}`;
      panel.root.querySelector('.panel').classList.toggle('yes', !!yours.length);
      const facts = panel.root.querySelector('.facts');
      facts.innerHTML = yours.length ? [
        ['Through your groups', uniq(yours.flatMap(x => x.yourGroups)).join(', ')],
        ['Privileges', uniq(yours.flatMap(x => x.privileges)).join('; ') || 'None listed'],
        ['Conditions', uniq(yours.flatMap(x => x.conditions)).join('; ') || 'None']
      ].map(([k, v]) => `<div><b>${esc(k)}</b>${esc(v)}</div>`).join('') : '';
      const grid = list => `<div class="grid">${list}</div>`;
      panel.root.querySelector('.body').innerHTML = `
        <p class="context">Signed in as ${esc(d.me.name)}. ${esc(cap(server.os_type) || 'Unknown OS')} server ${
          server._project ? `in project ${projectHtml(server._project)}` : `in ${esc(rg?.name || 'an unknown resource group')}`}.${
          accessAddress(server) ? ` Access address <code class="addr">${esc(accessAddress(server))}</code>.` : ''}</p>
        ${yours.length ? grid(yours.map(x => ruleHtml(x)).join('')) : ''}
        ${unknown.length ? `<details open><summary>Couldn't check (${unknown.length})</summary>${grid(unknown.map(x => ruleHtml(x)).join(''))}</details>` : ''}
        <form class="check" autocomplete="off"><label for="opa-check">Check another user</label>
          <input id="opa-check" type="text" spellcheck="false" placeholder="Username" required>
          <button type="submit">Check</button></form>
        <div class="check-result" aria-live="polite"></div>
        <details class="who"><summary>Who has access (${rulesWord(covering.length)})</summary><div class="who-body"><p class="muted">Loading group members…</p></div></details>
        ${out.length ? `<details><summary>Ruled out (${out.length})</summary>${grid(out.map(x =>
          `<div class="rule"><h3>${policyLink(x.policyId, x.policy)} <span class="r">/ ${ruleLink(x.policyId, x.ruleIndex, x.rule)}</span></h3><p>${REASON[x.status]}. ${esc(x.how)}</p></div>`).join(''))}</details>` : ''}`;
      placePanel();
    } catch (e) {
      if (id !== panel.renderId) return;
      mountPanel();
      panel.server = panel.server || {hostname: ''};
      const sum = panel.root.querySelector('.sum');
      sum.className = 'sum no'; sum.textContent = "Couldn't check access.";
      panel.root.querySelector('.facts').innerHTML = '';
      panel.root.querySelector('.body').innerHTML = `<p class="err">${esc(e.message)}</p>`;
      placePanel();
    }
  }

  // ---------- Check another user ----------
  async function runCheck(name) {
    name = String(name || '').trim();
    const box = panel.root.querySelector('.check-result');
    if (!name || !panel.server?.id) return;
    const server = panel.server;
    box.innerHTML = `<p class="muted">Checking ${esc(name)}…</p>`;
    try {
      const d = await policyData();
      if (!d.access) { box.innerHTML = ''; return; }
      const user = (await get(`${base()}/users/${encodeURIComponent(name)}`)).body;
      const groups = await all(`${base()}/users/${encodeURIComponent(user.name)}/groups`);
      if (panel.server !== server) return;
      const results = evaluateServer(server, d.access, groups).results;
      const grants = results.filter(x => x.status == 'grants_you');
      const maybe = results.filter(x => x.status == 'unknown' && x.yourGroups.length);
      const standing = grants.some(x => !x.needsRequest);
      const status = String(user.status || '').toUpperCase();
      const link = `/t/${encodeURIComponent(team())}/users/u/${encodeURIComponent(user.name)}`;
      box.innerHTML = `
        <p class="answer ${grants.length ? 'yes' : 'no'}">${!grants.length ? (maybe.length ? `${esc(user.name)} might have access, through ${esc(rulesWord(maybe.length))} that couldn't be fully checked.` : `No policy gives ${esc(user.name)} access to this server.`)
          : `${esc(user.name)} can ${standing ? 'connect' : 'request access'} through ${esc(rulesWord(grants.length))}.`}${grants.length && maybe.length ? ` ${maybe.length} more couldn't be fully checked.` : ''}</p>
        <p class="context">In ${groups.length} group${groups.length == 1 ? '' : 's'}: ${esc(groups.map(g => g.name).join(', ') || 'none')}. <a href="${esc(link)}">Open their user page</a></p>
        ${status && status != 'ACTIVE' ? `<p class="warn">This user is ${esc(status.toLowerCase())}. Okta blocks their sign-in, so this access can't be used, but their groups still grant it on paper.</p>` : ''}
        ${grants.length ? `<div class="grid">${grants.map(x => ruleHtml(x, 'their')).join('')}</div>` : ''}
        ${maybe.length ? `<div class="grid">${maybe.map(x => ruleHtml(x, 'their')).join('')}</div>` : ''}`;
    } catch (e) {
      if (panel.server !== server) return;
      box.innerHTML = `<p class="err">${esc(e.status == 404 ? `No user called ${name} in this team.`
        : e.status == 403 || e.status == 401 ? "Your account can't read this user or their groups." : e.message)}</p>`;
    }
  }

  // ---------- Who has access ----------
  let memberCache = {};
  function groupMembers(name) {
    const k = `${team()}::${name}`;
    if (!memberCache[k]) memberCache[k] = all(`${base()}/groups/${encodeURIComponent(name)}/users`).catch(e => { delete memberCache[k]; throw e; });
    return memberCache[k];
  }
  // Every active rule that matches the server, plus rules that might (a label couldn't be checked), the groups
  // they name, and their members. Workloads aren't listed.
  async function whoHasAccess(server) {
    const d = await policyData();
    const results = evaluateServer(server, d.access, []).results;
    const rules = results.filter(x => x.status == 'grants_others'), maybe = results.filter(x => x.status == 'unknown');
    const members = {};
    for (const g of uniq([...rules, ...maybe].flatMap(x => x.allGroups))) members[g] = await groupMembers(g);
    const people = new Map();
    for (const x of rules) for (const g of x.allGroups) for (const u of members[g] || []) {
      const p = people.get(u.name) || people.set(u.name, {user: u, standing: false, request: false}).get(u.name);
      if (x.needsRequest) p.request = true; else p.standing = true;
    }
    const maybePeople = new Map();
    for (const x of maybe) for (const g of x.allGroups) for (const u of members[g] || []) if (!people.has(u.name)) maybePeople.set(u.name, u);
    return {server, rules, maybe, members, people: [...people.values()], maybePeople: [...maybePeople.values()], at: new Date()};
  }
  async function loadWho() {
    const server = panel.server, box = panel.root.querySelector('.who-body');
    try {
      const w = await whoHasAccess(server);
      if (panel.server !== server) return;
      panel.who = w;
      const active = w.people.filter(p => isActiveStatus(p.user.status));
      const canConnect = active.filter(p => p.standing).length, requestOnly = active.filter(p => !p.standing).length;
      const inactive = w.people.length - active.length;
      const maybeActive = w.maybePeople.filter(u => isActiveStatus(u.status)).length;
      const LIMIT = 40;
      const person = u => `<button type="button" class="person${isActiveStatus(u.status) ? '' : ' off'}" data-user="${esc(u.name)}" title="Check ${esc(u.name)}">${esc(u.name)}${isActiveStatus(u.status) ? '' : ` (${esc(String(u.status || 'inactive').toLowerCase())})`}</button>`;
      const card = (x, maybe) => `<div class="rule ${maybe ? 'unknown' : 'grants_others'}">
          <h3>${policyLink(x.policyId, x.policy)} <span class="r">/ ${ruleLink(x.policyId, x.ruleIndex, x.rule)}</span></h3>
          ${maybe ? `<p class="note">${esc(x.how)}</p>` : x.ad ? `<p>${esc(x.how)}</p>` : ''}
          ${x.accounts ? `<p>Active Directory accounts: ${esc(x.accounts)}</p>` : ''}
          <p>${esc(x.privileges.join(', ') || 'No privileges listed')}${x.needsRequest ? '' : '. Standing access'}</p>
          ${x.conditions.length ? `<p class="note">${esc(x.conditions.join('. '))}</p>` : ''}
          ${x.allGroups.length ? x.allGroups.map(g => { const m = w.members[g] || [];
            return `<p class="grp"><b>${esc(g)}</b> <span class="muted">${m.filter(u => isActiveStatus(u.status)).length} active</span><br>${
              m.length ? m.slice(0, LIMIT).map(person).join(', ') + (m.length > LIMIT ? ` <span class="muted">and ${m.length - LIMIT} more, in the CSV</span>` : '') : '<span class="muted">No members</span>'}</p>`; }).join('')
            : '<p class="muted">No user groups. It may grant access to workloads only.</p>'}</div>`;
      box.innerHTML = !w.rules.length && !w.maybe.length ? `<p class="muted">No active policy rule covers this server.</p>` : `
        <div class="who-head"><p>${canConnect} ${canConnect == 1 ? 'person' : 'people'} can connect${requestOnly ? `, and ${requestOnly} more can request access` : ''}.${
          maybeActive ? ` ${maybeActive} more might, through rules that couldn't be fully checked.` : ''}${inactive ? ` ${inactive} group member${inactive == 1 ? ' isn\'t' : 's aren\'t'} active.` : ''}</p>
          <button type="button" class="export" data-act="who-export" title="Download everyone with access as a CSV file">Export CSV</button></div>
        ${w.rules.length ? `<div class="grid">${w.rules.map(x => card(x, false)).join('')}</div>` : ''}
        ${w.maybe.length ? `<h3 class="sub">Might also have access (${rulesWord(w.maybe.length)} couldn't be fully checked)</h3><div class="grid">${w.maybe.map(x => card(x, true)).join('')}</div>` : ''}
        <p class="muted">Click a name to check that person. Workloads aren't listed.</p>`;
    } catch (e) {
      if (panel.server === server) box.innerHTML = `<p class="err">${esc(e.status == 403 || e.status == 401 ? "Your account can't list the members of these groups." : e.message)}</p>`;
    }
  }
  function exportWho(w) {
    const at = w.at.toISOString(), rows = [];
    for (const [list, match] of [[w.rules, 'matches'], [w.maybe, "couldn't check"]])
      for (const x of list) for (const g of x.allGroups) for (const u of w.members[g] || [])
        rows.push([w.server.hostname, w.server.id, u.name, u.status, u.user_type, match, x.needsRequest ? 'on request' : 'standing',
          x.policy, x.rule, x.ad ? 'active directory account' : 'server', g, x.privileges.join('; '), x.accounts, x.conditions.join('; '), x.how, at]);
    downloadCsv(`OPA who has access - ${w.server.hostname} - ${at.slice(0, 10)}.csv`,
      ['server', 'server_id', 'user', 'user_status', 'user_type', 'rule_match', 'access', 'policy', 'rule', 'rule_type', 'via_group',
        'privileges', 'ad_accounts', 'conditions', 'matched_on', 'checked_at'], rows);
  }

  // =====================================================================
  // Feature 2: grouped server drawer on the home page
  // =====================================================================
  const STORE_KEY = 'opa-optics.grouped';
  const settings = Object.assign({by: 'project', segments: 2, label: '', mineOnly: false, autoOpen: true, staleDays: 7, bannerCollapsed: false,
    serverDock: 'inline', side: 'right', userDock: 'inline', inlineOpen: false, listBadges: true, listAddresses: true}, (() => {
    try { return JSON.parse(localStorage.getItem(STORE_KEY) || '{}'); } catch { return {}; }
  })());
  const saveSettings = () => { try { localStorage.setItem(STORE_KEY, JSON.stringify(settings)); } catch {} };
  // 1.6.0 made "in the page" the default position. Move anyone still on the old default banner to it, once.
  if (!settings.v) { if (settings.serverDock == 'bottom') settings.serverDock = 'inline'; settings.v = 2; saveSettings(); }
  const ACCESS_GROUP = {connect: 'You can connect', request: 'You can request access', none: 'No policy access'};

  const DRAWER_CSS = `
    :host { all: initial; }
    * { box-sizing: border-box; }
    .launch { position: fixed; right: 16px; bottom: 16px; z-index: 2147483000; font: 600 13px/1 ${FONT};
      color: #fff; background: #1d2533; border: 0; border-radius: 20px; padding: 10px 16px; cursor: pointer; box-shadow: 0 4px 14px rgba(29,37,51,.25); }
    .launch:focus-visible, button:focus-visible, select:focus-visible, input:focus-visible, a:focus-visible { outline: 2px solid #2f6fd6; outline-offset: 2px; }
    .launch.left { right: auto; left: calc(var(--nav, 0px) + 16px); }
    .drawer.left { right: auto; left: var(--nav, 0px); border-left: 0; border-right: 1px solid #d5dbe4; box-shadow: 8px 0 28px rgba(29,37,51,.16); }
    select.pos { font-size: 12px; padding: 2px 4px; }
    .drawer { position: fixed; top: 0; right: 0; height: 100vh; width: min(520px, 100vw); z-index: 2147483001; display: flex; flex-direction: column;
      font: 13px/1.45 ${FONT}; color: #1d2533; background: #fff; border-left: 1px solid #d5dbe4; box-shadow: -8px 0 28px rgba(29,37,51,.16); }
    header { padding: 14px 16px 10px; border-bottom: 1px solid #e6eaf0; }
    .top { display: flex; align-items: center; gap: 8px; }
    h2 { flex: 1; margin: 0; font-size: 15px; font-weight: 600; }
    .count { color: #5b6576; font-weight: 400; }
    button.x { font: inherit; color: #3a4558; background: none; border: 0; padding: 4px 8px; border-radius: 4px; cursor: pointer; }
    button.x.close { font-size: 18px; line-height: 1; }
    button.x:hover { background: #f1f4f8; }
    .controls { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; align-items: center; }
    input[type=search] { flex: 1 1 100%; font: inherit; padding: 7px 10px; border: 1px solid #cfd6e0; border-radius: 4px; }
    label { color: #3a4558; display: flex; align-items: center; gap: 6px; }
    select { font: inherit; padding: 4px 6px; border: 1px solid #cfd6e0; border-radius: 4px; background: #fff; }
    .list { flex: 1; overflow: auto; padding: 4px 0 16px; }
    details { border-bottom: 1px solid #eef1f5; }
    summary { list-style: none; cursor: pointer; display: flex; align-items: baseline; gap: 8px; padding: 10px 16px; font-weight: 600; position: sticky; top: 0; background: #fff; }
    summary::-webkit-details-marker { display: none; }
    summary::before { content: '▸'; color: #8792a3; width: 10px; } details[open] > summary::before { content: '▾'; }
    summary .n { color: #5b6576; font-weight: 400; }
    .srv { position: relative; display: grid; grid-template-columns: 1fr auto; gap: 2px 12px; padding: 7px 16px 7px 34px; }
    .srv:hover { background: #f5f7fa; }
    a.go { color: inherit; text-decoration: none; } a.go::after { content: ''; position: absolute; inset: 0; }
    .srv a.olink { position: relative; z-index: 1; }
    a.olink { color: #2456a6; text-decoration: none; } a.olink:hover { text-decoration: underline; } a.olink:focus-visible { outline: 2px solid #2f6fd6; outline-offset: 1px; }
    summary a.olink { font-weight: 400; font-size: 12px; margin-left: auto; }
    .host { font-weight: 500; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .meta { grid-column: 1; color: #5b6576; font-size: 12px; }
    .addr { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; color: #1d2533; }
    .badge { grid-row: 1 / span 2; grid-column: 2; align-self: center; font-size: 12px; padding: 2px 8px; border-radius: 10px; white-space: nowrap; }
    .badge.connect { color: #1f7a4d; background: #e7f4ec; } .badge.request { color: #8a5a00; background: #fbf1dc; } .badge.none { color: #5b6576; background: #eef1f5; }
    .empty, .msg { padding: 24px 16px; color: #5b6576; } .err { color: #8a3b12; }
    footer { padding: 8px 16px 12px; color: #5b6576; font-size: 12px; border-top: 1px solid #e6eaf0; }
    .tabs { display: flex; gap: 4px; margin-top: 10px; border-bottom: 1px solid #e6eaf0; }
    .tab { font: inherit; font-weight: 600; color: #5b6576; background: none; border: 0; border-bottom: 2px solid transparent; padding: 6px 10px; cursor: pointer; }
    .tab[aria-selected=true] { color: #1d2533; border-bottom-color: #1d2533; }
    .hhead { display: flex; align-items: center; gap: 8px; padding: 16px 16px 4px; }
    .hhead h3 { flex: 1; margin: 0; font-size: 14px; }
    .hhead .n { color: #5b6576; font-weight: 400; }
    button.mini { font: inherit; font-size: 12px; font-weight: 600; color: #3a4558; background: #fff; border: 1px solid #cfd6e0; border-radius: 4px; padding: 3px 8px; cursor: pointer; }
    .item { display: block; padding: 4px 16px 4px 34px; color: inherit; text-decoration: none; }
    a.item:hover { background: #f5f7fa; }
    .item .sub { display: block; color: #5b6576; font-size: 12px; }
    .item.flag { box-shadow: inset 3px 0 0 #b7791f; }
    .fine { padding: 4px 16px 4px 34px; color: #1f7a4d; }
    .hnote { padding: 2px 16px 0; color: #5b6576; font-size: 12px; }
    .ltable { margin: 8px 16px 0; border: 1px solid #e6eaf0; border-radius: 6px; }
    .lrow { display: grid; grid-template-columns: 1fr 84px 52px 56px; gap: 8px; align-items: start; padding: 8px 10px; border-top: 1px solid #eef1f5; }
    .lrow:first-child { border-top: 0; }
    .lh { color: #5b6576; font-size: 12px; font-weight: 600; padding-top: 6px; padding-bottom: 6px; background: #f8fafc; }
    .lname { font-weight: 600; } .lname .sub { display: block; font-weight: 400; color: #5b6576; font-size: 12px; }
    .lin input, .lbuy input { font: inherit; width: 100%; padding: 4px 6px; border: 1px solid #cfd6e0; border-radius: 4px; }
    .lrate { color: #5b6576; padding-top: 5px; } .lru { text-align: right; font-weight: 600; padding-top: 5px; font-variant-numeric: tabular-nums; }
    .lh div:last-child, .ltotal div:last-child { text-align: right; }
    .ltotal { font-weight: 700; background: #f8fafc; }
    .lbuy { margin: 12px 16px 4px; } .lbuy label { font-weight: 600; } .lbuy input { width: 110px; }
    .lstatus { margin: 8px 0 0; } .ok { color: #1f7a4d; font-weight: 600; } .over { color: #a33a12; font-weight: 600; }
    .vh { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
    button.mini[disabled] { opacity: .5; cursor: default; }
    @media (prefers-reduced-motion: no-preference) { .drawer { animation: in .16s ease-out; } @keyframes in { from { transform: translateX(16px); opacity: 0; } } }`;

  const drawer = {host: null, root: null, open: false, query: '', data: null, wasHome: false, tab: 'servers'};

  function mountDrawer() {
    if (drawer.host && document.body.contains(drawer.host)) return;
    drawer.host = document.createElement('div');
    drawer.host.id = 'opa-optics-grouped';
    drawer.root = drawer.host.attachShadow({mode: 'open'});
    drawer.root.innerHTML = `<style>${DRAWER_CSS}</style><button class="launch" aria-haspopup="dialog" aria-expanded="false">Grouped servers</button><div class="slot"></div>`;
    drawer.root.querySelector('.launch').addEventListener('click', () => { drawer.open = !drawer.open; drawDrawer(); });
    drawer.root.addEventListener('keydown', e => {
      if (e.key == 'Escape' && drawer.open) { drawer.open = false; drawDrawer(); drawer.root.querySelector('.launch').focus(); }
    });
    document.body.appendChild(drawer.host);
    applyLayout();
  }

  async function loadDrawerData() {
    const [servers, d] = await Promise.all([serverList(), policyData()]);
    servers.forEach(s => { s._access = d.access ? accessSummary(s, d.access) : undefined; });
    drawer.data = {team: team(), servers, hasAccess: !!d.access, isAdmin: d.isAdmin};
  }

  const groupKey = s => {
    switch (settings.by) {
      case 'os': return cap(s.os_type) || 'Unknown type';
      case 'prefix': {
        const parts = String(s.hostname || '').toLowerCase().split(/[-_.]/);
        return parts.length > settings.segments ? parts.slice(0, settings.segments).join('-') : 'Other names';
      }
      case 'label': return (s.labels || {})[settings.label] ?? `No ${settings.label} label`;
      case 'access': return ACCESS_GROUP[s._access] || 'Unknown';
      default: return s.project_name || 'No project';
    }
  };

  function serverRow(s) {
    const badge = s._access ? `<span class="badge ${s._access}">${{connect: 'Connect', request: 'Request', none: 'No access'}[s._access]}</span>` : '';
    const seen = s.last_seen && !s.last_seen.startsWith('0001') ? `seen ${new Date(s.last_seen).toLocaleDateString()}` : '';
    const meta = [s.os || cap(s.os_type), s.state ? String(s.state).toLowerCase() : '', seen].filter(Boolean).join(', ');
    // Grouped by project, the group heading carries the project link instead.
    const proj = settings.by != 'project' && s._project ? projectHtml(s._project, false) : '';
    const addr = shownAddress(s);
    const bits = [addr ? `<span class="addr" title="Access address">${esc(addr)}</span>` : '', proj, esc(meta)].filter(Boolean).join(' · ');
    return `<div class="srv"><a class="go host" href="/t/${encodeURIComponent(drawer.data.team)}/servers/${encodeURIComponent(s.id)}/accounts">${esc(s.hostname)}</a>${
      badge}<span class="meta">${bits}</span></div>`;
  }

  function listHtml() {
    const {servers: allServers, hasAccess} = drawer.data;
    const q = drawer.query.trim().toLowerCase();
    let servers = allServers.filter(s => !q || [s.hostname, accessAddress(s), s.canonical_name, ...(Array.isArray(s.alt_names) ? s.alt_names : []),
      s.project_name, s.os, s.os_type, ...Object.values(s.labels || {})].some(v => String(v || '').toLowerCase().includes(q)));
    if (settings.mineOnly && hasAccess) servers = servers.filter(s => s._access != 'none');
    if (!servers.length) return `<p class="empty">No servers match. Clear the search${settings.mineOnly ? ' or the access filter' : ''} to see all ${allServers.length}.</p>`;
    const groups = {};
    for (const s of servers) (groups[groupKey(s)] ||= []).push(s);
    const order = settings.by == 'access' ? Object.values(ACCESS_GROUP) : null;
    const names = Object.keys(groups).sort((a, b) => order ? order.indexOf(a) - order.indexOf(b) : a.localeCompare(b, undefined, {numeric: true}));
    const openAll = names.length <= 6 || !!q;
    // Only when every server in the group is in the same project: projects in different resource groups can share a name.
    const headLink = n => { if (settings.by != 'project') return ''; const p = groups[n][0]._project;
      return p?.id && groups[n].every(x => x._project?.id == p.id) ? `${p.rgName ? `<span class="n">${esc(p.rgName)}</span>` : ''}${linkTo(CONSOLE.project(p.rgId, p.id), 'Open project', `Open ${p.name} in the console`)}` : ''; };
    return names.map(n => `<details ${openAll ? 'open' : ''}><summary>${esc(n)} <span class="n">${groups[n].length}</span>${headLink(n)}</summary>
      ${groups[n].sort((a, b) => a.hostname.localeCompare(b.hostname, undefined, {numeric: true})).map(serverRow).join('')}</details>`).join('');
  }

  function drawDrawer() {
    const slot = drawer.root.querySelector('.slot');
    drawer.root.querySelector('.launch').setAttribute('aria-expanded', String(drawer.open));
    drawer.root.querySelector('.launch').classList.toggle('left', settings.side == 'left');
    if (!drawer.open) { slot.innerHTML = ''; return; }
    const shell = inner => `<section class="drawer${settings.side == 'left' ? ' left' : ''}" role="region" aria-label="Grouped servers">${inner}</section>`;
    if (!drawer.data || drawer.data.team != team()) {
      slot.innerHTML = shell(`<p class="msg">Loading servers…</p>`);
      loadDrawerData().then(drawDrawer).catch(e => { slot.innerHTML = shell(`<p class="msg err">${esc(e.message)}</p>`); });
      return;
    }
    const {servers, hasAccess, isAdmin} = drawer.data;
    const tabs = isAdmin ? `<div class="tabs" role="tablist">
        <button class="tab" role="tab" data-tab="servers" aria-selected="${!['health', 'licence'].includes(drawer.tab)}">Servers</button>
        <button class="tab" role="tab" data-tab="health" aria-selected="${drawer.tab == 'health'}">Health</button>
        <button class="tab" role="tab" data-tab="licence" aria-selected="${drawer.tab == 'licence'}">Licence</button></div>` : '';
    const wireCommon = () => {
      slot.querySelector('[data-act=close]').addEventListener('click', () => { drawer.open = false; drawDrawer(); });
      slot.querySelector('[data-act=refresh]').addEventListener('click', () => { clearCaches(); drawer.data = null; drawDrawer(); });
      slot.querySelectorAll('[data-tab]').forEach(t => t.addEventListener('click', () => { drawer.tab = t.dataset.tab; drawDrawer(); }));
      slot.querySelectorAll('[data-set]').forEach(el => el.addEventListener('change', () => {
        const k = el.dataset.set;
        settings[k] = el.type == 'checkbox' ? el.checked : ['segments', 'staleDays'].includes(k) ? Number(el.value) : el.value;
        saveSettings(); drawDrawer();
      }));
    };
    if (drawer.tab == 'licence' && isAdmin) {
      const ready = licenceCache && licenceCache.team == team();
      slot.innerHTML = shell(`
        <header><div class="top"><h2>Resource units</h2>
          <button class="mini" data-export="licence" ${ready ? '' : 'disabled'}>Export CSV</button>
          ${posSelect('side', SIDES)}
          <button class="x" data-act="refresh" title="Count again">Refresh</button>
          <button class="x close" data-act="close" aria-label="Close">×</button></div>${tabs}</header>
        <div class="list">${ready ? licenceHtml(licenceCache) : '<p class="msg">Counting users, servers, SaaS apps and Active Directory accounts…</p>'}</div>
        <footer>Estimate only, from the resource unit calculator's rates. Not an official quote.</footer>`);
      wireCommon();
      if (ready) { wireLicence(slot); slot.querySelector('[data-export=licence]').addEventListener('click', exportLicence); }
      else loadLicence().then(() => { if (drawer.open && drawer.tab == 'licence') drawDrawer(); })
        .catch(e => { const l = slot.querySelector('.list'); if (l) l.innerHTML = `<p class="msg err">${esc(e.message)}</p>`; });
      return;
    }
    if (drawer.tab == 'health' && isAdmin) {
      const ready = healthCache && healthCache.team == team();
      slot.innerHTML = shell(`
        <header><div class="top"><h2>Team health</h2>
          ${posSelect('side', SIDES)}
          <button class="x" data-act="refresh" title="Reload servers, policies and roles">Refresh</button>
          <button class="x close" data-act="close" aria-label="Close">×</button></div>${tabs}</header>
        <div class="list">${ready ? healthHtml(healthCache) : `<p class="msg">Checking ${hasAccess ? 'policies, ' : ''}servers and roles…</p>`}</div>
        <footer>${hasAccess ? "Server and Active Directory account rules. Coverage ignores who is in each policy's groups. Worked out from policy data, not Okta's own check." : 'Policy checks are shown to security admins.'}</footer>`);
      wireCommon();
      slot.querySelectorAll('[data-export]').forEach(b => b.addEventListener('click', () => exportHealth(b.dataset.export)));
      if (!ready) loadHealth().then(() => { if (drawer.open && drawer.tab == 'health') drawDrawer(); })
        .catch(e => { const l = slot.querySelector('.list'); if (l) l.innerHTML = `<p class="msg err">${esc(e.message)}</p>`; });
      return;
    }
    const keys = [...new Set(servers.flatMap(s => Object.keys(s.labels || {})))].sort();
    if (settings.by == 'label' && !keys.includes(settings.label)) settings.label = keys[0] || '';
    if ((settings.by == 'label' && !keys.length) || (settings.by == 'access' && !hasAccess)) settings.by = 'project';
    slot.innerHTML = shell(`
      <header><div class="top"><h2>Servers <span class="count">${servers.length}</span></h2>
        ${posSelect('side', SIDES)}
          <button class="x" data-act="refresh" title="Reload servers and policies">Refresh</button>
        <button class="x close" data-act="close" aria-label="Close">×</button></div>${tabs}
        <div class="controls">
          <input type="search" placeholder="Search by name, access address, project, OS or label" value="${esc(drawer.query)}" aria-label="Search servers">
          <label>Group by <select data-set="by">
            <option value="project">Project</option><option value="os">Server type</option><option value="prefix">Name prefix</option>
            ${keys.length ? '<option value="label">Label</option>' : ''}${hasAccess ? '<option value="access">Your access</option>' : ''}</select></label>
          ${settings.by == 'prefix' ? `<label>Segments <select data-set="segments">${[1, 2, 3].map(n => `<option ${n == settings.segments ? 'selected' : ''}>${n}</option>`).join('')}</select></label>` : ''}
          ${settings.by == 'label' ? `<label>Label <select data-set="label">${keys.map(k => `<option ${k == settings.label ? 'selected' : ''}>${esc(k)}</option>`).join('')}</select></label>` : ''}
          ${hasAccess ? `<label><input type="checkbox" data-set="mineOnly" ${settings.mineOnly ? 'checked' : ''}> Only servers I can reach</label>` : ''}
          ${hasAccess ? `<label><input type="checkbox" data-set="listBadges" ${settings.listBadges ? 'checked' : ''}> Access badges in the console's lists</label>` : ''}
          <label><input type="checkbox" data-set="listAddresses" ${settings.listAddresses ? 'checked' : ''}> Access address and project in the console's lists</label>
          <label><input type="checkbox" data-set="autoOpen" ${settings.autoOpen ? 'checked' : ''}> Open automatically</label>
        </div></header>
      <div class="list">${listHtml()}</div>
      <footer>${hasAccess ? "Access badges are worked out from policy data, not Okta's own check." : 'Showing the servers your account can list.'}</footer>`);
    slot.querySelector('select[data-set=by]').value = settings.by;
    wireCommon();
    const search = slot.querySelector('input[type=search]');
    search.addEventListener('input', () => { drawer.query = search.value; slot.querySelector('.list').innerHTML = listHtml(); });
  }



  // =====================================================================
  // Feature 4: team health (policies, server agents, admin roles), shown in the drawer's Health tab
  // =====================================================================
  let healthCache = null;
  const parseVer = v => String(v || '').split(/[.\-+]/).map(n => parseInt(n, 10)).filter(n => !isNaN(n));
  const cmpVer = (a, b) => { const x = parseVer(a), y = parseVer(b); for (let i = 0; i < Math.max(x.length, y.length); i++) { const d = (x[i] || 0) - (y[i] || 0); if (d) return d; } return 0; };
  const daysSince = t => !t || String(t).startsWith('0001') ? null : Math.floor((Date.now() - new Date(t)) / 864e5);
  const isActiveStatus = st => String(st || '').toUpperCase() == 'ACTIVE';
  // role_grants shape is not documented; show whatever it holds as readable text.
  const grantText = g => Array.isArray(g) ? g.map(x => typeof x == 'string' ? x : (x?.role || x?.name || x?.role_name || JSON.stringify(x))).join(', ')
    : g && typeof g == 'object' ? Object.keys(g).filter(k => g[k]).join(', ') : String(g ?? '');

  async function loadHealth() {
    if (healthCache && healthCache.team == team()) return healthCache;
    const d = await policyData();
    const b = base();
    const [servers, groups, serviceUsers] = await Promise.all([serverList(),
      all(`${b}/groups`).catch(e => (e.status == 401 || e.status == 403) ? null : Promise.reject(e)),
      all(`${b}/service_users`).catch(e => (e.status == 401 || e.status == 403) ? null : Promise.reject(e))]);
    const activePolicies = d.access ? d.access.policies.filter(p => p.active) : [];

    // Members of the groups that matter: groups used by active policies, and groups holding admin roles.
    const needed = new Set();
    for (const p of activePolicies) for (const g of p.principals?.user_groups || []) needed.add(g.name);
    for (const g of groups || []) if ((g.roles || []).length) needed.add(g.name);
    const members = {};
    for (const name of needed) members[name] = await all(`${b}/groups/${encodeURIComponent(name)}/users`).catch(e => (e.status == 401 || e.status == 403) ? [] : Promise.reject(e));

    // Which servers each active server rule matches, ignoring group membership.
    const key = (pid, rule) => `${pid}::${rule}`;
    const rules = new Map();
    for (const p of activePolicies) for (const [ruleIndex, r] of (p.rules || []).entries()) if (serverSelectors(r).length)
      rules.set(key(p.id, r.name), {policyId: p.id, policy: p.name, rule: r.name, ruleIndex, matched: 0, unknown: 0});
    const uncovered = [];
    for (const s of d.access ? servers : []) {
      let covered = false;
      for (const x of evaluateServer(s, d.access, []).results) {
        const k = rules.get(key(x.policyId, x.rule));
        if (!k) continue;
        if (x.status == 'grants_others') { k.matched++; covered = true; } else if (x.status == 'unknown') k.unknown++;
      }
      if (!covered) uncovered.push(s);
    }
    healthCache = {team: team(), servers, groups, serviceUsers, members, policies: d.access ? d.access.policies : null, activePolicies,
      rules: [...rules.values()], uncovered, at: new Date()};
    return healthCache;
  }

  function healthFindings(h) {
    const inactive = (h.policies || []).filter(p => !p.active);
    const noMatch = h.rules.filter(r => !r.matched && !r.unknown);
    const unchecked = h.rules.filter(r => !r.matched && r.unknown);
    const emptyGroups = new Map();
    const nobody = [];
    for (const p of h.activePolicies) {
      const gs = p.principals?.user_groups || [];
      let people = 0;
      for (const g of gs) {
        const n = (h.members[g.name] || []).filter(u => isActiveStatus(u.status)).length;
        people += n;
        if (!n) (emptyGroups.get(g.name) || emptyGroups.set(g.name, []).get(g.name)).push(p);
      }
      if (!people && !(p.principals?.workload_roles || []).length) nobody.push(p);
    }
    const stale = h.servers.map(s => ({s, days: daysSince(s.last_seen)}))
      .filter(x => x.days === null || x.days >= settings.staleDays).sort((a, b) => (b.days ?? 1e9) - (a.days ?? 1e9));
    const versions = {};
    for (const s of h.servers) (versions[s.sftd_version || 'Unknown'] ||= []).push(s);
    const latest = Object.keys(versions).filter(v => v != 'Unknown').sort(cmpVer).pop();
    const behind = latest ? h.servers.filter(s => s.sftd_version && cmpVer(s.sftd_version, latest) < 0) : [];
    const states = {};
    for (const s of h.servers) states[String(s.state || 'unknown').toLowerCase()] = (states[String(s.state || 'unknown').toLowerCase()] || 0) + 1;
    const adminGroups = (h.groups || []).filter(g => (g.roles || []).length).map(g => ({g, people: h.members[g.name] || []}));
    const serviceAdmins = (h.serviceUsers || []).filter(u => grantText(u.role_grants));
    return {inactive, noMatch, unchecked, emptyGroups, nobody, stale, versions, latest, behind, states, adminGroups, serviceAdmins};
  }

  function healthHtml(h) {
    const f = healthFindings(h);
    const t = encodeURIComponent(team());
    const srvLink = (s, sub) => `<a class="item" href="/t/${t}/servers/${encodeURIComponent(s.id)}/accounts">${esc(s.hostname)}${sub ? `<span class="sub">${esc(sub)}</span>` : ''}</a>`;
    const fine = text => `<p class="fine">${esc(text)}</p>`;
    const sec = (title, count, body, open) => `<details ${open ? 'open' : ''}><summary>${esc(title)} <span class="n">${count}</span></summary>${body}</details>`;
    const policyIssues = f.inactive.length + f.noMatch.length + f.nobody.length + f.emptyGroups.size + h.uncovered.length;

    const policySection = !h.policies ? '' : `
      <div class="hhead"><h3>Policies <span class="n">${policyIssues ? `${policyIssues} to review` : 'no issues found'}</span></h3><button class="mini" data-export="policies">Export CSV</button></div>
      ${sec('Inactive policies', f.inactive.length, f.inactive.length ? f.inactive.map(p => `<span class="item">${policyLink(p.id, p.name)}</span>`).join('') : fine('None.'), false)}
      ${sec('Server rules that match no servers', f.noMatch.length, f.noMatch.length
        ? f.noMatch.map(r => `<span class="item flag">${policyLink(r.policyId, r.policy)} / ${ruleLink(r.policyId, r.ruleIndex, r.rule)}<span class="sub">Check the rule's labels or named servers, and the policy's resource group.</span></span>`).join('')
        : fine('Every active server rule matches at least one server.'), f.noMatch.length > 0)}
      ${f.unchecked.length ? sec("Server rules that couldn't be checked", f.unchecked.length,
        f.unchecked.map(r => `<span class="item">${policyLink(r.policyId, r.policy)} / ${ruleLink(r.policyId, r.ruleIndex, r.rule)}<span class="sub">Uses a label or selector this tool doesn't evaluate.</span></span>`).join(''), false) : ''}
      ${sec('Active policies nobody can use', f.nobody.length, f.nobody.length
        ? f.nobody.map(p => `<span class="item flag">${policyLink(p.id, p.name)}<span class="sub">None of its groups has an active member. Check the groups are assigned to the Okta Privileged Access app in Okta.</span></span>`).join('')
        : fine('Every active policy has at least one active member.'), f.nobody.length > 0)}
      ${sec('Groups in active policies with no active members', f.emptyGroups.size, f.emptyGroups.size
        ? [...f.emptyGroups].map(([g, ps]) => `<span class="item">${esc(g)}<span class="sub">Used by ${ps.map(p => policyLink(p.id, p.name)).join(', ')}</span></span>`).join('')
        : fine('None.'), false)}
      ${sec('Servers no active policy covers', h.uncovered.length, h.uncovered.length
        ? h.uncovered.map(s => srvLink(s, [s._project ? [s._project.name, s._project.rgName].filter(Boolean).join(' in ') : s.project_name, cap(s.os_type)].filter(Boolean).join(', '))).join('')
        : fine('Every server is covered by at least one active server rule.'), false)}`;

    const verRows = Object.entries(f.versions).sort((a, b) => cmpVer(b[0], a[0]))
      .map(([v, list]) => `<span class="item">${esc(v)}${v == f.latest ? ' (latest in use)' : ''}<span class="sub">${list.length} server${list.length == 1 ? '' : 's'}</span></span>`).join('');
    const serverSection = `
      <div class="hhead"><h3>Server agents <span class="n">${h.servers.length} servers</span></h3><button class="mini" data-export="servers">Export CSV</button></div>
      <p class="hnote"><label>Flag servers not seen for <select data-set="staleDays">${[1, 7, 14, 30, 90].map(n => `<option value="${n}" ${n == settings.staleDays ? 'selected' : ''}>${n} day${n == 1 ? '' : 's'}</option>`).join('')}</select></label></p>
      ${sec(`Not seen for ${settings.staleDays}+ days`, f.stale.length, f.stale.length
        ? f.stale.map(x => srvLink(x.s, x.days === null ? 'Never seen' : `Last seen ${x.days} day${x.days == 1 ? '' : 's'} ago`)).join('')
        : fine('All servers checked in recently.'), f.stale.length > 0 && f.stale.length <= 20)}
      ${sec('Behind the latest agent version in use', f.behind.length, f.behind.length
        ? f.behind.map(s => srvLink(s, `Agent ${s.sftd_version}, latest in use is ${f.latest}`)).join('')
        : fine(f.latest ? `All servers run ${f.latest}.` : 'No agent versions reported.'), false)}
      ${sec('Agent versions', Object.keys(f.versions).length, verRows, false)}
      ${sec('Server states', Object.keys(f.states).length, Object.entries(f.states).map(([st, n]) => `<span class="item">${esc(cap(st))}<span class="sub">${n} server${n == 1 ? '' : 's'}</span></span>`).join(''), false)}`;

    const adminSection = `
      <div class="hhead"><h3>Admin roles <span class="n">${f.adminGroups.length} group${f.adminGroups.length == 1 ? '' : 's'}${h.serviceUsers ? `, ${f.serviceAdmins.length} service user${f.serviceAdmins.length == 1 ? '' : 's'}` : ''}</span></h3><button class="mini" data-export="admins">Export CSV</button></div>
      ${h.groups === null ? '<p class="hnote">Your account can\'t list groups.</p>' : ''}
      ${f.adminGroups.map(({g, people}) => {
        const inactive = people.filter(u => !isActiveStatus(u.status));
        return sec(`${g.name}: ${(g.roles || []).join(', ')}`, people.length,
          (g.federated_from_team ? `<p class="hnote">Federated from team ${esc(g.federated_from_team)}.</p>` : '') +
          (people.length ? people.map(u => `<span class="item${isActiveStatus(u.status) ? '' : ' flag'}">${esc(u.name)}<span class="sub">${esc(cap(String(u.status || '').toLowerCase()))}${u.user_type && u.user_type != 'human' ? `, ${esc(u.user_type)}` : ''}${isActiveStatus(u.status) ? '' : '. Still in an admin group.'}</span></span>`).join('') : fine('No members.')),
          inactive.length > 0);
      }).join('')}
      ${h.serviceUsers === null ? '<p class="hnote">Your account can\'t list service users.</p>'
        : sec('Service users with role grants', f.serviceAdmins.length, f.serviceAdmins.length
          ? f.serviceAdmins.map(u => `<span class="item">${esc(u.name)}<span class="sub">${esc(grantText(u.role_grants))}. ${esc(cap(String(u.status || '').toLowerCase()))}</span></span>`).join('')
          : fine('None.'), false)}`;

    return `<p class="hnote">Checked ${esc(h.at.toLocaleString())}.</p>${policySection}${serverSection}${adminSection}`;
  }

  function exportHealth(kind) {
    const h = healthCache;
    if (!h) return;
    const f = healthFindings(h), at = h.at.toISOString(), day = at.slice(0, 10);
    if (kind == 'policies' && h.policies) {
      const rows = [
        ...f.inactive.map(p => ['inactive_policy', p.name, '', '']),
        ...f.noMatch.map(r => ['rule_matches_no_servers', r.policy, r.rule, '']),
        ...f.unchecked.map(r => ['rule_not_checked', r.policy, r.rule, 'uses a label or selector not evaluated']),
        ...f.nobody.map(p => ['policy_no_active_members', p.name, '', '']),
        ...[...f.emptyGroups].map(([g, ps]) => ['group_no_active_members', ps.map(p => p.name).join('; '), '', g]),
        ...h.uncovered.map(s => ['server_not_covered', '', '', s.hostname])
      ].map(r => [...r, at]);
      downloadCsv(`OPA policy health - ${team()} - ${day}.csv`, ['finding', 'policy', 'rule', 'subject', 'checked_at'], rows);
    }
    if (kind == 'servers') {
      // The coverage column comes from policies, so it is only included for security admins.
      const uncovered = new Set(h.uncovered.map(s => s.id)), withPolicies = !!h.policies;
      downloadCsv(`OPA server health - ${team()} - ${day}.csv`,
        ['server', 'server_id', 'access_address', 'project', 'os', 'state', 'last_seen', 'days_since_seen', 'agent_version', 'behind_latest', ...(withPolicies ? ['covered_by_active_policy'] : []), 'checked_at'],
        h.servers.map(s => { const d = daysSince(s.last_seen); return [s.hostname, s.id, accessAddress(s), s.project_name, s.os || s.os_type, s.state,
          d === null ? '' : s.last_seen, d === null ? 'never' : d, s.sftd_version, f.latest && s.sftd_version && cmpVer(s.sftd_version, f.latest) < 0 ? 'yes' : 'no',
          ...(withPolicies ? [uncovered.has(s.id) ? 'no' : 'yes'] : []), at]; }));
    }
    if (kind == 'admins') {
      const rows = [];
      for (const {g, people} of f.adminGroups) {
        if (!people.length) rows.push(['group', g.name, (g.roles || []).join('; '), '', '', '', g.federated_from_team || '', at]);
        for (const u of people) rows.push(['group_member', g.name, (g.roles || []).join('; '), u.name, u.status, u.user_type, g.federated_from_team || '', at]);
      }
      for (const u of f.serviceAdmins) rows.push(['service_user', '', grantText(u.role_grants), u.name, u.status, u.user_type, '', at]);
      downloadCsv(`OPA admin roles - ${team()} - ${day}.csv`, ['type', 'group', 'roles', 'name', 'status', 'user_type', 'federated_from_team', 'checked_at'], rows);
    }
  }

  // =====================================================================
  // Feature 5: resource unit (licence) estimate, shown in the drawer's Licence tab
  // =====================================================================
  // Rates from the Okta Privileged Access resource unit calculator. An estimate only: Okta's own count is what is billed.
  const RU = {
    users:   {label: 'Users', rate: 0.5,  unit: 'user'},
    servers: {label: 'Servers', rate: 1, unit: 'server'},
    saas:    {label: 'SaaS apps', rate: 35, unit: 'app', cap: 25},
    ad:      {label: 'Active Directory accounts', rate: 0.25, unit: 'account'}
  };
  const LIC_KEY = 'opa-optics.licence';
  const licStore = (() => { try { return JSON.parse(localStorage.getItem(LIC_KEY) || '{}'); } catch { return {}; } })();
  const saveLic = () => { try { localStorage.setItem(LIC_KEY, JSON.stringify(licStore)); } catch {} };
  let licenceCache = null;
  const licOverrides = {}; // per team, this page session only, so an old manual figure is never mistaken for a current count
  const notZeroDate = t => t && !String(t).startsWith('0001');
  const optional = p => p.catch(e => (e.status == 401 || e.status == 403 || e.status == 404) ? null : Promise.reject(e));

  async function loadLicence() {
    if (licenceCache && licenceCache.team == team()) return licenceCache;
    const b = base();
    const [servers, users, serviceUsers, apps, adAccounts] = await Promise.all([
      serverList(), optional(all(`${b}/users?status=ACTIVE`)), optional(all(`${b}/service_users`)),
      optional(all(`${b}/connections/saas_apps`)), optional(all(`${b}/all_active_directory_accounts`))]);

    // Users: active human users plus active service users, each counted once.
    let userCount = null, humanCount = null, serviceCount = null;
    if (users) {
      const byId = new Map();
      for (const u of users) if (isActiveStatus(u.status) && !notZeroDate(u.deleted_at)) byId.set(u.id, u);
      for (const u of serviceUsers || []) if (isActiveStatus(u.status) && !notZeroDate(u.deleted_at)) byId.set(u.id, {...u, user_type: 'service'});
      const list = [...byId.values()];
      serviceCount = list.filter(u => u.user_type == 'service').length;
      humanCount = list.length - serviceCount;
      userCount = list.length;
    }

    // Servers: active and seen in the last 24 hours. A snapshot, not Okta's 24-hour average.
    const reporting = servers.filter(s => String(s.state || '').toUpperCase() == 'ACTIVE' && daysSince(s.last_seen) !== null && Date.now() - new Date(s.last_seen) < 864e5);

    // SaaS apps: connected app instances, several instances of the same app count once, Okta itself excluded.
    let appNames = null;
    if (apps) {
      const names = new Map();
      for (const a of apps) {
        const name = a.global_app_name || a.app_instance_name || a.id;
        if (/^okta$/i.test(String(name))) continue;
        (names.get(name) || names.set(name, []).get(name)).push(a.app_instance_name || name);
      }
      appNames = [...names].map(([name, instances]) => ({name, instances})).sort((x, y) => x.name.localeCompare(y.name));
    }

    // AD accounts: accounts brought under management (assigned to a project, or with a management date).
    let adManaged = null;
    if (adAccounts) adManaged = adAccounts.filter(a => a.project?.id || notZeroDate(a.brought_under_management_at));

    licenceCache = {team: team(), at: new Date(),
      found: {users: userCount, servers: reporting.length, saas: appNames ? appNames.length : null, ad: adManaged ? adManaged.length : null},
      humanCount, serviceCount, serversTotal: servers.length, appNames, adTotal: adAccounts ? adAccounts.length : null};
    return licenceCache;
  }

  function licenceFigures(l) {
    const o = licOverrides[l.team] || {};
    const rows = Object.entries(RU).map(([k, r]) => {
      const manual = o[k] !== undefined && o[k] !== '';
      const count = manual ? Math.max(0, Number(o[k]) || 0) : (l.found[k] ?? 0);
      const charged = r.cap ? Math.min(count, r.cap) : count;
      return {k, ...r, found: l.found[k], manual, count, charged, ru: charged * r.rate};
    });
    const total = Math.ceil(rows.reduce((n, r) => n + r.ru, 0) - 1e-9);
    const purchased = Number((licStore[l.team] || {}).purchased) || 0;
    return {rows, total, purchased, ud: o.users !== undefined && o.users !== '' ? null : l.humanCount};
  }

  const fmtRu = n => Number.isInteger(n) ? String(n) : n.toFixed(2).replace(/0$/, '');

  function licenceHtml(l) {
    const f = licenceFigures(l);
    const o = licOverrides[l.team] || {};
    const src = {
      users: l.found.users === null ? "Your account can't list users. Enter a figure."
        : `${l.humanCount} active user${l.humanCount == 1 ? '' : 's'} and ${l.serviceCount} active service user${l.serviceCount == 1 ? '' : 's'}.`,
      servers: `${l.found.servers} of ${l.serversTotal} servers are active and checked in within 24 hours. Okta bills the daily average, and the highest daily average for elastic fleets, so enter that if your fleet scales.`,
      saas: l.found.saas === null ? "Your account can't list SaaS apps. Enter a figure."
        : l.appNames.length ? `${l.appNames.map(a => a.instances.length > 1 ? `${a.name} (${a.instances.length} instances)` : a.name).join(', ')}. Charged for up to 25.` : 'No SaaS apps connected.',
      ad: l.found.ad === null ? "Your account can't list Active Directory accounts. Enter a figure."
        : `${l.found.ad} managed account${l.found.ad == 1 ? '' : 's'} of ${l.adTotal} discovered.`
    };
    const rows = f.rows.map(r => `
      <div class="lrow">
        <div class="lname">${esc(r.label)}<span class="sub">${esc(src[r.k])}</span></div>
        <label class="lin"><span class="vh">${esc(r.label)} count</span><input type="number" min="0" step="1" inputmode="numeric" data-lic="${r.k}" value="${esc(o[r.k] ?? '')}" placeholder="${esc(r.found ?? 0)}"></label>
        <div class="lrate">× ${fmtRu(r.rate)}</div>
        <div class="lru" data-ru="${r.k}">${fmtRu(r.ru)}</div>
      </div>`).join('');
    return `<p class="hnote">Counted ${esc(l.at.toLocaleString())}. Type over a count to try a different figure. Leave it blank to use the count found.</p>
      <div class="ltable">
        <div class="lrow lh"><div>Resource</div><div>Count</div><div>Rate</div><div>RUs</div></div>
        ${rows}
        <div class="lrow ltotal"><div>Total, rounded up</div><div></div><div></div><div data-ru="total">${f.total}</div></div>
      </div>
      <div class="lbuy">
        <label>Resource units bought <input type="number" min="0" step="1" inputmode="numeric" data-lic="purchased" value="${esc((licStore[l.team] || {}).purchased ?? '')}" placeholder="0"></label>
        <p class="lstatus" data-lic-status>${licenceStatus(f)}</p>
      </div>
      <p class="hnote" data-lic-ud>${udNote(f)}</p>
      <p class="hnote">An estimate, not a quote. It doesn't replace quoting in CPQ, and Okta's own count is what is billed. Users are active users in this team only; users Okta shows as locked out, password expired or suspended are counted if they are active here. Okta service accounts (Universal Directory accounts) aren't counted.</p>`;
  }

  function licenceStatus(f) {
    if (!f.purchased) return `Estimated use: <b>${f.total} RUs</b>. Enter the number bought to compare.`;
    const d = f.purchased - f.total;
    const pct = Math.round(f.total / f.purchased * 100);
    return d >= 0 ? `<span class="ok">Within licence:</span> ${f.total} of ${f.purchased} RUs (${pct}%), ${d} spare.`
      : `<span class="over">Over licence:</span> ${f.total} of ${f.purchased} RUs (${pct}%), ${-d} over.`;
  }
  const udNote = f => f.ud === null ? 'Universal Directory licences are also needed for each user, not counting service users.'
    : `Universal Directory licences are also needed for each user, not counting service users: ${f.ud} by this count.`;

  function wireLicence(slot) {
    const l = licenceCache;
    slot.querySelectorAll('[data-lic]').forEach(el => el.addEventListener('input', () => {
      const k = el.dataset.lic;
      if (k == 'purchased') { (licStore[l.team] ||= {}).purchased = el.value; saveLic(); }
      else (licOverrides[l.team] ||= {})[k] = el.value;
      const f = licenceFigures(l);
      for (const r of f.rows) slot.querySelector(`[data-ru="${r.k}"]`).textContent = fmtRu(r.ru);
      slot.querySelector('[data-ru=total]').textContent = f.total;
      slot.querySelector('[data-lic-status]').innerHTML = licenceStatus(f);
      slot.querySelector('[data-lic-ud]').textContent = udNote(f);
    }));
  }

  function exportLicence() {
    const l = licenceCache;
    if (!l) return;
    const f = licenceFigures(l), at = l.at.toISOString();
    const rows = f.rows.map(r => [r.label, r.found ?? 'not readable', r.manual ? r.count : '', r.charged, r.rate, r.ru, at]);
    rows.push(['Total (rounded up)', '', '', '', '', f.total, at]);
    if (f.purchased) rows.push(['Resource units bought', '', '', '', '', f.purchased, at]);
    if (l.appNames) for (const a of l.appNames) rows.push([`SaaS app: ${a.name}`, a.instances.length, '', '', '', '', at]);
    downloadCsv(`OPA resource units - ${team()} - ${at.slice(0, 10)}.csv`,
      ['resource', 'count_found', 'count_entered', 'count_charged', 'ru_per_unit', 'resource_units', 'counted_at'], rows);
  }

  // =====================================================================
  // Feature 3: a user's server access on user pages
  // =====================================================================
  const userKeyFromUrl = () => { const m = location.pathname.match(/^\/t\/[^\/]+\/users\/u\/([^\/?#]+)/); return m ? decodeURIComponent(m[1]) : null; };
  const USER_CSS = PANEL_CSS + `
    .panel { width: 400px; }
    .controls { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin: 0 0 12px; }
    select { font: inherit; padding: 3px 6px; border: 1px solid #cfd6e0; border-radius: 4px; background: #fff; color: #1d2533; }
    button.export { font-weight: 600; border: 1px solid #cfd6e0; padding: 4px 10px; }
    .grp { margin: 10px 0 2px; font-weight: 600; color: #3a4558; }
    .srv { position: relative; display: block; padding: 5px 0 5px 10px; border-left: 3px solid #c9d1dc; margin: 4px 0; }
    .srv.standing { border-color: #1f7a4d; } .srv.request { border-color: #b7791f; }
    .srv:hover { background: #f5f7fa; } a.go:focus-visible { outline: 2px solid #2f6fd6; outline-offset: 1px; }
    a.go { color: inherit; text-decoration: none; } a.go::after { content: ''; position: absolute; inset: 0; }
    .srv a.olink { position: relative; z-index: 1; }
    .host { font-weight: 500; } .via { color: #5b6576; font-size: 12px; display: block; }
    .addr { font: 12px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; color: #3a4558; margin-left: 8px; }
    .warn { background: #fbf1dc; color: #6b4500; padding: 8px 10px; border-radius: 4px; margin: 0 0 12px; }
    details > summary { font-size: 13px; }
    .client { padding: 5px 0 5px 10px; border-left: 3px solid #c9d1dc; margin: 4px 0; }
    .client.ACTIVE { border-color: #1f7a4d; } .client.PENDING { border-color: #b7791f; }
    .sum { display: none; }
    .panel.dock-inline .sum { display: block; }
    .panel.dock-inline .body > .answer { display: none; }
    footer.empty .foot-text { display: none; } .panel:not(.fallback) footer.empty { display: none; }
    .dock-inline .split { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 0 24px; align-items: start; }` + INLINE_CSS;

  const userView = {host: null, root: null, lastUser: null, dismissed: null, renderId: 0, collapsed: false, by: 'project', result: null, name: '', dock: null};
  const USER_DOCKS = [INLINE, ...SIDES];
  const userDock = () => USER_DOCKS.some(([v]) => v == settings.userDock) ? settings.userDock : 'inline';

  // Security admins get the user's server access; other admins get their enrolled clients only; others get nothing.
  async function userAccess(userKey) {
    const d = await policyData();
    if (!d.access && !d.isAdmin) return {nothing: true};
    const byId = new RegExp(`^${UUID}$`).test(userKey);
    let user;
    try { user = (await get(byId ? `${base()}/users_by_id/${encodeURIComponent(userKey)}` : `${base()}/users/${encodeURIComponent(userKey)}`)).body; }
    catch (e) { if ((e.status == 401 || e.status == 403) && !d.access) return {nothing: true}; throw e; }
    const [groups, servers, clientsResult] = await Promise.all([
      d.access ? all(`${base()}/users/${encodeURIComponent(user.name)}/groups`) : null, d.access ? serverList() : null,
      // all=true lets admins list another user's clients; filter on user_name as well in case the API ignores username
      all(`${base()}/clients?all=true&username=${encodeURIComponent(user.name)}&count=200`)
        .then(list => ({list: list.filter(c => c.user_name == user.name)}))
        .catch(e => ({error: e.status == 403 || e.status == 401 ? "Your account can't list this user's clients." : e.message}))
    ]);
    let rows = null;
    if (d.access) {
      rows = [];
      for (const s of servers) {
        const grants = evaluateServer(s, d.access, groups).results.filter(x => x.status == 'grants_you');
        if (grants.length) rows.push({server: s, kind: grants.some(g => !g.needsRequest) ? 'standing' : 'request', grants});
      }
      rows.sort((a, b) => a.server.hostname.localeCompare(b.server.hostname, undefined, {numeric: true}));
    }
    return {user, groups, rows, total: servers ? servers.length : 0, clients: clientsResult, evaluatedAt: new Date()};
  }

  const userGroupKey = s => userView.by == 'os' ? (cap(s.os_type) || 'Unknown type')
    : userView.by == 'prefix' ? (() => { const p = String(s.hostname || '').toLowerCase().split(/[-_.]/); return p.length > 2 ? p.slice(0, 2).join('-') : 'Other names'; })()
    : (s.project_name || 'No project');

  function userRowHtml(r) {
    const via = r.grants.map(g => `${policyLink(g.policyId, g.policy)} / ${ruleLink(g.policyId, g.ruleIndex, g.rule)}, via ${esc(g.yourGroups.join(', '))}${g.conditions.length ? `. ${esc(g.conditions.join('. '))}` : ''}`);
    return `<div class="srv ${r.kind}"><a class="go host" href="/t/${encodeURIComponent(team())}/servers/${encodeURIComponent(r.server.id)}/accounts">${esc(r.server.hostname)}</a>${
      shownAddress(r.server) ? `<span class="addr" title="Access address">${esc(shownAddress(r.server))}</span>` : ''}${
      r.server._project && userView.by != 'project' ? `<span class="via">Project ${projectHtml(r.server._project)}</span>` : ''}${via.map(v => `<span class="via">${v}</span>`).join('')}</div>`;
  }
  function userSectionHtml(title, rows, open) {
    if (!rows.length) return '';
    const groups = {};
    for (const r of rows) (groups[userGroupKey(r.server)] ||= []).push(r);
    const names = Object.keys(groups).sort((a, b) => a.localeCompare(b, undefined, {numeric: true}));
    return `<details ${open ? 'open' : ''}><summary>${esc(title)} (${rows.length})</summary>
      ${names.map(n => `<p class="grp">${esc(n)} <span class="muted">${groups[n].length}</span></p>${groups[n].map(userRowHtml).join('')}`).join('')}</details>`;
  }

  function clientsHtml(r, closed) {
    const c = r.clients;
    if (c.error) return `<details><summary>Enrolled clients</summary><p class="muted">${esc(c.error)}</p></details>`;
    const live = c.list.filter(x => x.state != 'DELETED'), removed = c.list.length - live.length;
    const order = {ACTIVE: 0, PENDING: 1};
    live.sort((a, b) => (order[a.state] ?? 2) - (order[b.state] ?? 2) || String(a.hostname).localeCompare(String(b.hostname)));
    const status = String(r.user.status || '').toUpperCase();
    const activeCount = live.filter(x => x.state == 'ACTIVE').length;
    const warn = status && status != 'ACTIVE' && activeCount
      ? `<p class="warn">${activeCount} client${activeCount == 1 ? ' is' : 's are'} still active for this ${esc(status.toLowerCase())} user. Consider revoking ${activeCount == 1 ? 'it' : 'them'} in the console.</p>` : '';
    const label = {ACTIVE: 'Active', PENDING: 'Waiting for approval'};
    return `<details ${warn || (!closed && live.length && live.length <= 10) ? 'open' : ''}><summary>Enrolled clients (${live.length})</summary>${warn}
      ${live.length ? live.map(x => `<div class="client ${esc(x.state)}"><span class="host">${esc(x.hostname || 'Unnamed device')}</span>
        <span class="via">${esc([x.os, label[x.state] || cap(String(x.state || 'unknown state').toLowerCase()), x.encrypted ? 'encrypted' : 'not encrypted', x.description].filter(Boolean).join(', '))}</span></div>`).join('')
        : `<p class="muted">No enrolled clients.</p>`}
      ${removed ? `<p class="muted">${removed} removed client${removed == 1 ? '' : 's'} not shown.</p>` : ''}</details>`;
  }

  function exportUserCsv(r) {
    const at = r.evaluatedAt.toISOString();
    const rows = [];
    for (const row of r.rows) for (const g of row.grants)
      rows.push([r.user.name, r.user.status, row.server.hostname, row.server.id, row.server.project_name, row.server.os_type,
        g.needsRequest ? 'on request' : 'standing', g.policy, g.rule, g.yourGroups.join('; '), g.privileges.join('; '), g.conditions.join('; '), at]);
    downloadCsv(`OPA access - ${r.user.name} - ${at.slice(0, 10)}.csv`,
      ['user', 'user_status', 'server', 'server_id', 'project', 'os_type', 'access', 'policy', 'rule', 'via_groups', 'privileges', 'conditions', 'evaluated_at'], rows);
  }

  function mountUserPanel() {
    if (userView.host) return;
    userView.host = document.createElement('div');
    userView.host.id = 'opa-optics-user';
    userView.host.style.display = 'block';
    userView.root = userView.host.attachShadow({mode: 'open'});
    userView.root.innerHTML = `<style>${USER_CSS}</style><section class="panel" role="complementary" aria-label="OPA Optics: server access for this user">
      <header><span class="chip">OPA Optics</span><h2>Server access</h2><span class="sum" aria-live="polite"></span>
        ${posSelect('userDock', USER_DOCKS)}
        <button data-act="refresh" title="Reload policies, groups and servers">Refresh</button>
        <button data-act="collapse" aria-expanded="true" title="Collapse">–</button>
        <button data-act="close" title="Close" aria-label="Close">×</button></header>
      <div class="body"></div>
      <footer><span class="foot-text">Server access is worked out from policy data, not Okta's own check. Server and Active Directory account rules; secret folder rules aren't included.</span> <span class="fallback-note">The username wasn't found on this page, so this shows as a panel.</span></footer></section>`;
    userView.root.addEventListener('click', e => {
      const btn = e.target.closest('button'), act = btn?.dataset.act;
      if (act == 'close') { userView.host.remove(); userView.lastUser = null; userView.dismissed = userKeyFromUrl(); }
      if (act == 'collapse') {
        userView.collapsed = !userView.collapsed;
        userView.root.querySelector('.panel').classList.toggle('collapsed', userView.collapsed);
        btn.textContent = userView.collapsed ? '+' : '–'; btn.setAttribute('aria-expanded', String(!userView.collapsed));
      }
      if (act == 'refresh') { clearCaches(); renderUser(userKeyFromUrl(), true); }
      if (act == 'export' && userView.result) exportUserCsv(userView.result);
    });
    userView.root.addEventListener('change', e => {
      if (e.target.dataset.set == 'userDock') { settings.userDock = e.target.value; saveSettings(); placeUser(); return; }
      if (e.target.dataset.set == 'by') { userView.by = e.target.value; drawUser(); }
    });
  }

  function placeUser() {
    if (!userView.host || !userView.result) return;
    const wanted = userDock();
    const used = positionView(userView, wanted, userView.name, settings.side == 'left' ? 'left' : 'right');
    if (!used || used == 'waiting') return;
    const changed = used != userView.dock;
    userView.dock = used;
    const el = userView.root.querySelector('.panel');
    el.classList.remove('dock-inline', 'dock-right', 'dock-left', 'left');
    el.classList.add(`dock-${used}`);
    if (used == 'left') el.classList.add('left');
    el.classList.toggle('fallback', wanted == 'inline' && used != 'inline');
    userView.root.querySelector('select.pos').value = wanted;
    if (changed && userView.result.user) drawUser(); // inline starts with the server lists closed
    applyLayout();
  }

  function drawUser() {
    const r = userView.result, body = userView.root.querySelector('.body'), sum = userView.root.querySelector('.sum');
    const inline = userView.dock == 'inline';
    const status = String(r.user.status || '').toUpperCase();
    const statusWarn = status && status != 'ACTIVE' ? `<p class="warn">This user is ${esc(status.toLowerCase())}. Okta blocks their sign-in${r.rows ? ", so this access can't be used, but their groups still grant it on paper" : ''}.</p>` : '';
    userView.root.querySelector('.panel').classList.toggle('yes', !!(r.rows && r.rows.length));
    if (!r.rows) {
      // Admins without the security admin role: enrolled clients only.
      userView.root.querySelector('h2').textContent = `Enrolled clients for ${r.user.name}`;
      const live = r.clients.list ? r.clients.list.filter(x => x.state != 'DELETED').length : null;
      sum.className = 'sum';
      sum.innerHTML = live === null ? '' : `<span class="pill">Clients</span> ${live} enrolled client${live == 1 ? '' : 's'}.`;
      userView.root.querySelector('footer').classList.add('empty');
      body.innerHTML = `${statusWarn}${clientsHtml(r)}`;
      return;
    }
    userView.root.querySelector('footer').classList.remove('empty');
    const standing = r.rows.filter(x => x.kind == 'standing'), request = r.rows.filter(x => x.kind == 'request');
    userView.root.querySelector('h2').textContent = `Server access for ${r.user.name}`;
    const text = !r.rows.length ? `No policy gives ${r.user.name} access to any of the ${r.total} servers.`
      : !standing.length ? `Can request access to ${request.length} of ${r.total} servers, with no standing access.`
      : `Can connect to ${standing.length} of ${r.total} servers${request.length ? `, and can request access to ${request.length} more` : ''}.`;
    sum.className = `sum ${!r.rows.length ? 'no' : standing.length ? 'yes' : 'yes req'}`;
    sum.innerHTML = `<span class="pill">${!r.rows.length ? 'No access' : standing.length ? 'Standing access' : 'On request only'}</span> ${esc(text)}`;
    body.innerHTML = `<p class="answer ${r.rows.length ? 'yes' : 'no'}">${esc(text)}</p>
      <p class="context">In ${r.groups.length} group${r.groups.length == 1 ? '' : 's'}: ${esc(r.groups.map(g => g.name).join(', ') || 'none')}.</p>
      ${statusWarn}
      ${r.rows.length ? `<div class="controls"><label class="muted">Group by <select data-set="by">
          <option value="project">Project</option><option value="os">Server type</option><option value="prefix">Name prefix</option></select></label>
        <button class="export" data-act="export" title="Download every grant as a CSV file">Export CSV</button></div>` : ''}
      <div class="split"><div>${userSectionHtml('Standing access', standing, !inline)}
      ${userSectionHtml('Needs an approved request', request, !inline && standing.length < 15)}</div>
      <div>${clientsHtml(r, inline)}</div></div>`;
    const sel = body.querySelector('select[data-set=by]');
    if (sel) sel.value = userView.by;
  }

  async function renderUser(userKey, force) {
    if (!userKey || userKey === userView.dismissed) return;
    if (userKey === userView.lastUser && !force) return;
    if (userKey !== userView.lastUser) { userView.host?.remove(); userView.result = null; }
    userView.lastUser = userKey;
    const id = ++userView.renderId;
    try {
      const r = await userAccess(userKey);
      if (id !== userView.renderId) return;
      if (r.nothing) { userView.host?.remove(); userView.result = null; return; }
      mountUserPanel();
      userView.result = r; userView.name = r.user.name; userView.dock = null; userView.missSince = 0;
      placeUser();
      drawUser();
    } catch (e) {
      if (id !== userView.renderId) return;
      mountUserPanel();
      userView.result = {error: true}; userView.name = new RegExp(`^${UUID}$`).test(userKey) ? '' : userKey;
      userView.root.querySelector('.sum').textContent = "Couldn't check this user.";
      userView.root.querySelector('.body').innerHTML = `<p class="err">${esc(e.status == 404 ? 'User not found. The page may use an identifier this tool does not recognise.' : e.message)}</p>`;
      placeUser();
    }
  }

  // =====================================================================
  // Feature 6: access badges (security admins) and access addresses (anyone who can list the server) next to server
  // names in the console's own lists
  // =====================================================================
  // Small chips are added inside any table cell whose text is exactly a known server's hostname: the access address
  // first, then the access badge. Nothing else in the cell is touched. If the console redraws the cell, the chips are
  // added again on the next check. The access address isn't policy data, so it doesn't need the security admin role.
  let badgeData = null, badgeLoading = null;
  const BADGE = {connect: ['Connect', '#15623a', '#dff0e6'], request: ['Request', '#6e4609', '#f8ead0'], none: ['No access', '#3f4857', '#e9ecf0']};
  const CELLS = 'td, [role=cell], [role=gridcell]';
  const MARKS = '[data-opa-optics-badge],[data-opa-optics-addr],[data-opa-optics-project]';
  function loadBadgeData() {
    if ((badgeData && badgeData.team == team()) || badgeLoading) return;
    const t = team();
    badgeLoading = Promise.all([policyData(), serverList()]).then(([d, servers]) => {
      const map = new Map();
      for (const s of servers) {
        if (!s.hostname) continue;
        map.set(String(s.hostname).trim().toLowerCase(), {kind: d.access ? accessSummary(s, d.access) : null, addr: shownAddress(s), project: s._project});
      }
      if (team() == t) badgeData = {team: t, map, access: !!d.access};
    }).catch(() => { if (team() == t) badgeData = {team: t, map: new Map(), access: false}; })
      .finally(() => { badgeLoading = null; });
  }
  function chip(type, value, project) {
    const href = type == 'project' && CONSOLE.project(project.rgId, project.id);
    const b = document.createElement(href ? 'a' : 'span');
    b.setAttribute(`data-opa-optics-${type}`, value);
    b.textContent = type == 'badge' ? BADGE[value][0] : type == 'project' ? project.name : value;
    if (type == 'project') {
      b.title = `OPA Optics: project${project.rgName ? ` ${project.name}, in resource group ${project.rgName}` : ''}${href ? '. Click to open it' : ''}`;
      b.style.cssText = `display:inline-block;margin-left:8px;padding:0 6px;border-radius:4px;font:12px/1.6 ${FONT};color:${href ? '#2456a6' : '#3a4558'};`
        + 'background:#eef3fb;vertical-align:middle;white-space:nowrap;text-decoration:none;';
      if (href) {
        b.href = href;
        // The console's rows can be clickable; keep the click to this link.
        b.addEventListener('click', e => e.stopPropagation());
      }
    } else if (type == 'badge') {
      const [, fg, bg] = BADGE[value];
      b.title = "OPA Optics: your access, worked out from policy data, not Okta's own check";
      b.style.cssText = `display:inline-block;margin-left:8px;padding:1px 8px;border-radius:999px;font:600 12px/1.6 ${FONT};color:${fg};background:${bg};vertical-align:middle;white-space:nowrap;`;
    } else {
      b.title = "OPA Optics: access address, the address clients connect to (from the server's record)";
      b.style.cssText = 'display:inline-block;margin-left:8px;padding:0 6px;border:1px solid #cfd6e0;border-radius:4px;'
        + 'font:12px/1.6 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:#3a4558;background:#f8fafc;vertical-align:middle;white-space:nowrap;';
    }
    return b;
  }
  function applyBadges() {
    const ready = badgeData && badgeData.team == team() && badgeData.map.size;
    const showAccess = ready && settings.listBadges && badgeData.access, showAddr = ready && settings.listAddresses;
    if (!showAccess && !showAddr) { document.querySelectorAll(MARKS).forEach(b => b.remove()); return; }
    for (const cell of document.querySelectorAll(CELLS)) {
      if (cell.textContent.length > 300) continue;
      const ours = [...cell.children].filter(c => c.matches(MARKS));
      const text = [...cell.childNodes].filter(n => !ours.includes(n)).map(n => n.textContent).join('').trim().toLowerCase();
      const s = badgeData.map.get(text);
      const want = [];
      if (showAddr && s?.addr) want.push(['addr', s.addr]);
      if (showAccess && s?.kind) want.push(['badge', s.kind]);
      // Not on that project's own pages, where it would only repeat the page.
      const p = s?.project;
      if (showAddr && p?.name && !(p.id && location.pathname.includes(`/projects/${p.id}`))) want.push(['project', p.id || p.name]);
      const TYPES = ['addr', 'project', 'badge'];
      want.sort((a, b) => TYPES.indexOf(a[0]) - TYPES.indexOf(b[0]));
      const have = ours.map(c => { const t = TYPES.find(t => c.hasAttribute(`data-opa-optics-${t}`)); return [t, c.getAttribute(`data-opa-optics-${t}`)]; });
      if (JSON.stringify(want) == JSON.stringify(have)) continue;
      ours.forEach(c => c.remove());
      for (const [type, value] of want) cell.appendChild(chip(type, value, p));
    }
  }

  // =====================================================================
  // Feature 8: API explorer (admins), a panel on any console page
  // =====================================================================
  // Calls the Okta Privileged Access API with the signed-in user's session, on this console's address only, under
  // /v1/. GET calls run straight away. Calls that change data (POST, PUT, PATCH, DELETE) are refused until "Allow
  // changes" is ticked, which lasts until the page is reloaded or closed and is never saved, and each one needs a
  // second click on a confirmation that shows the method, address and body. Okta's roles still decide what each call
  // may do. Request history and responses are kept in memory only, never in browser storage.
  const WRITE_METHODS = ['POST', 'PUT', 'PATCH', 'DELETE'];
  // Shortcuts to calls OPA Optics itself makes, so they're known to exist. {placeholders} are for you to fill in.
  const API_PRESETS = [
    ['Who am I', 'current_user'], ['My groups (with roles)', 'users/{username}/groups'],
    ['Servers', 'servers?count=200'], ['All servers (admin)', 'all_servers?count=200'], ['One server', 'servers/{server_id}'],
    ['Resource groups', 'resource_groups'], ['Projects in a resource group', 'resource_groups/{resource_group_id}/projects'],
    ['Security policies', 'security_policy'], ['One security policy', 'security_policy/{policy_id}'],
    ['Groups', 'groups'], ['Group members', 'groups/{group_name}/users'],
    ['Active users', 'users?status=ACTIVE'], ['One user', 'users/{username}'], ['Service users', 'service_users'],
    ['Clients for a user', 'clients?all=true&username={username}&count=200'],
    ['Active Directory accounts', 'all_active_directory_accounts'], ['SaaS app connections', 'connections/saas_apps']];
  const explorer = {host: null, root: null, open: false, unlocked: false, busy: false, history: [], changes: [], last: null, pending: null};

  const EXPLORER_CSS = `
    :host { all: initial; }
    * { box-sizing: border-box; }
    .launch { position: fixed; right: 16px; bottom: 60px; z-index: 2147483000; font: 600 12px/1 ${FONT}; color: #1d2533; background: #fff;
      border: 1px solid #cfd6e0; border-radius: 16px; padding: 7px 12px; cursor: pointer; box-shadow: 0 2px 8px rgba(29,37,51,.15); }
    .launch.left { right: auto; left: calc(var(--nav, 0px) + 16px); }
    button:focus-visible, select:focus-visible, input:focus-visible, textarea:focus-visible, a:focus-visible { outline: 2px solid #2f6fd6; outline-offset: 2px; }
    .ex { position: fixed; right: 16px; bottom: 16px; width: min(680px, calc(100vw - 32px)); height: min(78vh, 760px); z-index: 2147483002;
      display: flex; flex-direction: column; font: 13px/1.45 ${FONT}; color: #1d2533; background: #fff; border: 1px solid #d5dbe4;
      border-radius: 8px; box-shadow: 0 12px 36px rgba(29,37,51,.22); }
    .ex.left { right: auto; left: calc(var(--nav, 0px) + 16px); }
    .ex.writes { border-color: #c2410c; box-shadow: 0 0 0 2px #fed7aa, 0 12px 36px rgba(29,37,51,.22); }
    header { display: flex; align-items: center; gap: 8px; padding: 10px 14px; border-bottom: 1px solid #e6eaf0; }
    h2 { flex: 1; margin: 0; font-size: 14px; font-weight: 600; } h2 .t { color: #5b6576; font-weight: 400; }
    button { font: inherit; cursor: pointer; } button.x { color: #3a4558; background: none; border: 0; padding: 4px 8px; border-radius: 4px; font-size: 18px; line-height: 1; }
    select, input[type=text], textarea { font: inherit; border: 1px solid #cfd6e0; border-radius: 4px; padding: 5px 8px; background: #fff; color: #1d2533; }
    .mono, input.path, textarea, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
    .main { flex: 1; overflow: auto; padding: 10px 14px 14px; }
    .req { display: flex; gap: 6px; align-items: center; }
    .req input.path { flex: 1; min-width: 0; }
    .prefix { color: #5b6576; white-space: nowrap; }
    .send { font-weight: 600; color: #fff; background: #1d2533; border: 0; border-radius: 4px; padding: 6px 14px; }
    .send.danger { background: #b42318; } .send[disabled] { opacity: .5; cursor: default; }
    .row { display: flex; flex-wrap: wrap; gap: 6px 14px; align-items: center; margin-top: 8px; }
    label { display: inline-flex; gap: 6px; align-items: center; color: #3a4558; }
    textarea { width: 100%; min-height: 110px; margin-top: 8px; resize: vertical; }
    .warn { margin-top: 8px; padding: 8px 10px; border-radius: 4px; background: #fff4e5; color: #7a2e0b; }
    .confirm { margin-top: 10px; padding: 10px 12px; border-radius: 6px; background: #fef3f2; border: 1px solid #fecdca; color: #7a271a; }
    .confirm p { margin: 0 0 6px; } .confirm .mono { word-break: break-all; }
    .confirm pre { max-height: 140px; overflow: auto; background: #fff; border: 1px solid #fecdca; padding: 6px 8px; margin: 0 0 8px; }
    .confirm button { margin-right: 6px; border-radius: 4px; padding: 5px 12px; border: 1px solid #cfd6e0; background: #fff; }
    .confirm button.yes { color: #fff; background: #b42318; border-color: #b42318; font-weight: 600; }
    .status { margin-top: 12px; display: flex; flex-wrap: wrap; gap: 6px 10px; align-items: center; }
    .code { font-weight: 700; padding: 1px 8px; border-radius: 10px; } .code.ok { color: #15623a; background: #dff0e6; } .code.bad { color: #8a1c0a; background: #fde7e2; }
    .meta { color: #5b6576; } .status button { border: 1px solid #cfd6e0; background: #fff; border-radius: 4px; padding: 3px 8px; font-size: 12px; }
    pre { margin: 8px 0 0; padding: 10px; background: #f8fafc; border: 1px solid #e6eaf0; border-radius: 6px; max-height: 46vh; overflow: auto; white-space: pre-wrap; word-break: break-word; }
    details { margin-top: 12px; } summary { cursor: pointer; font-weight: 600; color: #3a4558; }
    .hist button { display: block; width: 100%; text-align: left; border: 0; background: none; padding: 3px 0; color: #2456a6; }
    .hist button:hover { text-decoration: underline; }
    .chg { padding: 3px 0; } .chg .mono { word-break: break-all; }
    .muted { color: #5b6576; } .err { color: #8a3b12; }
    footer { padding: 8px 14px; border-top: 1px solid #e6eaf0; color: #5b6576; font-size: 12px; }`;

  // "servers" or "/servers" means /v1/teams/{team}/servers; "/v1/..." is used as given. Anything that would leave this
  // console's address or the /v1/ API is refused.
  function explorerUrl(input) {
    let v = String(input || '').trim();
    if (!v) throw new Error('Enter an API path, for example servers?count=200.');
    if (/^[a-z][a-z0-9+.-]*:/i.test(v) || v.startsWith('//')) throw new Error('Enter a path on this console, not a full web address.');
    if (/^\/v\d+(\/|$)/.test(v) && !v.startsWith('/v1/')) throw new Error('Only paths under /v1/ on this console are allowed.');
    if (!v.startsWith('/v1/')) v = `${base()}/${v.replace(/^\/+/, '')}`;
    const u = new URL(v, location.origin);
    if (u.origin != location.origin || !u.pathname.startsWith('/v1/')) throw new Error('Only paths under /v1/ on this console are allowed.');
    if (/\{[^}]*\}/.test(decodeURIComponent(u.pathname + u.search))) throw new Error('Replace the {placeholders} in the path first.');
    return u;
  }
  // One request. GET waits and retries once the rate limit resets; calls that change data are never retried.
  async function explorerFetch(method, url, body) {
    const t = token();
    if (!t) throw new Error('No console session found for this team. Sign in again and reload.');
    const headers = {Accept: 'application/json', Authorization: `Bearer ${t}`};
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const started = performance.now();
    const r = await fetch(url, {method, credentials: 'omit', headers, body});
    if (r.status == 429 && method == 'GET') {
      const reset = Number(r.headers.get('X-RateLimit-Reset')) * 1000;
      await new Promise(res => setTimeout(res, Math.max(1000, reset - Date.now())));
      return explorerFetch(method, url, body);
    }
    const text = await r.text();
    let json; try { json = text ? JSON.parse(text) : undefined; } catch {}
    const pick = ['Link', 'X-RateLimit-Limit', 'X-RateLimit-Remaining', 'X-RateLimit-Reset', 'Content-Type'];
    return {status: r.status, statusText: r.statusText, ok: r.ok, ms: Math.round(performance.now() - started), text, json,
      headers: Object.fromEntries(pick.map(h => [h, r.headers.get(h)]).filter(([, v]) => v)), link: r.headers.get('Link')};
  }
  const nextLink = link => { const m = link && link.split(/,\s*/).map(l => l.match(/<(.*)>;\s*rel="(.*)"/)).find(m => m && m[2] == 'next'); return m ? m[1] : null; };

  function mountExplorer() {
    if (explorer.host && document.body.contains(explorer.host)) return;
    explorer.host = document.createElement('div');
    explorer.host.id = 'opa-optics-explorer';
    explorer.root = explorer.host.attachShadow({mode: 'open'});
    explorer.root.innerHTML = `<style>${EXPLORER_CSS}</style><button class="launch" aria-haspopup="dialog" aria-expanded="false" title="OPA Optics API explorer (Alt+Shift+A)">API</button><div class="slot"></div>`;
    explorer.root.querySelector('.launch').addEventListener('click', () => toggleExplorer());
    explorer.root.addEventListener('keydown', e => {
      if (e.key == 'Escape' && explorer.open) { e.stopPropagation(); toggleExplorer(false); }
      if (e.key == 'Enter' && (e.ctrlKey || e.metaKey) && explorer.open) { e.preventDefault(); sendExplorer(); }
    });
    document.body.appendChild(explorer.host);
    applyLayout();
  }
  function toggleExplorer(open = !explorer.open) {
    if (!explorer.host) return;
    explorer.open = open;
    explorer.root.querySelector('.launch').setAttribute('aria-expanded', String(open));
    drawExplorer();
    if (open) explorer.root.querySelector('input.path')?.focus();
  }
  function explorerForm() {
    const r = explorer.root;
    return {method: r.querySelector('select.method').value, path: r.querySelector('input.path').value,
      body: r.querySelector('textarea')?.value ?? '', all: !!r.querySelector('input.all')?.checked};
  }
  function drawExplorer() {
    const slot = explorer.root.querySelector('.slot'), left = settings.side == 'left';
    explorer.root.querySelector('.launch').classList.toggle('left', left);
    explorer.root.querySelector('.launch').hidden = explorer.open;
    if (!explorer.open) { slot.innerHTML = ''; return; }
    const f = explorer.form || {method: 'GET', path: 'current_user', body: '', all: false};
    const isWrite = WRITE_METHODS.includes(f.method);
    slot.innerHTML = `<section class="ex${left ? ' left' : ''}${explorer.unlocked ? ' writes' : ''}" role="dialog" aria-label="API explorer">
      <header><h2>API explorer <span class="t">${esc(team())}</span></h2><button class="x" data-act="close" aria-label="Close">×</button></header>
      <div class="main">
        <form class="req" autocomplete="off">
          <select class="method mono" aria-label="Method">${['GET', ...WRITE_METHODS].map(m =>
            `<option ${m == f.method ? 'selected' : ''} ${m != 'GET' && !explorer.unlocked ? 'disabled' : ''}>${m}</option>`).join('')}</select>
          <span class="prefix mono" title="Paths starting /v1/ are used as given">${esc(base())}/</span>
          <input class="path" type="text" spellcheck="false" aria-label="API path" placeholder="servers?count=200" value="${esc(f.path)}">
          <button class="send${isWrite ? ' danger' : ''}" type="submit" ${explorer.busy ? 'disabled' : ''}>${explorer.busy ? 'Sending…' : 'Send'}</button>
        </form>
        <div class="row">
          <label>Common calls <select class="preset"><option value="">Choose…</option>${API_PRESETS.map(([l, v]) => `<option value="${esc(v)}">${esc(l)}</option>`).join('')}</select></label>
          ${f.method == 'GET' ? `<label><input type="checkbox" class="all" ${f.all ? 'checked' : ''}> Follow all pages</label>` : ''}
          <label><input type="checkbox" class="unlock" ${explorer.unlocked ? 'checked' : ''}> Allow changes (POST, PUT, PATCH, DELETE) until this page reloads</label>
        </div>
        ${explorer.unlocked ? `<p class="warn">Changes are allowed. Calls you send can create, change or delete things in Okta Privileged Access, as far as your roles allow. Each one asks you to confirm first.</p>` : ''}
        ${isWrite ? `<textarea aria-label="Request body (JSON)" spellcheck="false" placeholder='JSON body, for example {"name": "example"}. Leave empty for none.'>${esc(f.body)}</textarea>` : ''}
        <div class="confirm-slot"></div>
        <div class="out" aria-live="polite"></div>
        ${explorer.changes.length ? `<details open><summary>Changes sent this session (${explorer.changes.length})</summary>${explorer.changes.map(c =>
          `<div class="chg"><span class="mono">${esc(c.method)} ${esc(c.path)}</span> <span class="muted">→ ${esc(c.status)} at ${esc(c.at.toLocaleTimeString())}</span></div>`).join('')}</details>` : ''}
        ${explorer.history.length ? `<details><summary>Recent requests (${explorer.history.length})</summary><div class="hist">${explorer.history.map((h, i) =>
          `<button type="button" data-hist="${i}" class="mono">${esc(h.method)} ${esc(h.path)} <span class="muted">→ ${esc(h.status)}</span></button>`).join('')}</div></details>` : ''}
      </div>
      <footer>Uses your console session. Okta's roles decide what each call can do. Nothing here is saved; history clears when the page reloads.</footer></section>`;
    const r = explorer.root, keep = () => { explorer.form = explorerForm(); };
    r.querySelector('[data-act=close]').addEventListener('click', () => toggleExplorer(false));
    r.querySelector('form.req').addEventListener('submit', e => { e.preventDefault(); sendExplorer(); });
    r.querySelector('select.method').addEventListener('change', () => { keep(); explorer.pending = null; drawExplorer(); });
    r.querySelector('select.preset').addEventListener('change', e => { if (!e.target.value) return; keep(); explorer.form.path = e.target.value; drawExplorer();
      const i = r.querySelector('input.path'); i.focus(); const ph = i.value.indexOf('{'); if (ph >= 0) i.setSelectionRange(ph, i.value.indexOf('}', ph) + 1); });
    r.querySelector('input.unlock').addEventListener('change', e => {
      keep(); explorer.unlocked = e.target.checked; explorer.pending = null;
      if (!explorer.unlocked && WRITE_METHODS.includes(explorer.form.method)) explorer.form.method = 'GET';
      drawExplorer();
    });
    r.querySelectorAll('input.path, textarea, input.all').forEach(el => el.addEventListener('input', () => { keep(); if (explorer.pending) { explorer.pending = null; r.querySelector('.confirm-slot').innerHTML = ''; } }));
    r.querySelector('input.all')?.addEventListener('change', keep);
    r.querySelectorAll('[data-hist]').forEach(b => b.addEventListener('click', () => {
      const h = explorer.history[Number(b.dataset.hist)];
      explorer.form = {method: WRITE_METHODS.includes(h.method) && !explorer.unlocked ? 'GET' : h.method, path: h.path, body: h.body || '', all: !!h.all};
      explorer.pending = null; drawExplorer();
    }));
    if (explorer.last) showExplorerResult(explorer.last);
  }
  function showConfirm(req) {
    const slot = explorer.root.querySelector('.confirm-slot');
    slot.innerHTML = `<div class="confirm" role="alertdialog" aria-label="Confirm change">
      <p><b>This call changes data in Okta Privileged Access.</b> Check it, then send.</p>
      <p class="mono">${esc(req.method)} ${esc(req.url.pathname + req.url.search)}</p>
      ${req.body !== undefined ? `<pre>${esc(req.body)}</pre>` : '<p class="muted">No body.</p>'}
      <button type="button" class="yes">${esc(req.method == 'DELETE' ? 'Delete' : `Send ${req.method}`)}</button><button type="button" class="no">Cancel</button></div>`;
    slot.querySelector('.yes').addEventListener('click', () => { if (explorer.pending === req) runExplorer(req); });
    slot.querySelector('.no').addEventListener('click', () => { explorer.pending = null; slot.innerHTML = ''; });
    slot.querySelector('.yes').focus();
  }
  function sendExplorer() {
    if (explorer.busy) return;
    explorer.form = explorerForm();
    const f = explorer.form, out = explorer.root.querySelector('.out');
    try {
      const url = explorerUrl(f.path);
      if (f.method != 'GET') {
        if (!explorer.unlocked || !WRITE_METHODS.includes(f.method)) throw new Error('Tick "Allow changes" to send calls that change data.');
        let body;
        if (f.body.trim()) { try { body = JSON.stringify(JSON.parse(f.body)); } catch (e) { throw new Error(`The body isn't valid JSON: ${e.message}`); } }
        explorer.pending = {method: f.method, url, body, path: f.path, rawBody: f.body};
        out.innerHTML = ''; explorer.last = null;
        showConfirm(explorer.pending);
        return;
      }
      runExplorer({method: 'GET', url, path: f.path, all: f.all});
    } catch (e) { out.innerHTML = `<p class="err">${esc(e.message)}</p>`; }
  }
  async function runExplorer(req) {
    explorer.pending = null;
    explorer.busy = true;
    const write = req.method != 'GET';
    explorer.root.querySelector('.confirm-slot').innerHTML = '';
    const btn = explorer.root.querySelector('.send'); if (btn) { btn.disabled = true; btn.textContent = 'Sending…'; }
    let result;
    try {
      if (write && !explorer.unlocked) throw new Error('Changes were turned off. Nothing was sent.');
      const res = await explorerFetch(req.method, req.url.pathname + req.url.search, write ? req.body : undefined);
      result = {req, res, pages: 1};
      if (!write && req.all && res.ok && Array.isArray(res.json?.list)) {
        const items = [...res.json.list];
        let next = nextLink(res.link), pages = 1;
        while (next && pages < 100) {
          const u = new URL(next, location.origin);
          if (u.origin != location.origin || !u.pathname.startsWith('/v1/')) break;
          const r = await explorerFetch('GET', u.pathname + u.search);
          if (!r.ok) { result.pageError = `Page ${pages + 1}: ${r.status} ${r.statusText}`; break; }
          items.push(...(r.json?.list || [])); pages++; next = nextLink(r.link);
        }
        result = {req, res: {...res, json: {list: items}, text: undefined}, pages, more: !!next};
      }
    } catch (e) { result = {req, error: e.message}; }
    explorer.busy = false;
    const status = result.error ? 'error' : String(result.res.status);
    explorer.history.unshift({method: req.method, path: req.path, body: write ? req.rawBody : undefined, all: req.all, status});
    explorer.history.length = Math.min(explorer.history.length, 25);
    if (write && !result.error) explorer.changes.unshift({method: req.method, path: req.url.pathname + req.url.search, status, at: new Date()});
    // A change can make cached servers, policies or groups out of date.
    if (write && !result.error && result.res.ok) clearCaches();
    explorer.last = result;
    if (explorer.open) drawExplorer();
  }
  function showExplorerResult(x) {
    const out = explorer.root.querySelector('.out');
    if (!out) return;
    if (x.error) { out.innerHTML = `<p class="err">${esc(x.error)}</p>`; return; }
    const {res} = x, LIMIT = 400000;
    const pretty = res.json !== undefined ? JSON.stringify(res.json, null, 2) : (res.text || '');
    const count = Array.isArray(res.json?.list) ? `${res.json.list.length} item${res.json.list.length == 1 ? '' : 's'}${x.pages > 1 ? ` from ${x.pages} pages` : ''}` : '';
    const more = x.more ? 'stopped after 100 pages' : nextLink(res.link) && x.pages == 1 ? 'more pages available (tick Follow all pages)' : '';
    out.innerHTML = `<div class="status"><span class="code ${res.ok ? 'ok' : 'bad'}">${res.status}</span>
        <span class="meta mono">${esc(x.req.method)} ${esc(x.req.url.pathname + x.req.url.search)}</span>
        <span class="meta">${[`${res.ms} ms`, count, more, x.pageError].filter(Boolean).map(esc).join(' · ')}</span>
        <button type="button" data-act="copy">Copy</button><button type="button" data-act="download">Download JSON</button></div>
      <details><summary>Response headers</summary><pre>${esc(Object.entries(res.headers).map(([k, v]) => `${k}: ${v}`).join('\n') || 'None shown')}</pre></details>
      <pre class="body">${esc(pretty.length > LIMIT ? pretty.slice(0, LIMIT) + '\n… shown up to 400,000 characters. Download for the full response.' : pretty || '(empty response)')}</pre>`;
    out.querySelector('[data-act=copy]').addEventListener('click', async e => {
      try { await navigator.clipboard.writeText(pretty); e.target.textContent = 'Copied'; } catch { e.target.textContent = "Couldn't copy"; }
      setTimeout(() => { e.target.textContent = 'Copy'; }, 1500);
    });
    out.querySelector('[data-act=download]').addEventListener('click', () => {
      const name = `OPA API - ${team()} - ${x.req.url.pathname.replace(/^\/v1\/teams\/[^/]+\/?/, '').replace(/[^\w.-]+/g, '_') || 'response'} - ${new Date().toISOString().slice(0, 19).replace(/:/g, '')}.json`;
      const url = URL.createObjectURL(new Blob([pretty], {type: 'application/json'}));
      const a = Object.assign(document.createElement('a'), {href: url, download: name});
      document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 2000);
    });
  }
  // Alt+Shift+A opens or closes the explorer. e.code is used because Alt changes the typed character on a Mac.
  function explorerKey(e) {
    if (e.altKey && e.shiftKey && !e.ctrlKey && !e.metaKey && e.code == 'KeyA' && explorer.host?.isConnected) { e.preventDefault(); toggleExplorer(); }
  }
  // Admins only. Checked from the cached role data, so it costs no extra calls.
  let explorerCheck = null;
  function explorerTick() {
    if (explorer.host?.isConnected && explorer.team == team()) return;
    if (explorer.host && explorer.team != team()) { explorer.host.remove(); explorer.host = null; explorer.open = false; explorer.unlocked = false; explorer.history = []; explorer.changes = []; explorer.last = null; explorer.pending = null; }
    if (explorerCheck || Date.now() < (explorer.retryAt || 0)) return;
    const t = team();
    explorerCheck = policyData().then(d => { if (team() == t && d.isAdmin) { explorer.team = t; mountExplorer(); if (explorer.open) drawExplorer(); } })
      .catch(() => { explorer.retryAt = Date.now() + 60000; }).finally(() => { explorerCheck = null; });
  }

  // =====================================================================
  // Page watcher: the console changes pages without reloading
  // =====================================================================
  let timer = null;
  function tick() {
    if (!team()) return;
    const id = serverIdFromUrl();
    if (panel.dismissed && id !== panel.dismissed) panel.dismissed = null; // closing hides the panel until you move to another server
    if (id) { renderPanel(id); if (id === panel.lastServer && panel.server) placePanel(); }
    else if (panel.host) { panel.host.remove(); panel.lastServer = null; panel.server = null; }
    if (onHome()) {
      const arriving = !drawer.wasHome || !drawer.host || !document.body.contains(drawer.host);
      mountDrawer();
      drawer.wasHome = true;
      if (arriving && settings.autoOpen && !drawer.open) { drawer.open = true; drawDrawer(); }
    } else {
      drawer.wasHome = false;
      if (drawer.host) { drawer.host.remove(); drawer.open = false; }
    }
    const userKey = userKeyFromUrl();
    if (userView.dismissed && userKey !== userView.dismissed) userView.dismissed = null;
    if (userKey) { renderUser(userKey); if (userKey === userView.lastUser && userView.result) placeUser(); }
    else if (userView.host) { userView.host.remove(); userView.lastUser = null; userView.result = null; }
    if ((settings.listBadges || settings.listAddresses) && document.querySelector(CELLS)) loadBadgeData();
    applyBadges();
    explorerTick();
    applyLayout(); // the console's menu can be opened, closed or resized
  }
  // If the console redraws the part of the page holding an inline view, put the view back straight away
  // rather than waiting for the next check.
  let redrawQueued = false;
  const redraws = new MutationObserver(() => {
    if (redrawQueued) return;
    const lost = (panel.server && panel.lastServer && panel.dock == 'inline' && !panel.host?.isConnected)
      || (userView.result && userView.lastUser && userView.dock == 'inline' && !userView.host?.isConnected);
    if (!lost) return;
    redrawQueued = true;
    requestAnimationFrame(() => {
      redrawQueued = false;
      if (panel.server && panel.lastServer && serverIdFromUrl() === panel.lastServer) placePanel();
      if (userView.result && userView.lastUser && userKeyFromUrl() === userView.lastUser) placeUser();
    });
  });
  window.opaOptics = {
    start() { if (!timer) { timer = setInterval(tick, 1000); redraws.observe(document.body, {childList: true, subtree: true}); document.addEventListener('keydown', explorerKey, true); } tick(); },
    stop() {
      clearInterval(timer); timer = null; redraws.disconnect(); document.removeEventListener('keydown', explorerKey, true);
      explorer.host?.remove(); explorer.host = null; explorer.open = false; explorer.unlocked = false;
      panel.host?.remove(); drawer.host?.remove(); userView.host?.remove(); document.querySelectorAll(MARKS).forEach(b => b.remove());
      panel.lastServer = null; panel.server = null; userView.lastUser = null; userView.result = null; drawer.open = false;
    },
    refresh() { clearCaches(); drawer.data = null; panel.lastServer = null; userView.lastUser = null; tick(); }
  };
  window.opaOptics.start();
})();
