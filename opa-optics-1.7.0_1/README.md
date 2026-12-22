# OPA Optics

See who can reach what in Okta Privileged Access, and why.

OPA Optics is a browser tool for the Okta Privileged Access console. It groups and searches your servers, explains which security policy gives someone access to a server and who else has access, checks any user's access to a server, lists a user's server access and enrolled clients, checks your team for common policy, agent and admin-role problems, and estimates your resource unit (licence) use.

From version 1.6, the server and user views sit inside the console's own page, under the server or user name, instead of floating over it. Policy detail is shown to security admins only.

> **Unofficial.** OPA Optics is not made, supported or endorsed by Okta. "Okta" and "Okta Privileged Access" are trademarks of Okta, Inc., used here only to describe what the tool works with.

---

## Contents

- [Screenshots](#screenshots)
- [Features](#features)
- [Who sees policy detail](#who-sees-policy-detail)
- [Install](#install)
- [Using it](#using-it)
- [Who can use what](#who-can-use-what)
- [How it works](#how-it-works)
- [Data handling and security](#data-handling-and-security)
- [Limitations](#limitations)
- [Checking results against Okta](#checking-results-against-okta)
- [Repository layout and building](#repository-layout-and-building)
- [Reporting problems](#reporting-problems)
- [Licence](#licence)

---

## Features

### Grouped server list (home page)

On `/t/{team}/home`, a list of servers opens on the right-hand side of the page.

- Group by project, server type, name prefix (first 1, 2 or 3 parts of the hostname), label, or (security admins) your own access.
- Each server shows its **project**. Admins who can list resource groups get a link to the project in the console; grouped by project, the link is on the group heading, with the resource group's name.
- Each server shows its **access address**, the address clients connect to (set by the server agent's `AccessAddress` option, for servers behind NAT or with several network interfaces). Servers without one show none.
- Search by hostname, access address, canonical name, alternative names, project, operating system or label value. Part of an address works, for example `10.20.` lists every server in that range.
- Security admins see a badge on each server: **Connect**, **Request** or **No access**, and can filter to servers they can reach.
- Clicking a server opens its Accounts page.
- Opens automatically on the home page. Untick **Open automatically** to open it from the **Grouped servers** button instead.

### Health tab (admins)

A second tab in the same list checks the whole team:

- **Policies** (security admins only): inactive policies, server rules that match no servers, active policies whose groups have no active members, and servers that no active policy covers.
- **Server agents:** servers not seen for a chosen number of days, servers behind the newest agent version in use, and counts by agent version and state.
- **Admin roles:** groups holding admin roles and their members (inactive members flagged), and service users with role grants.

Each section has its own CSV export.

### Licence tab (admins)

A third tab estimates resource units, using the rates from Okta's resource unit calculator:

| Resource | What it counts | Rate |
| --- | --- | --- |
| Users | Active users and active service users in the team | 0.5 RU each |
| Servers | Active servers that checked in within the last 24 hours | 1 RU each |
| SaaS apps | Connected SaaS apps. Several instances of the same app count once. Okta itself isn't counted | 35 RU each, charged for up to 25 apps (875 RU) |
| Active Directory accounts | Accounts brought under management (assigned to a project) | 0.25 RU each |

The total is rounded up.

- Type over any count to try a different figure. Leave it blank to go back to the count found. Typed figures are forgotten when you reload the page.
- Enter the number of resource units bought to see how much is spare or over. This number is saved per team in your browser.
- It also shows how many Universal Directory licences your users need (service users excluded).
- Export the estimate as CSV.

**This is an estimate, not a quote.** It doesn't replace quoting in CPQ, and Okta's own count is what's billed. In particular:

- Okta bills servers on a daily average, and elastic fleets on the highest daily average. The tool sees only the servers checked in right now, so enter the peak average yourself if your fleet scales up and down.
- Users are counted by their status in Okta Privileged Access. Okta's rules also count users who are locked out, password expired or suspended in Okta; these are counted here only if they're still active in Okta Privileged Access.
- Okta service accounts (Universal Directory accounts) aren't counted, as the calculator doesn't list them.
- If your account can't read users, SaaS apps or Active Directory accounts, that row says so and you can enter a figure.

### Server pages (security admins)

On `/t/{team}/servers/{id}/...`, a block appears under the server's name, inside the page:

- **Top line:** whether you can connect to the server, can request access, or have no access, and the policies behind it.
- **Summary:** your groups that give access, the privileges granted (for example RDP as your own account) and any conditions (approved access request, gateway).
- **Why?** opens the detail in place: each policy rule that applies to you, what it matched on (for example `system.os_type = windows`), and rules ruled out, with the reason.
- **Check another user:** type a username to see whether that person has access to this server, through which rule and group. Disabled or deleted users are flagged.
- **Who has access:** every active rule that covers the server, including Active Directory account rules that name it, with its privileges, conditions, the Active Directory accounts involved, the groups it names and the members of each group. Rules that might cover the server but couldn't be fully checked are listed separately under **Might also have access**. Click a name to check that person. **Export CSV** downloads everyone with access, for server access reviews.

The block pushes the page down rather than covering it. Your choice to show or hide the detail is remembered.

### User pages

On `/t/{team}/users/u/{user}`, a block appears under the username:

- **Security admins:** every server the user can reach, split into **standing access** and **needs an approved request**, with the policy, rule and group behind each, the user's groups, and a CSV export of every grant for access reviews.
- **Admins:** devices (clients) the user has enrolled, with a warning when a disabled or deleted user still has active clients.

### Access addresses, projects and access badges in the console's lists

Wherever the console lists servers in a table, the server's access address and project appear next to its name, for anyone who can list servers. For admins who can list resource groups, the project opens its page in the console. Security admins also see a **Connect**, **Request** or **No access** badge. Untick **Access address and project in the console's lists** or **Access badges in the console's lists** in the Grouped servers list to turn either off.

The chips only appear where the cell holds exactly the server's hostname. The address isn't shown when it's the same as the hostname, and the project isn't shown on that project's own pages. The console's own search box is Okta's and can't be changed, so to find a server by address use the search in the Grouped servers list.

Security admins also see the access address on the server page, with the server's project and resource group (both linked), and the server health export has an `access_address` column.

### Links to policies, rules and projects

Wherever OPA Optics names a policy or a rule (the server page's summary and rule cards, Who has access, Ruled out, Check another user, user page grants and the Health tab's policy findings), the name opens that policy, or that rule, in the console. Project and resource group names open their pages too. The links use the console's page addresses, which Okta doesn't document: a policy is `/t/{team}/policy/{policy id}`, a rule is its position in the policy (`/0` for the first rule, counting every rule type), and a project is `/t/{team}/resource_groups/{group id}/projects/{project id}/servers`. If Okta changes these, the links break but nothing else does.

### API explorer (admins)

On any console page, admins get an **API** button (bottom right), or press **Alt+Shift+A**. It runs Okta Privileged Access API calls with your console session and shows the response.

- Type a path such as `servers?count=200`. It's added to `/v1/teams/{team}/`. Paths starting `/v1/` are used as given. Only paths under `/v1/` on the console you're signed in to are accepted.
- **Common calls** fills in calls OPA Optics itself uses. Replace any `{placeholder}` before sending.
- **Follow all pages** collects every page of a list (up to 100 pages).
- See the status, time, item count and rate-limit headers. **Copy** or **Download JSON** the response.
- **Recent requests** lets you run a request again. Ctrl+Enter (Cmd+Enter on a Mac) sends.

**Changing data.** GET calls run straight away. POST, PUT, PATCH and DELETE stay unavailable until you tick **Allow changes**. That lasts until the page reloads or closes, and is never saved. Each change call then shows its method, path and body, and is sent only when you click to confirm. Calls that change data are never retried automatically. A list of **Changes sent this session** stays in the panel. What a call can do is still decided by your roles in Okta Privileged Access.

Requests, bodies and responses stay in memory only and are cleared when the page reloads. Responses can contain sensitive data (for example enrollment tokens or account details): take care with Copy and Download.

### Position

The server and user blocks have a **Position** setting. **In the page** (the default) places them under the server or user name. The server block can also be a banner along the bottom, or a panel on the right or left; the user block a panel on the right or left. The grouped server list can sit on the right or the left. Your choices are remembered.

If the server or user name can't be found on the page (for example after a change to the console's layout), the block shows as a panel instead and says so, and moves into the page if the name appears. Please report it if this happens.

The bottom and left positions sit beside the console's left-hand menu rather than over it. The tool finds the menu by measuring the page, so if a panel overlaps the menu, use another position and report it.

---

## Who sees policy detail

Everything worked out from security policies is shown only to users holding the **security admin** role (`security_admin`): the server and user access views, Check another user, Who has access, access badges, "Your access" grouping and the Health tab's policy checks. Other users don't trigger the security policy API call at all.

OPA Optics reads your roles from your groups, because Okta Privileged Access grants roles only through group membership. If it can't read your roles, policy detail stays hidden.

**This is a display rule, not an access control.** Okta's role assignments decide who can read security policies through the API, and anyone whose role allows it can read them with their own session, with or without this tool. To control who can see policies, control who holds roles in Okta Privileged Access.

To widen it, for example to delegated security admins, edit `POLICY_VIEWER_ROLES` near the top of `opa-optics.user.js` in your own copy. Note that installing from this repository's link replaces your copy on the next update, and that a delegated security admin may only be able to read some of the team's policies, which would make the answers incomplete.

---

## Screenshots

Shown with fictional demo data.

| Grouped servers | Health tab |
| --- | --- |
| ![Servers grouped by your access](docs/screenshots/servers-by-access.png) | ![Team health checks](docs/screenshots/health.png) |

| Licence tab | |
| --- | --- |
| ![Resource unit estimate](docs/screenshots/licence.png) | |

| Server page, in the page | User page, in the page |
| --- | --- |
| ![Access to a server, who has access, and a check of another user](docs/screenshots/server-access.png) | ![A user's server access and enrolled clients](docs/screenshots/user-disabled.png) |

---

## Install

Choose one method. Don't use more than one at the same time.

### Option 1: Userscript manager (recommended)

Runs automatically on every Okta Privileged Access page and updates itself when a new version is released. Use [Violentmonkey](https://violentmonkey.github.io/) (open source) or Tampermonkey.

1. Install Violentmonkey or Tampermonkey in your browser.
2. If your browser has an **Allow User Scripts** setting for the extension (Chrome and Edge: the extension's **Details** page), turn it on. On some versions you turn on **Developer mode** on the extensions page instead. If the script installs but never runs, this setting is almost always why.
3. Open the install link: [`opa-optics.user.js`](https://raw.githubusercontent.com/JayToll/opa-optics/main/opa-optics.user.js). Your userscript manager offers to install it. Click **Install**.
4. Open your console's home page. The server list appears.

Install from the link rather than a downloaded copy, so updates arrive automatically. If you'd rather review each new version first, turn off automatic updates for the script in your userscript manager.

The script runs on `https://*.pam.okta.com/t/*` and `https://*.pam.oktapreview.com/t/*`. If your team uses a different address, add a matching `@match` line at the top of the script.

Your userscript manager checks this repository for new versions and offers to update. Updating means running new code in your Okta Privileged Access console, so review the [changes](CHANGELOG.md) first if your organisation requires it.

### Option 2: Bookmarklet

No extension needed, but you click it each time you open the console.

1. Open the [install page](https://jaytoll.github.io/opa-optics/).
2. Show your bookmarks bar (Ctrl+Shift+B, or Cmd+Shift+B on a Mac) and drag the **OPA Optics** button onto it.
3. In the console, click the bookmark. It keeps running as you move around the console. Click it again after a full page reload or after signing in again.

The bookmarklet holds the whole tool, so it is large (about 90 KB). After saving it, check the bookmark's address wasn't cut short.

### Option 3: Console paste (testing)

Open your browser's developer tools on a console page, paste the contents of [`opa-optics.user.js`](opa-optics.user.js) into the Console tab, and press Enter.

---

## Using it

| Page | What appears |
| --- | --- |
| `/t/{team}/home` | Grouped server list and, for admins, the Health and Licence tabs |
| `/t/{team}/servers/{id}/...` | Access to the server, Check another user and Who has access, under the server's name (security admins) |
| `/t/{team}/users/u/{user}` | The user's server access (security admins) and enrolled clients (admins), under the username |
| Any page listing servers in a table | Access addresses and projects next to server names, and access badges (security admins) |
| Any `/t/{team}/` page | API explorer (admins): **API** button or Alt+Shift+A |

Views follow you as you move around the console. Each has **Refresh** (reloads policies, groups and servers), show or hide, and close buttons. Closing a view hides it until you move to another server or user.

Your grouping choices are remembered in your browser for that console.

---

## Who can use what

| Feature | Needs |
| --- | --- |
| Grouped server list, access addresses in the console's lists | Permission to list servers |
| Server and user access views, Check another user, Who has access, access badges, Health tab policy checks | The security admin role. See [Who sees policy detail](#who-sees-policy-detail) |
| Health and Licence tabs | An admin role (PAM admin, resource admin, delegated resource admin, security admin, delegated security admin or DevOps admin) |
| Admin roles in the Health tab | Permission to list groups and their members |
| SaaS app and Active Directory counts on the Licence tab | Permission to list SaaS apps and Active Directory accounts |
| Enrolled clients on the user view | An admin role, and permission to list other users' clients |
| Service users in the Health tab | Permission to list service users |
| API explorer | An admin role. Each call is allowed or refused by your own roles |

Features you can't use are hidden or show a short message. Everything else keeps working.

---

## How it works

- **Sign-in.** The console keeps your session token in a cookie named `SFT_logged-in_store_{team}`. OPA Optics reads it for each request and sends it as a `Bearer` token to the Okta Privileged Access API on the same address. It uses the token of the team in the page address only, so one team's token is never sent to another team.
- **Roles.** It reads your groups and the roles they hold, to decide which features to show. Security policies are only requested if one of your groups holds the security admin role.
- **Data it reads.** Servers, security policies, resource groups and their projects, groups and their members, users and their groups, service users, clients, connected SaaS apps and Active Directory accounts, all through the `/v1/teams/{team}/...` API. It follows paging and waits when the API's rate limit is reached. Group members for Who has access are only fetched when you open that section.
- **Working out access.** For each server rule in each policy, it checks that:
  1. the policy is active;
  2. the policy applies to all resource groups, or to the server's resource group;
  3. the rule's selector matches the server: a named server, or labels;
  4. the person is in one of the policy's groups.

  Both kinds of rule that give server access are evaluated: **server rules**, and **Active Directory account rules**, which name the servers their accounts can be used on for RDP or SSH (by name or by label). A rule matches when any of its server selections matches.

  Labels are compared exactly. System labels are worked out from the server's own details, because the API can return servers with no stored labels even when rules select on these: `system.hostname`, `system.canonical_name`, `system.os`, `system.os_type`, `system.cloud_provider`, and the AWS and GCP ones. Cloud details come from the admin server list (`/all_servers`), as the older server records can lack them. `system.azure_location` isn't in the server data the tool can read, so rules using it are listed under **Might also have access** rather than left out.
- **Caching.** Policies, groups and servers load once per team and are reused across pages until you press **Refresh**.
- **Page changes.** The console changes pages without reloading, so OPA Optics checks the address once a second and shows or hides its views to match.
- **Placement in the page.** It finds the heading that shows the server or user name by its text, not by the console's class names, and adds its block after that heading's row. If the console redraws that part of the page, the block is put back. Access badges are added inside table cells whose text is exactly a server's hostname.

---

## Data handling and security

- **Read-only, apart from the API explorer.** Everything except the explorer only makes `GET` requests. The explorer makes POST, PUT, PATCH or DELETE requests only after you tick **Allow changes** for that page session and confirm each call. See [API explorer](#api-explorer-admins).
- **Same address only.** Requests go only to the Okta Privileged Access address you are signed in to.
- **No token storage.** Your session token is read when needed and never stored, logged or sent anywhere else.
- **Changes to the page.** It adds its own elements to the console's page (one block per view, in an isolated layer, and small badges in table cells). It never changes or removes the console's own content.
- **Local settings only.** Your grouping and position choices are saved in your browser's local storage under `opa-optics.grouped`, and the number of resource units bought, per team, under `opa-optics.licence`.
- **CSV exports contain access data.** They include usernames, server names and access details, and the Who has access export lists everyone who can reach a server. Store and share them like any other access review evidence. Cells starting with `=`, `+`, `-` or `@` get an apostrophe added, so spreadsheet programs don't run them as formulas.
- **Isolated display.** Views are drawn in an isolated layer of the page (a shadow root), and all text from the API is escaped before display.

If your organisation controls browser extensions or scripts, check its rules before installing. Userscript managers can run on every website, which is much broader than OPA Optics needs, so some organisations block it on managed devices.

---

## Limitations

- **Not Okta's own check.** Access results are reconstructed from policy data. Treat them as guidance, and confirm anything important in the console.
- **Server access only.** Server rules and Active Directory account rules are evaluated. Secret folder, database and SaaS app rules aren't.
- **One system label isn't evaluated.** `system.azure_location` can't be worked out from the server data, so rules on it show as "couldn't check" (and under Might also have access) rather than "doesn't match".
- **Simple label rules only.** It assumes each label selector uses single text values. Selectors with several labels or lists of values haven't been tested against Okta's behaviour.
- **Conditions are shown, not evaluated.** Access requests, gateways and MFA are listed against each rule, but the tool doesn't check whether a request has been approved.
- **People only in Who has access.** It lists members of the user groups named in each rule. Workloads aren't listed.
- **Placement depends on the page.** The in-page block relies on the console showing the server or user name as text near the top of the page. If it doesn't, the block shows as a panel.
- **"Latest agent" means latest on your team**, not Okta's newest release.
- **Undocumented details.** The tool depends on the console's session cookie name and page addresses, which Okta doesn't document. These rarely change, and when they do the fix is usually small: report it and a new version will follow.
- **Tested on one team so far.** Reports from other setups are welcome, especially EMEA addresses, large teams and different label conventions.

---

## Checking results against Okta

Before relying on OPA Optics for audit evidence, compare it with Okta's own answer:

1. In the console, create an access report for a user or a server. Do this on a preview or demo team, or with the team owner's agreement, because it creates a stored report.
2. Compare the report with OPA Optics' user view, or the server view's Who has access, for the same user or server.
3. If they differ, please [open an issue](../../issues) with the rule type involved (no names or tenant details).

---

## Repository layout and building

| Path | What it is |
| --- | --- |
| `opa-optics.user.js` | The tool. Readable source, the Tampermonkey install and the update source. No dependencies |
| `opa-optics-bookmarklet.txt` | The bookmarklet, built from the source |
| `docs/index.html` | The install page, served by GitHub Pages. Built from the source |
| `build/` | The build script and install page template |

The bookmarklet is the minified source with a small amount of URL encoding. To rebuild it and the install page after changing the source, with Node.js installed:

```bash
npm install
npm run build
```

The build checks that the bookmarklet decodes back to the minified code and that the code parses. Anyone can run it to confirm the published bookmarklet matches the readable source.

### Releasing a new version

1. Change `opa-optics.user.js` and raise its `@version` number. Tampermonkey only offers updates when this number goes up.
2. Run `npm run build`.
3. Add the changes to [CHANGELOG.md](CHANGELOG.md).
4. Commit the source, `opa-optics-bookmarklet.txt` and `docs/index.html` together.
5. Tag the release, for example `v1.6.0`, and create a GitHub release with the changelog notes.

---

## Reporting problems

- **Bugs and ideas:** open an issue. Please leave out tenant names, hostnames, usernames, console logs and screenshots from real teams.
- **Security issues:** don't open a public issue. See [SECURITY.md](SECURITY.md) for how to report privately.

---

## Changes

See [CHANGELOG.md](CHANGELOG.md).

---

## Licence

Released under the MIT Licence. See [LICENSE](LICENSE).
