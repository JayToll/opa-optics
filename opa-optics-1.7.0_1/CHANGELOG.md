# Changelog

All notable changes to OPA Optics. Versions follow the `@version` number in `opa-optics.user.js`.

## 1.7.0 (21 December 2026)

- **Access addresses.** Each server's access address (the address clients connect to, from the server agent's `AccessAddress` setting) now shows in the Grouped servers list and next to server names in the console's own tables. Shown to anyone who can list servers, as it isn't policy data. Untick **Access addresses in the console's lists** to hide the table chips.
- **Search by address.** The Grouped servers search now matches access addresses, canonical names and alternative names as well as hostname, project, OS and labels. Part of an address works.
- Server pages (security admins) show the access address beside the resource group, and user pages show it next to each server.
- The server health export has a new `access_address` column, after `server_id`.
- For security admins, an access address missing from the server list is filled in from the admin server list, as cloud details already were.
- **Projects.** Each server's project shows in the Grouped servers list, next to server names in the console's tables, and on server and user pages. For admins who can list resource groups, it links to the project in the console and names its resource group. When grouped by project, each group heading links to its project.
- **Links to policies and rules.** Every policy and rule name OPA Optics shows (server page summary, rule cards, Who has access, Ruled out, Check another user, user page grants, Health tab findings) opens that policy, or that rule, in the console.
- Admins who aren't security admins now list resource groups and their projects, to show resource groups and project links. If refused, project names show without links.
- The tick box for table chips is now **Access address and project in the console's lists**.
- **API explorer (admins).** An **API** button on every console page (or Alt+Shift+A) opens a panel that runs Okta Privileged Access API calls with your session: common calls, follow all pages, status and rate-limit headers, copy and download, recent requests.
- **The explorer can change data, when you allow it.** POST, PUT, PATCH and DELETE are off until you tick **Allow changes**, which lasts until the page reloads and is never saved. Each change call needs a confirmation showing its method, path and body, is never retried, and is listed under **Changes sent this session**. The rest of OPA Optics stays read-only.

## 1.6.0 (30 November 2026)

- Server and user views now sit inside the console's page, under the server or user name, instead of floating over it. **In the page** is a new Position option and the new default; anyone using the default bottom banner is moved to it once. If the name isn't found on the page, the view shows as a panel and says so.
- Server pages: **Check another user** shows whether any named user has access to the server, through which rule and group.
- Server pages: **Who has access** lists every active rule covering the server, its groups and their members, with a CSV export for server access reviews. Click a name to check that person. Rules that might cover the server but couldn't be fully checked are listed under **Might also have access**.
- **Active Directory account rules are now evaluated.** Rules that name servers for Active Directory account RDP or SSH, by name or by label, count towards access, with the accounts, privileges (including the local group the account is added to) and conditions shown.
- **More system labels.** `system.canonical_name`, `system.os`, `system.cloud_provider` and the AWS and GCP labels are now worked out from server details, with cloud details read from the admin server list. Rules on `system.azure_location` show as couldn't check.
- A rule with several server selections now shows once, matching if any selection matches.
- Access badges (**Connect**, **Request**, **No access**) next to server names in the console's own tables. Can be turned off in the Grouped servers list.
- Policy detail is now shown only to users holding the security admin role. Roles are read from the user's groups; other users don't request security policies at all, and if roles can't be read, policy detail stays hidden. Change `POLICY_VIEWER_ROLES` in the script to widen it.
- Health and Licence tabs are shown to all admin roles. The Health tab's policy checks, and the coverage column in its server export, are for security admins only.
- User pages for admins who aren't security admins show enrolled clients only.

## 1.5.2 (10 November 2026)

- The server page banner now starts where the console's left-hand menu ends, so it no longer covers the menu.
- New **Position** setting on each panel. The server panel can sit at the bottom, right or left. The grouped server list and user panel can sit on the right or left. Left places them beside the console's menu, not over it. Your choices are remembered.

## 1.5.1 (10 November 2026)

- Server pages: the access panel is now a banner along the bottom of the page. The answer and the policies giving you access show in the banner's top line, so it's still useful with details hidden. Your show or hide choice is remembered.

## 1.5.0 (10 November 2026)

- New Licence tab for admins: estimates resource units from active users and service users, servers checked in within 24 hours, connected SaaS apps and managed Active Directory accounts, using the resource unit calculator's rates.
- Type over any count to try a different figure, for example the highest daily server average for elastic fleets.
- Enter the number of resource units bought to see spare capacity or overage. Saved per team in your browser.
- Shows how many Universal Directory licences the users need, and exports the estimate as CSV.

## 1.4.3 (2 November 2026)

- Script header now states it is unofficial and not made or supported by Okta.
- Recommends Violentmonkey (open source) alongside Tampermonkey.
- User panel wording for users with only on-request access.
- README screenshots, rendered with fictional demo data.

## 1.4.2 (2 November 2026)

- Added update and download addresses, so Tampermonkey installs update automatically from this repository.
- Added project and issue tracker links to the script.
- Install page now hosted on GitHub Pages, with Tampermonkey install steps.
- Added a build script that produces the bookmarklet and install page from the source.

## 1.4.1 (2 November 2026)

- Renamed the tool to OPA Optics. The saved grouping settings key changed, so grouping choices reset once.

## 1.4.0 (2 November 2026)

- Added the Health tab: policy checks (inactive, matching no servers, nobody in their groups, servers no policy covers), server agent checks (not seen recently, behind the latest version in use, versions and states) and admin role review, each with a CSV export.

## 1.3.0 (2 November 2026)

- Added enrolled clients to the user panel, with a warning for active clients on disabled or deleted users.

## 1.2.0 (2 November 2026)

- The grouped server list opens automatically on the home page, with an option to turn this off.

## 1.1.1 (2 November 2026)

- Only shows the "wrong site" alert when run outside the Okta Privileged Access console.

## 1.1.0 (2 November 2026)

- Added the user panel: servers a user can reach, standing vs on-request access, and CSV export.

## 1.0.0 (2 November 2026)

- First release: grouped server list on the home page and the "why do I have access?" panel on server pages.
