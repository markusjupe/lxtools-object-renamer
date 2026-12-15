# LXTools Object Renamer

iApps LX package for F5 BIG-IP (TMOS). It renames network and LTM objects that the Configuration utility (TMUI) cannot rename: **VLAN, VLAN Group, Self IP, Static Route, Virtual Server, Pool**. This also works when the objects are already referenced by virtual servers, SNATs, NATs, route domains, VLAN groups, self IPs or interface routes.

> Important: For lab / debug use only

## How it works

TMOS has no supported rename. `tmsh mv` (behind `sys db mcpd.mvenabled`) is deprecated and unsupported. It can trigger TMM cores (K08689048) and does not update the PostgreSQL database (Bug 678397). It was never offered for VLANs. F5 recommends delete and create instead. This tool automates exactly that, as **one atomic iControl REST transaction** (`/mgmt/tm/transaction`):

| Pattern | Objects | Steps in the transaction |
|---|---|---|
| Container | VLAN, VLAN Group | 1. Create placeholder `<new>` without tag/interfaces/members → 2. re-point all references to `<new>` via PATCH → 3. delete `<old>` (frees tag, interfaces and members) → 4. set all settings, tag, interfaces and members on `<new>` |
| Recreate | Self IP, Route, Virtual Server | 1. delete `<old>` → 2. create `<new>` with identical properties |
| Repoint | Pool | 1. create `<new>` with the same settings and members → 2. PATCH every virtual server that uses `<old>` to `<new>` → 3. delete `<old>` |

A self IP that is the only path to a route gateway (for example the default gateway) cannot be deleted on its own: mcpd rejects it with "would leave a route unreachable". The plan therefore deletes that route first and re-creates it with identical properties after the self IP, all in the same transaction. The plan shows a warning, because traffic via the route is interrupted during the change.

mcpd applies everything or nothing. A failure therefore never leaves a half-finished configuration.

### Reference catalog (rewritten)
`net self.vlan` · `net route-domain.vlans` · `net vlan-group.members` · `net route.tmInterface` · `ltm virtual.vlans` (incl. `vlansEnabled`/`vlansDisabled`) · `ltm snat.vlans` · `ltm nat.vlans` · `net stp.vlans`

### Safety net (blocks or warns)
- Deep scan of other collections (packet filter, tunnels, AFM policies/rule lists). An unknown match is a **blocker**.
- `grep` over the stored config files and ZebOS (`/config/zebos/*/ZebOS.conf`). A match in the dynamic routing configuration is a **warning**; imish must then be adjusted manually.
- iApp objects (`appService`, strict updates) are a **blocker**.
- Virtual servers in tenant partitions are a **warning**, because they may be managed by AS3/FAST. The declaration must be updated, otherwise the next deploy resets the old name.
- HA with active auto-sync is a **blocker**.
- Pool rename: iRules and policies that mention the pool are a **blocker** (they are not rewritten).
- Virtual server rename: connections and statistics are reset during the change (the virtual server is re-created).

## Usage
1. **Plan & impact**: shows references, transaction steps (with JSON), blockers and warnings. Each object shows its partition; the partition filter limits the list to one partition (default: all partitions). The UCS backup option is off by default and can be enabled.
2. **Dry-run**: sends the transaction with `validateOnly: true` and does not commit.
3. **Execute**: confirm by typing the new name. Then a UCS backup (`/var/local/ucs/lxtools-renamer-*.ucs`), commit, verification (old gone, new present, reference count, tag, interfaces) and `save sys config`.

REST: `GET /mgmt/shared/lxtools/object-renamer?op=inventory|history|info`, `POST {action: plan|validate|execute, type, from, to, confirm}`

## Build

```bash
./build.sh 1.0.0 11       # RPM -> dist/
```

Requires `rpmbuild`. `build.sh` builds the noarch RPM and writes `dist/SHA256SUMS`.

Release history:
- **1.0.0-11** (current): partition shown per object and partition filter, UCS backup unchecked by default.
- **1.0.0-10**: virtual server and pool rename, self IP rename with dependent routes, Applications LX entry, styled UI, no logo.

Single release line: 1.0.0. `dist/` holds only the current RPM and its `SHA256SUMS`.

## Installation

Install the same way as the other LXTools packages:

- **UI**: iApps → Package Management LX → upload the RPM and install it.
- **REST**: upload the RPM to `/mgmt/shared/file-transfer/uploads/<file>`, which places it in `/var/config/rest/downloads/`, then run
  `POST /mgmt/shared/iapp/package-management-tasks {"operation":"INSTALL","packageFilePath":"/var/config/rest/downloads/<file>"}`.

Check after installation:
- `GET /mgmt/shared/lxtools/object-renamer?op=info` returns the name, version and supported types.
- UI: `https://<bigip>/iapps/lxtools-object-renamer/index.html` (redirects to the TMUI login page if you are not signed in).

Verified on BIG-IP 21.1.0.4: packages installed over REST and the worker responded (release 11 included). The plan was run read-only against the device. No rename or dry-run was executed on the device. The partition filter and the UI changes of release 11 were not checked in a browser on the device.

## Runbook: HA cluster (sync failover)
1. Maintenance window, UCS on all peers, sync status "In Sync".
2. Disable auto-sync for the device group.
3. Rename on the **standby** (plan → dry-run → execute).
4. Rename on the **active** with the **identical** name. The short traffic impact affects this VLAN.
5. Config sync from the active to the group, then check the sync status.
6. Re-enable auto-sync and run a failover test.

## Limitations
- **F5OS tenants (rSeries/VELOS) and vCMP guests**: the VLANs come from the host and must be renamed there, not in the tenant or guest.
- **Dynamic routing**: `interface <vlan>` in imish/ZebOS is not rewritten.
- **Short traffic impact**: delete/create of the VLAN or self IP in TMM. Floating self IPs cause a GARP rebuild.
- **Partitions**: objects are listed and filtered by partition, but partition moves are not supported; renames stay within the same folder.
- **Out of scope**: route domains, trunks, interfaces, and pools or virtual servers that are managed by AS3/FAST or iApps (use the declaration or the iApp for those).
- **Pool references**: a pool is re-pointed only in virtual servers (`ltm virtual.pool`). iRules, policies and other references that name the pool are blockers, and must be changed first.

## Assumptions (verify on a test system)
- `validateOnly` on `PATCH /mgmt/tm/transaction/<id>` is supported by the TMOS version in use. If it is not, the dry-run fails and execute stays locked.
- Local worker access via `http://localhost:8100` with `admin:` (same pattern as AS3/DO).
- The REST resource property names (e.g. `tmInterface`, `interfacesReference.items`) match versions 15.1 to 17.x.
- The logic has not been tested against an mcpd mock or a real BIG-IP beyond the read-only checks listed above. Pool member payloads and re-created virtual servers still need a dry-run on the device.
