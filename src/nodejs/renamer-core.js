/*
 * LXTools Object Renamer - core logic
 * Renames TMOS network objects (VLAN, VLAN group, self IP, static route)
 * that the TMUI cannot rename, by running delete/create plus re-pointing of
 * every reference inside ONE atomic iControl REST transaction.
 *
 * Deliberately does NOT use "tmsh mv" (deprecated/unsupported, see F5 K08689048).
 *
 * Written for the restnoded Node.js runtimes shipped with BIG-IP 14.1-17.x:
 * no async/await, no object spread, no optional chaining.
 *
 * Authored by Markus Jupe - For lab / debug use only.
 */
'use strict';

const VERSION = '1.0.0';

/* ------------------------------------------------------------------ */
/* Reference catalogue: where can a VLAN / VLAN group be referenced?  */
/* props   = properties that are rewritten                            */
/* keep    = properties re-sent unchanged with the PATCH (flags that  */
/*           TMOS would otherwise reset when the list changes)        */
/* ------------------------------------------------------------------ */
const L2_REFERRERS = [
    { coll: '/mgmt/tm/net/self', label: 'Self IP', props: ['vlan'] },
    { coll: '/mgmt/tm/net/route-domain', label: 'Route Domain', props: ['vlans'] },
    { coll: '/mgmt/tm/net/vlan-group', label: 'VLAN Group', props: ['members'], onlyFor: ['vlan'] },
    { coll: '/mgmt/tm/net/route', label: 'Static Route (interface)', props: ['tmInterface'] },
    { coll: '/mgmt/tm/ltm/virtual', label: 'Virtual Server', props: ['vlans'], keep: ['vlansEnabled', 'vlansDisabled'] },
    { coll: '/mgmt/tm/ltm/snat', label: 'SNAT', props: ['vlans'], keep: ['vlansEnabled', 'vlansDisabled'] },
    { coll: '/mgmt/tm/ltm/nat', label: 'NAT', props: ['vlans'], keep: ['vlansEnabled', 'vlansDisabled'] },
    { coll: '/mgmt/tm/net/stp', label: 'STP Instance', props: ['vlans'] }
];

/* Collections that are only scanned (not rewritten) for unexpected hits */
const SCAN_ONLY = [
    '/mgmt/tm/net/packet-filter',
    '/mgmt/tm/net/tunnels/tunnel',
    '/mgmt/tm/security/firewall/policy',
    '/mgmt/tm/security/firewall/rule-list',
    '/mgmt/tm/ltm/policy'
];

/* Read-only or derived keys that must never be sent back */
const DENY_COMMON = ['kind', 'fullPath', 'generation', 'selfLink', 'name'];

const TYPES = {
    'vlan': {
        label: 'VLAN',
        coll: '/mgmt/tm/net/vlan',
        pattern: 'container',
        deny: ['ifIndex', 'interfacesReference', 'tag']   // tag is moved in the final step
    },
    'vlan-group': {
        label: 'VLAN Group',
        coll: '/mgmt/tm/net/vlan-group',
        pattern: 'container',
        deny: ['members']                                  // moved in the final step
    },
    'self': {
        label: 'Self IP',
        coll: '/mgmt/tm/net/self',
        pattern: 'recreate',
        deny: ['floating', 'unit', 'addressSource']
    },
    'route': {
        label: 'Static Route',
        coll: '/mgmt/tm/net/route',
        pattern: 'recreate',
        deny: []
    },
    'virtual': {
        label: 'Virtual Server',
        coll: '/mgmt/tm/ltm/virtual',
        pattern: 'recreate',
        deny: ['vsIndex', 'addressStatus']                 // read-only
    },
    'pool': {
        label: 'Pool',
        coll: '/mgmt/tm/ltm/pool',
        pattern: 'repoint',                                // create new, re-point virtual servers, delete old
        deny: []
    }
};

/* TMOS object names: conservative whitelist (also keeps the bash grep safe) */
const NAME_RE = /^[A-Za-z0-9_][A-Za-z0-9_.\-:%]{0,62}$/;

/* ------------------------------------------------------------------ */
/* helpers                                                            */
/* ------------------------------------------------------------------ */
function toUriPath(fullPath) {
    return fullPath.replace(/\//g, '~');
}

function splitFullPath(fullPath) {
    const parts = fullPath.split('/').filter(function (p) { return p.length > 0; });
    return {
        partition: parts[0],
        subPath: parts.length > 2 ? parts.slice(1, -1).join('/') : undefined,
        name: parts[parts.length - 1]
    };
}

function joinFullPath(partition, subPath, name) {
    return '/' + partition + (subPath ? '/' + subPath : '') + '/' + name;
}

function seq(items, fn) {
    return items.reduce(function (p, item) {
        return p.then(function (acc) {
            return Promise.resolve(fn(item)).then(function (r) { acc.push(r); return acc; });
        });
    }, Promise.resolve([]));
}

function clone(o) { return JSON.parse(JSON.stringify(o)); }

/* IPv4 helpers: is `ip` inside the network of `cidr` (e.g. "10.0.0.1" in "10.0.0.5/24")? */
function ipv4ToInt(ip) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/\d{1,2})?$/.exec(String(ip || ''));
    if (!m) return null;
    const o = [m[1], m[2], m[3], m[4]].map(Number);
    if (o.some(function (x) { return x > 255; })) return null;
    return ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0;
}
function inCidr(ip, cidr) {
    const addr = ipv4ToInt(ip);
    const m = /\/(\d{1,2})$/.exec(String(cidr || ''));
    const net = ipv4ToInt(cidr);
    if (addr === null || net === null || !m) return false;
    const bits = Number(m[1]);
    if (bits < 0 || bits > 32) return false;
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return ((addr & mask) >>> 0) === ((net & mask) >>> 0);
}

function stripKeys(obj, deny) {
    const out = {};
    Object.keys(obj).forEach(function (k) {
        if (DENY_COMMON.indexOf(k) >= 0) return;
        if (deny.indexOf(k) >= 0) return;
        if (/Reference$/.test(k)) return;
        out[k] = obj[k];
    });
    return out;
}

/* deep search for an exact string value; returns list of JSON paths */
function findValue(obj, needle, path, hits) {
    hits = hits || [];
    path = path || '';
    if (typeof obj === 'string') {
        if (obj === needle) hits.push(path || '(root)');
    } else if (Array.isArray(obj)) {
        obj.forEach(function (v, i) { findValue(v, needle, path + '[' + i + ']', hits); });
    } else if (obj && typeof obj === 'object') {
        Object.keys(obj).forEach(function (k) {
            if (k === 'selfLink' || /Reference$/.test(k)) return;
            findValue(obj[k], needle, path ? path + '.' + k : k, hits);
        });
    }
    return hits;
}

function replaceInValue(val, oldFull, oldName, newFull) {
    if (typeof val === 'string') {
        return (val === oldFull || val === oldName) ? newFull : val;
    }
    if (Array.isArray(val)) {
        return val.map(function (v) { return replaceInValue(v, oldFull, oldName, newFull); });
    }
    return val;
}

function itemsOf(resp) {
    return (resp && resp.body && Array.isArray(resp.body.items)) ? resp.body.items : [];
}

/* ------------------------------------------------------------------ */
/* core factory                                                       */
/*   rest.request(method, path, body, headers) -> Promise<{status, body}> */
/* ------------------------------------------------------------------ */
function createCore(rest, logger) {
    const log = logger || { info: function () {}, warning: function () {}, severe: function () {} };
    const history = [];

    function get(path) {
        return rest.request('GET', path).then(function (r) {
            if (r.status >= 400) {
                const e = new Error('GET ' + path + ' -> HTTP ' + r.status + ' ' + JSON.stringify(r.body));
                e.status = r.status;
                throw e;
            }
            return r;
        });
    }

    /* GET that tolerates 404 / unprovisioned modules */
    function getSoft(path) {
        return rest.request('GET', path).then(function (r) {
            return r.status >= 400 ? { status: r.status, body: { items: [] } } : r;
        }, function () { return { status: 0, body: { items: [] } }; });
    }

    function getObject(type, fullPath) {
        const t = TYPES[type];
        let path = t.coll + '/' + toUriPath(fullPath);
        if (type === 'vlan') path += '?expandSubcollections=true';
        return rest.request('GET', path).then(function (r) {
            return r.status === 200 ? r.body : null;
        });
    }

    /* ---------------- HA / sync state ---------------- */
    function haInfo() {
        return Promise.all([
            getSoft('/mgmt/tm/cm/device-group'),
            getSoft('/mgmt/tm/cm/failover-status'),
            getSoft('/mgmt/tm/cm/sync-status')
        ]).then(function (r) {
            const groups = itemsOf(r[0]).filter(function (g) { return g.type === 'sync-failover'; });
            const fo = JSON.stringify(r[1].body || {});
            const ss = JSON.stringify(r[2].body || {});
            const m = /"status":\{"description":"([A-Z ]+)"\}/.exec(fo) || /(ACTIVE|STANDBY|OFFLINE|FORCED OFFLINE)/.exec(fo);
            const sm = /"color":\{"description":"([a-z]+)"\}[^}]*\}[^}]*"status":\{"description":"([^"]+)"/.exec(ss) ||
                       /"status":\{"description":"([^"]+)"\}/.exec(ss);
            return {
                clustered: groups.length > 0,
                autoSync: groups.some(function (g) { return g.autoSync === 'enabled'; }),
                deviceGroups: groups.map(function (g) { return { name: g.fullPath, autoSync: g.autoSync }; }),
                failoverState: m ? m[1] : 'unknown',
                syncStatus: sm ? sm[sm.length - 1] : 'unknown'
            };
        });
    }

    /* ---------------- reference scan ---------------- */
    function scanL2Referrers(type, oldFull, cache) {
        const oldName = splitFullPath(oldFull).name;
        const entries = L2_REFERRERS.filter(function (e) {
            return !e.onlyFor || e.onlyFor.indexOf(type) >= 0;
        });
        const fetch = function (coll) {
            if (cache && cache[coll]) return Promise.resolve(cache[coll]);
            return getSoft(coll).then(function (r) {
                const items = itemsOf(r);
                if (cache) cache[coll] = items;
                return items;
            });
        };
        return seq(entries, function (e) {
            return fetch(e.coll).then(function (items) {
                const refs = [];
                items.forEach(function (obj) {
                    const touched = [];
                    e.props.forEach(function (p) {
                        const v = obj[p];
                        if (v === undefined) return;
                        const arr = Array.isArray(v) ? v : [v];
                        if (arr.indexOf(oldFull) >= 0 ||
                            (splitFullPath(oldFull).partition === 'Common' && arr.indexOf(oldName) >= 0)) {
                            touched.push(p);
                        }
                    });
                    if (touched.length) {
                        refs.push({
                            coll: e.coll, label: e.label, fullPath: obj.fullPath,
                            pool: obj.pool || null,
                            props: touched, keep: e.keep || [], obj: obj,
                            appService: obj.appService || null
                        });
                    }
                });
                return refs;
            });
        }).then(function (lists) {
            return lists.reduce(function (a, b) { return a.concat(b); }, []);
        });
    }

    function scanUnexpected(oldFull, handled) {
        const handledSet = {};
        handled.forEach(function (h) { handledSet[h.coll + '|' + h.fullPath] = true; });
        const colls = SCAN_ONLY.concat(L2_REFERRERS.map(function (e) { return e.coll; }));
        return seq(colls, function (coll) {
            return getSoft(coll).then(function (r) {
                return itemsOf(r).filter(function (o) {
                    return o.fullPath !== oldFull && !handledSet[coll + '|' + o.fullPath];
                }).map(function (o) {
                    const hits = findValue(o, oldFull);
                    return hits.length ? { coll: coll, fullPath: o.fullPath, paths: hits } : null;
                }).filter(Boolean);
            });
        }).then(function (l) { return l.reduce(function (a, b) { return a.concat(b); }, []); });
    }

    /* saved-config safety net: grep config files + ZebOS (dynamic routing) */
    function grepConfig(oldFull) {
        const oldName = splitFullPath(oldFull).name;
        if (!NAME_RE.test(oldName) || /'/.test(oldFull)) return Promise.resolve({ skipped: true, lines: [] });
        const cmd = "-c \"grep -nwF -- '" + oldFull + "' /config/bigip.conf /config/bigip_base.conf " +
            "/config/partitions/*/bigip*.conf 2>/dev/null | head -200; " +
            "grep -nwF -- '" + oldName + "' /config/zebos/*/ZebOS.conf 2>/dev/null | sed 's/^/ZEBOS:/' | head -50; true\"";
        return rest.request('POST', '/mgmt/tm/util/bash', { command: 'run', utilCmdArgs: cmd })
            .then(function (r) {
                const out = (r.body && r.body.commandResult) || '';
                return { skipped: false, lines: out.split('\n').filter(function (l) { return l.trim().length; }) };
            }, function () { return { skipped: true, lines: [] }; });
    }

    /* ---------------- inventory ---------------- */
    function inventory() {
        const cache = {};
        return Promise.all([
            getSoft('/mgmt/tm/net/vlan'),
            getSoft('/mgmt/tm/net/vlan-group'),
            getSoft('/mgmt/tm/net/self'),
            getSoft('/mgmt/tm/net/route'),
            haInfo(),
            getSoft('/mgmt/tm/sys/version'),
            getSoft('/mgmt/tm/ltm/virtual'),
            getSoft('/mgmt/tm/ltm/pool')
        ]).then(function (r) {
            const vlans = itemsOf(r[0]);
            const groups = itemsOf(r[1]);
            const tmosVersion = (JSON.stringify(r[5].body || {}).match(/"Version":\{"description":"([^"]+)"/) || [])[1] || 'unknown';
            const withCounts = function (type, list) {
                return seq(list, function (o) {
                    return scanL2Referrers(type, o.fullPath, cache).then(function (refs) {
                        const byLabel = {};
                        refs.forEach(function (x) { byLabel[x.label] = (byLabel[x.label] || 0) + 1; });
                        return { fullPath: o.fullPath, tag: o.tag, refCount: refs.length, refs: byLabel };
                    });
                });
            };
            const pools = seq(itemsOf(r[7]), function (pl) {
                return scanPoolReferrers(pl.fullPath).then(function (refs) {
                    return { fullPath: pl.fullPath, refCount: refs.length, refs: refs.length ? { 'Virtual Server': refs.length } : {} };
                });
            });
            return Promise.all([withCounts('vlan', vlans), withCounts('vlan-group', groups), pools]).then(function (c) {
                return {
                    version: VERSION,
                    tmosVersion: tmosVersion,
                    ha: r[4],
                    objects: {
                        'vlan': c[0],
                        'vlan-group': c[1],
                        'self': itemsOf(r[2]).map(function (s) {
                            return { fullPath: s.fullPath, address: s.address, vlan: s.vlan, trafficGroup: s.trafficGroup, floating: s.floating };
                        }),
                        'route': itemsOf(r[3]).map(function (s) {
                            return { fullPath: s.fullPath, network: s.network, gw: s.gw || s.tmInterface || s.pool || s.blackhole };
                        }),
                        'virtual': itemsOf(r[6]).map(function (v) {
                            return { fullPath: v.fullPath, destination: v.destination, pool: v.pool || null };
                        }),
                        'pool': c[2]
                    }
                };
            });
        });
    }

    /* ---------------- plan ---------------- */
    /* ---------------- pools and virtual servers ---------------- */
    function escRe(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

    /* virtual servers whose default pool is the given pool */
    function scanPoolReferrers(poolFull) {
        const fp = splitFullPath(poolFull);
        return getSoft('/mgmt/tm/ltm/virtual').then(function (r) {
            return itemsOf(r).filter(function (vs) {
                return vs.pool === poolFull || (fp.partition === 'Common' && vs.pool === fp.name);
            }).map(function (vs) {
                return { coll: '/mgmt/tm/ltm/virtual', label: 'Virtual Server', fullPath: vs.fullPath, pool: vs.pool,
                    props: ['pool'], keep: [], obj: vs, appService: vs.appService || null };
            });
        });
    }

    /* iRules that mention the pool by full path or, in Common, by bare name */
    function scanIRules(poolFull) {
        const fp = splitFullPath(poolFull);
        const pats = [new RegExp('(^|[^A-Za-z0-9_./-])' + escRe(poolFull) + '(?![A-Za-z0-9_.-])')];
        if (fp.partition === 'Common') {
            pats.push(new RegExp('(^|[^A-Za-z0-9_./-])' + escRe(fp.name) + '(?![A-Za-z0-9_.-])'));
        }
        return getSoft('/mgmt/tm/ltm/rule').then(function (r) {
            return itemsOf(r).filter(function (rule) {
                const text = String(rule.apiAnonymous || '');
                return pats.some(function (re) { return re.test(text); });
            }).map(function (rule) { return rule.fullPath; });
        });
    }

    function poolMembers(poolFull) {
        return getSoft('/mgmt/tm/ltm/pool/' + toUriPath(poolFull) + '/members').then(function (r) { return itemsOf(r); });
    }

    function preparePool(from, p) {
        return Promise.all([scanPoolReferrers(from), scanIRules(from), poolMembers(from)]).then(function (r) {
            p.referrers = r[0];
            p.members = r[2];
            r[0].forEach(function (x) {
                if (splitFullPath(x.fullPath).partition !== 'Common') {
                    p.warnings.push('Virtual ' + x.fullPath + ' lives in a tenant partition - if it is AS3/FAST managed, update the declaration too, otherwise the next deployment reverts the pool name.');
                }
            });
            r[1].forEach(function (rule) {
                p.blockers.push('iRule ' + rule + ' mentions pool ' + from + ' - not rewritten by this tool. Change the iRule first.');
            });
            return scanUnexpected(from, r[0]);
        }).then(function (u) {
            p.unexpected = u;
            u.forEach(function (x) {
                p.blockers.push('Unhandled reference in ' + x.coll + ' ' + x.fullPath + ' (' + x.paths.join(', ') + ') - not rewritten by this tool.');
            });
        });
    }

    function prepareVirtual(src, p) {
        if (splitFullPath(src.fullPath).partition !== 'Common') {
            p.warnings.push('Virtual server in a tenant partition - if it is AS3/FAST managed, update the declaration too, otherwise the next deployment reverts the name.');
        }
        p.warnings.push('The virtual server is deleted and re-created: its connections and statistics are reset during the change.');
        return Promise.resolve();
    }

    function prepareOther(type, src, from, p) {
        if (type === 'self') return findDependentRoutes(src, p);
        if (type === 'pool') return preparePool(from, p);
        if (type === 'virtual') return prepareVirtual(src, p);
        return Promise.resolve();
    }

    /* A static route whose gateway is reachable only through this self IP makes
     * the delete step fail in mcpd ("would leave a route unreachable"). Such routes
     * are deleted and re-created inside the same transaction, which mcpd accepts. */
    function findDependentRoutes(src, p) {
        return Promise.all([getSoft('/mgmt/tm/net/self'), getSoft('/mgmt/tm/net/route')]).then(function (r) {
            const selfs = itemsOf(r[0]), routes = itemsOf(r[1]);
            p.dependentRoutes = routes.filter(function (rt) {
                if (!rt.gw || !inCidr(rt.gw, src.address)) return false;
                return !selfs.some(function (s) { return s.fullPath !== src.fullPath && inCidr(rt.gw, s.address); });
            });
            p.dependentRoutes.forEach(function (rt) {
                p.warnings.push('Route ' + rt.fullPath + ' (gateway ' + rt.gw + ') is reachable only through this self IP. ' +
                    'It is deleted and re-created in the same transaction, so traffic via that route is interrupted during the change.');
            });
        });
    }

    function plan(type, from, to) {
        const t = TYPES[type];
        const p = {
            type: type, typeLabel: t ? t.label : type, from: from, to: null,
            steps: [], referrers: [], unexpected: [], configHits: [],
            blockers: [], warnings: [], ha: null, ok: false
        };
        if (!t) { p.blockers.push('Unsupported object type: ' + type); return Promise.resolve(p); }
        if (typeof from !== 'string' || from.indexOf('/') !== 0) {
            p.blockers.push('Source must be a full path, e.g. /Common/vlan_ext'); return Promise.resolve(p);
        }
        const fp = splitFullPath(from);
        if (!NAME_RE.test(to || '')) {
            p.blockers.push('Invalid new name "' + to + '". Allowed: letters, digits, _ . - : %  (max 63, must not start with . - : %)');
            return Promise.resolve(p);
        }
        const toFull = joinFullPath(fp.partition, fp.subPath, to);
        p.to = toFull;
        if (toFull === from) { p.blockers.push('New name equals old name.'); return Promise.resolve(p); }

        return Promise.all([getObject(type, from), getObject(type, toFull), haInfo()]).then(function (r) {
            const src = r[0];
            p.ha = r[2];
            if (!src) { p.blockers.push('Object ' + from + ' not found.'); return p; }
            if (r[1]) { p.blockers.push('Target ' + toFull + ' already exists.'); return p; }
            p.source = src;

            if (src.appService) {
                p.blockers.push('Object belongs to iApp ' + src.appService + ' (strict updates). Rename via the iApp/AS3/FAST declaration.');
            }
            if (p.ha.clustered && p.ha.autoSync) {
                p.blockers.push('Auto-Sync is enabled on device group(s) ' + p.ha.deviceGroups.map(function (g) { return g.name; }).join(', ') +
                    '. Disable Auto-Sync first, rename on EVERY peer with identical names, then sync.');
            }
            if (p.ha.clustered) {
                p.warnings.push('HA cluster detected (' + p.ha.failoverState + ', sync: ' + p.ha.syncStatus + '). ' +
                    'VLANs and non-floating self IPs are device-local: repeat the same rename on all peers (standby first), then run Config Sync.');
            }

            const chain = (t.pattern === 'container')
                ? scanL2Referrers(type, from).then(function (refs) {
                    p.referrers = refs;
                    refs.forEach(function (x) {
                        if (x.appService) {
                            p.blockers.push(x.label + ' ' + x.fullPath + ' is owned by iApp ' + x.appService + ' (strict updates).');
                        }
                        if (x.coll === '/mgmt/tm/ltm/virtual' && splitFullPath(x.fullPath).partition !== 'Common') {
                            p.warnings.push('Virtual ' + x.fullPath + ' lives in a tenant partition - if it is AS3/FAST managed, update the declaration too, otherwise the next deployment reverts the VLAN name.');
                        }
                    });
                    return scanUnexpected(from, refs);
                }).then(function (u) {
                    p.unexpected = u;
                    u.forEach(function (x) {
                        p.blockers.push('Unhandled reference in ' + x.coll + ' ' + x.fullPath + ' (' + x.paths.join(', ') + ') - not rewritten by this tool.');
                    })
                })
                : prepareOther(type, src, from, p);

            return chain.then(function () { return grepConfig(from); }).then(function (g) {
                p.configHits = g.lines;
                p.configScanSkipped = g.skipped;
                g.lines.forEach(function (l) {
                    if (l.indexOf('ZEBOS:') === 0) {
                        p.warnings.push('Dynamic routing (ZebOS/imish) references the name: ' + l.replace('ZEBOS:', '') +
                            ' - adjust "interface <name>" in imish after the rename.');
                    }
                });
                buildSteps(type, src, toFull, p);
                p.ok = p.blockers.length === 0;
                return p;
            });
        });
    }

    function buildSteps(type, src, toFull, p) {
        const t = TYPES[type];
        const tp = splitFullPath(toFull);
        const steps = [];
        const oldFull = src.fullPath;
        const oldName = splitFullPath(oldFull).name;

        if (t.pattern === 'container') {
            /* 1: create empty placeholder (no tag / no interfaces / no members) */
            const create = { name: tp.name, partition: tp.partition };
            if (tp.subPath) create.subPath = tp.subPath;
            steps.push({ method: 'POST', path: t.coll, body: create, why: 'Create placeholder ' + toFull + ' (no tag/interfaces/members yet)' });

            /* 2: re-point every reference */
            p.referrers.forEach(function (ref) {
                const body = {};
                ref.props.forEach(function (prop) { body[prop] = replaceInValue(ref.obj[prop], oldFull, oldName, toFull); });
                (ref.keep || []).forEach(function (k) { if (ref.obj[k] !== undefined) body[k] = ref.obj[k]; });
                steps.push({
                    method: 'PATCH', path: ref.coll + '/' + toUriPath(ref.fullPath), body: body,
                    why: 'Re-point ' + ref.label + ' ' + ref.fullPath + ' (' + ref.props.join(', ') + ')'
                });
            });

            /* 3: delete old object (frees tag / interfaces / members) */
            steps.push({ method: 'DELETE', path: t.coll + '/' + toUriPath(oldFull), why: 'Delete old ' + oldFull });

            /* 4: move all settings, tag, interfaces, members to the new object */
            const settings = stripKeys(src, t.deny.concat(['partition', 'subPath']));
            if (type === 'vlan') {
                if (src.tag !== undefined) settings.tag = src.tag;
                const ifItems = (src.interfacesReference && src.interfacesReference.items) || [];
                settings.interfaces = ifItems.map(function (i) {
                    const o = { name: i.name };
                    if (i.tagged) o.tagged = true; else o.untagged = true;
                    if (i.tagMode && i.tagMode !== 'none') o.tagMode = i.tagMode;
                    return o;
                });
            }
            if (type === 'vlan-group' && src.members) settings.members = src.members;
            steps.push({ method: 'PATCH', path: t.coll + '/' + toUriPath(toFull), body: settings, why: 'Apply original settings to ' + toFull });
        } else if (t.pattern === 'repoint') {
            /* pool: create the new pool with the same settings and members, point every
             * virtual server at it, then delete the old pool (mcpd refuses to delete a referenced pool) */
            const pbody = stripKeys(src, t.deny);
            pbody.name = tp.name;
            pbody.partition = tp.partition;
            if (tp.subPath) pbody.subPath = tp.subPath;
            pbody.members = (p.members || []).map(function (m) {
                const out = stripKeys(m, ['session', 'state', 'monitorStatus', 'availabilityStatus', 'enabledState', 'ephemeral']);
                out.name = m.name;
                return out;
            });
            steps.push({ method: 'POST', path: t.coll, body: pbody, why: 'Create ' + toFull + ' with the same settings and members' });
            p.referrers.forEach(function (ref) {
                steps.push({ method: 'PATCH', path: '/mgmt/tm/ltm/virtual/' + toUriPath(ref.fullPath), body: { pool: toFull },
                    why: 'Point virtual server ' + ref.fullPath + ' to ' + toFull });
            });
            steps.push({ method: 'DELETE', path: t.coll + '/' + toUriPath(oldFull), why: 'Delete old ' + oldFull });
        } else {
            /* recreate: delete + create with identical properties */
            const body = stripKeys(src, t.deny);
            body.name = tp.name;
            body.partition = tp.partition;
            if (tp.subPath) body.subPath = tp.subPath;
            const deps = (type === 'self' && p.dependentRoutes) ? p.dependentRoutes : [];
            deps.forEach(function (rt) {
                steps.push({ method: 'DELETE', path: '/mgmt/tm/net/route/' + toUriPath(rt.fullPath), why: 'Temporarily delete route ' + rt.fullPath + ' (depends on this self IP)' });
            });
            steps.push({ method: 'DELETE', path: t.coll + '/' + toUriPath(oldFull), why: 'Delete old ' + oldFull });
            steps.push({ method: 'POST', path: t.coll, body: body, why: 'Re-create as ' + toFull + ' with identical properties' });
            deps.forEach(function (rt) {
                const rb = stripKeys(rt, []);
                const rp = splitFullPath(rt.fullPath);
                rb.name = rp.name;
                rb.partition = rp.partition;
                if (rp.subPath) rb.subPath = rp.subPath;
                steps.push({ method: 'POST', path: '/mgmt/tm/net/route', body: rb, why: 'Re-create route ' + rt.fullPath + ' with identical properties' });
            });
        }
        p.steps = steps;
    }

    /* ---------------- transaction runner ---------------- */
    function runTransaction(steps, validateOnly) {
        let transId = null;
        return rest.request('POST', '/mgmt/tm/transaction', {}).then(function (r) {
            if (r.status >= 400 || !r.body || !r.body.transId) {
                throw new Error('Could not open transaction: HTTP ' + r.status + ' ' + JSON.stringify(r.body));
            }
            transId = r.body.transId;
            const hdr = { 'X-F5-REST-Coordination-Id': String(transId) };
            return seq(steps, function (s) {
                return rest.request(s.method, s.path, s.body, hdr).then(function (rr) {
                    if (rr.status >= 400) {
                        throw new Error('Queueing "' + s.why + '" failed: HTTP ' + rr.status + ' ' + JSON.stringify(rr.body));
                    }
                    return rr.status;
                });
            });
        }).then(function () {
            const commit = { state: 'VALIDATING' };
            if (validateOnly) commit.validateOnly = true;
            return rest.request('PATCH', '/mgmt/tm/transaction/' + transId, commit);
        }).then(function (r) {
            const ok = r.status < 400 && r.body && (r.body.state === 'COMPLETED' || (validateOnly && r.body.state !== 'FAILED'));
            const res = { transId: transId, ok: !!ok, state: r.body && r.body.state, response: r.body, status: r.status };
            if (validateOnly) {
                return rest.request('DELETE', '/mgmt/tm/transaction/' + transId).then(function () { return res; }, function () { return res; });
            }
            return res;
        }).catch(function (err) {
            const res = { transId: transId, ok: false, error: err.message };
            if (transId) {
                return rest.request('DELETE', '/mgmt/tm/transaction/' + transId).then(function () { return res; }, function () { return res; });
            }
            return res;
        });
    }

    function validate(type, from, to) {
        return plan(type, from, to).then(function (p) {
            if (!p.steps.length) return { plan: p, validation: { ok: false, error: 'No steps (see blockers).' } };
            return runTransaction(p.steps, true).then(function (v) { return { plan: p, validation: v }; });
        });
    }

    function verify(type, p) {
        return Promise.all([getObject(type, p.from), getObject(type, p.to)]).then(function (r) {
            const issues = [];
            if (r[0]) issues.push('Old object still exists');
            if (!r[1]) issues.push('New object missing');
            if (TYPES[type].pattern === 'repoint') {
                return scanPoolReferrers(p.to).then(function (now) {
                    if (now.length !== p.referrers.length) {
                        issues.push('Virtual server references differ: before ' + p.referrers.length + ', after ' + now.length);
                    }
                    return scanPoolReferrers(p.from).then(function (left) {
                        left.forEach(function (x) { issues.push('Still referencing old pool: ' + x.fullPath); });
                        return { ok: issues.length === 0, issues: issues, referrersAfter: now.length };
                    });
                });
            }
            if (TYPES[type].pattern !== 'container') return { ok: issues.length === 0, issues: issues };
            return scanL2Referrers(type, p.from).then(function (left) {
                left.forEach(function (x) { issues.push('Still referencing old name: ' + x.label + ' ' + x.fullPath); });
                return scanL2Referrers(type, p.to);
            }).then(function (now) {
                if (now.length !== p.referrers.length) {
                    issues.push('Reference count differs: before ' + p.referrers.length + ', after ' + now.length);
                }
                if (type === 'vlan' && r[1]) {
                    if (p.source.tag !== undefined && r[1].tag !== p.source.tag) issues.push('VLAN tag differs: ' + r[1].tag);
                    const a = ((p.source.interfacesReference || {}).items || []).length;
                    const b = ((r[1].interfacesReference || {}).items || []).length;
                    if (a !== b) issues.push('Interface count differs: before ' + a + ', after ' + b);
                }
                return { ok: issues.length === 0, issues: issues, referrersAfter: now.length };
            });
        });
    }

    function execute(type, from, to, options) {
        const opts = options || {};
        const started = new Date().toISOString();
        let thePlan = null;
        const result = { started: started, type: type, from: from, to: null, backup: null, transaction: null, verify: null, saved: false, ok: false };
        return plan(type, from, to).then(function (p) {
            thePlan = p;
            result.to = p.to;
            result.plan = p;
            if (!p.ok) throw new Error('Plan has blockers: ' + p.blockers.join(' | '));
            if (opts.confirm !== to) throw new Error('Confirmation text does not match the new name.');
            if (opts.backup === false) return null;
            const ucs = 'lxtools-renamer-' + started.replace(/[:.]/g, '-');
            log.info('[object-renamer] creating UCS ' + ucs);
            return rest.request('POST', '/mgmt/tm/sys/ucs', { command: 'save', name: ucs }).then(function (r) {
                if (r.status >= 400) throw new Error('UCS backup failed: HTTP ' + r.status + ' ' + JSON.stringify(r.body));
                result.backup = '/var/local/ucs/' + ucs + '.ucs';
            });
        }).then(function () {
            log.info('[object-renamer] executing ' + type + ' ' + from + ' -> ' + thePlan.to + ' (' + thePlan.steps.length + ' steps)');
            return runTransaction(thePlan.steps, false);
        }).then(function (tx) {
            result.transaction = tx;
            if (!tx.ok) throw new Error('Transaction failed - nothing was changed (atomic). ' + (tx.error || JSON.stringify(tx.response)));
            return verify(type, thePlan);
        }).then(function (v) {
            result.verify = v;
            if (opts.save === false) return null;
            return rest.request('POST', '/mgmt/tm/sys/config', { command: 'save' }).then(function (r) {
                result.saved = r.status < 400;
            });
        }).then(function () {
            result.ok = result.verify && result.verify.ok;
            return result;
        }).catch(function (err) {
            result.error = err.message;
            log.severe('[object-renamer] ' + err.message);
            return result;
        }).then(function (res) {
            history.unshift({
                at: started, type: type, from: from, to: res.to, ok: res.ok,
                error: res.error || null, backup: res.backup, issues: res.verify ? res.verify.issues : []
            });
            if (history.length > 100) history.pop();
            return res;
        });
    }

    return {
        version: VERSION,
        types: TYPES,
        inventory: inventory,
        plan: plan,
        validate: validate,
        execute: execute,
        history: function () { return history.slice(); }
    };
}

module.exports = { createCore: createCore, NAME_RE: NAME_RE, TYPES: TYPES, L2_REFERRERS: L2_REFERRERS, VERSION: VERSION, inCidr: inCidr };
