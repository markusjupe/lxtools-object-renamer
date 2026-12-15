/*
 * LXTools Object Renamer - iApps LX REST worker (restnoded)
 * Endpoint: /mgmt/shared/lxtools/object-renamer
 *
 *   GET  ?op=inventory | ?op=history | ?op=info
 *   POST { action: "plan"|"validate"|"execute", type, from, to, confirm, backup, save }
 *
 * Authored by Markus Jupe - For lab / debug use only.
 */
'use strict';

const http = require('http');
const coreLib = require('./renamer-core');

/* Local iControl REST (restjavad) - same pattern AS3/DO use on-box */
function localRest(method, path, body, headers) {
    return new Promise(function (resolve, reject) {
        const payload = body === undefined ? null : JSON.stringify(body);
        const h = {
            'Authorization': 'Basic ' + Buffer.from('admin:').toString('base64'),
            'Content-Type': 'application/json'
        };
        Object.keys(headers || {}).forEach(function (k) { h[k] = headers[k]; });
        if (payload) h['Content-Length'] = Buffer.byteLength(payload);
        const req = http.request({ host: 'localhost', port: 8100, path: path, method: method, headers: h }, function (res) {
            let data = '';
            res.on('data', function (c) { data += c; });
            res.on('end', function () {
                let parsed = null;
                try { parsed = data ? JSON.parse(data) : null; } catch (e) { parsed = { raw: data }; }
                resolve({ status: res.statusCode, body: parsed });
            });
        });
        req.setTimeout(600000, function () { req.abort(); });
        req.on('error', reject);
        if (payload) req.write(payload);
        req.end();
    });
}

function ObjectRenamerWorker() {
    this.core = null;
}

ObjectRenamerWorker.prototype.WORKER_URI_PATH = 'shared/lxtools/object-renamer';
ObjectRenamerWorker.prototype.isPublic = true;
ObjectRenamerWorker.prototype.isSingleton = true;

ObjectRenamerWorker.prototype.onStart = function (success) {
    const logger = this.logger;
    this.core = coreLib.createCore({ request: localRest }, {
        info: function (m) { logger.info(m); },
        warning: function (m) { logger.warning(m); },
        severe: function (m) { logger.severe(m); }
    });
    logger.info('[object-renamer] LXTools Object Renamer ' + coreLib.VERSION + ' started');
    success();
};

/* Applications LX entry: without an iApps block the app is installed but never
 * listed under Applications LX. Same registration the other LXTools packages use. */
const BLOCK_NAME = 'LXTools Object Renamer';
const BLOCK_PRESENTATION = 'https://localhost/iapps/lxtools-object-renamer/index.html';
const NOOP_PROCESSOR = 'https://localhost/mgmt/shared/iapp/processors/noop';

ObjectRenamerWorker.prototype.registerBlock = function () {
    const logger = this.logger;
    return localRest('GET', '/mgmt/shared/iapp/blocks').then(function (r) {
        const items = (r.body && r.body.items) || [];
        if (items.some(function (i) { return i.name === BLOCK_NAME; })) {
            logger.info('[object-renamer] Applications LX entry already registered');
            return null;
        }
        return localRest('POST', '/mgmt/shared/iapp/blocks', {
            name: BLOCK_NAME,
            state: 'BOUND',
            configurationProcessorReference: { link: NOOP_PROCESSOR },
            presentationHtmlReference: { link: BLOCK_PRESENTATION },
            inputProperties: [],
            dataProperties: []
        }).then(function (w) {
            if (w.status >= 300) throw new Error('block registration failed: HTTP ' + w.status);
            logger.info('[object-renamer] Applications LX entry registered');
        });
    }).then(null, function (e) {
        logger.warning('[object-renamer] could not register Applications LX entry: ' + (e && e.message ? e.message : e));
    });
};

ObjectRenamerWorker.prototype.onStartCompleted = function (success) {
    const self = this;
    setTimeout(function () { self.registerBlock(); }, 5000);
    success();
};

ObjectRenamerWorker.prototype.reply = function (restOperation, status, body) {
    restOperation.setStatusCode(status);
    restOperation.setBody(body);
    this.completeRestOperation(restOperation);
};

ObjectRenamerWorker.prototype.onGet = function (restOperation) {
    const self = this;
    const uri = restOperation.getUri();
    const op = (uri && uri.query && uri.query.op) || 'info';
    let p;
    if (op === 'inventory') p = this.core.inventory();
    else if (op === 'history') p = Promise.resolve({ history: this.core.history() });
    else p = Promise.resolve({ name: 'LXTools Object Renamer', version: coreLib.VERSION, types: Object.keys(coreLib.TYPES) });
    p.then(function (b) { self.reply(restOperation, 200, b); },
        function (e) { self.reply(restOperation, 500, { error: e.message }); });
};

ObjectRenamerWorker.prototype.onPost = function (restOperation) {
    const self = this;
    const b = restOperation.getBody() || {};
    if (!coreLib.TYPES[b.type]) {
        return this.reply(restOperation, 400, { error: 'type must be one of ' + Object.keys(coreLib.TYPES).join(', ') });
    }
    let p;
    if (b.action === 'plan') p = this.core.plan(b.type, b.from, b.to);
    else if (b.action === 'validate') p = this.core.validate(b.type, b.from, b.to);
    else if (b.action === 'execute') {
        this.logger.info('[object-renamer] execute requested: ' + b.type + ' ' + b.from + ' -> ' + b.to);
        p = this.core.execute(b.type, b.from, b.to, { confirm: b.confirm, backup: b.backup !== false, save: b.save !== false });
    } else {
        return this.reply(restOperation, 400, { error: 'action must be plan | validate | execute' });
    }
    p.then(function (r) { self.reply(restOperation, 200, r); },
        function (e) { self.reply(restOperation, 500, { error: e.message }); });
};

module.exports = ObjectRenamerWorker;
