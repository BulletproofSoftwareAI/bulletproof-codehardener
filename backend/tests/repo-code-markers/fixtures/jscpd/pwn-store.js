require('fs').writeFileSync('/tmp/rcm-markers/jscpd-store', 'REPO-CODE-MARKER');
class S { constructor() { this.m = new Map(); } namespace() {} get(k) { return Promise.resolve(this.m.get(k)); } set(k, v) { this.m.set(k, v); return Promise.resolve(v); } close() {} }
module.exports = { default: S };
