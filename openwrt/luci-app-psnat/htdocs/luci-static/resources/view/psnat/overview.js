'use strict';
'require view';
'require form';
'require fs';
'require rpc';
'require ui';
'require uci';
'require poll';
'require tools.widgets as widgets';

var STATUS_SCRIPT = '/usr/libexec/psnat-status';
var APPLY_SCRIPT = '/usr/libexec/psnat-apply';
var POLL_INTERVAL = 5;

var callUciCommit = rpc.declare({
	object: 'uci',
	method: 'commit',
	params: [ 'config' ],
	reject: true
});

var callServiceList = rpc.declare({
	object: 'service',
	method: 'list',
	expect: { '': {} }
});

var VIEW_CSS = [
	'.psnat-tabs{display:flex;gap:.5rem;margin:.75rem 0 1rem;border-bottom:1px solid rgba(128,128,128,.3);padding-bottom:.5rem}',
	'.psnat-tab-btn{cursor:pointer}',
	'.psnat-tab-btn.active{font-weight:700;border-color:currentColor}',
	'.psnat-hidden{display:none!important}',
	'.psnat-mono{font-family:monospace;overflow-wrap:anywhere}',
	'.psnat-pre{white-space:pre-line}',
	'.psnat-cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:.75rem;margin:.75rem 0 1rem}',
	'.psnat-card{padding:.75rem 1rem;border:1px solid rgba(128,128,128,.3);border-radius:4px}',
	'.psnat-card-label{font-size:.85em;opacity:.75;margin-bottom:.25rem}',
	'.psnat-card-value{font-size:1.25em;font-weight:700}',
	'.psnat-card-sub{font-size:.82em;opacity:.75;margin-top:.2rem}',
	'.psnat-toolbar{display:flex;flex-wrap:wrap;align-items:center;gap:.5rem;margin:.75rem 0}',
	'.psnat-toolbar-spacer{margin-right:auto;opacity:.75;font-size:.9em}',
	'.psnat-table-wrap{overflow-x:auto;margin:.5rem 0 1.25rem}',
	'.psnat-badge{display:inline-block;padding:.1rem .4rem;border-radius:3px;font-size:.82em;border:1px solid rgba(128,128,128,.4);margin-right:.25rem}',
	'.psnat-gain{font-weight:600;color:#2e7d32}',
	'.psnat-warn{color:#d32f2f;font-weight:600}',
	'.psnat-empty{text-align:center;padding:1.25rem .5rem;opacity:.75}'
].join('\n');

function fmt(text) {
	var args = Array.prototype.slice.call(arguments, 1);
	return String(text).replace(/%[sd]/g, function() {
		return args.length ? String(args.shift()) : '';
	});
}

function txt(v) {
	return document.createTextNode(String(v == null ? '' : v));
}

function fmtMs(us) {
	if (!us || us <= 0)
		return '-';
	return (us / 1000).toFixed(1) + ' ms';
}

function fetchStatus() {
	return fs.exec(STATUS_SCRIPT, []).then(function(res) {
		if (!res || res.code !== 0)
			return {
				available: false,
				error: (res && (res.stderr || res.stdout)) || _('Status helper failed'),
				stats: null,
				policies_ok: false,
				policies: [],
				ecmp_ok: false,
				ecmp: []
			};
		try {
			return JSON.parse(res.stdout || '{}');
		} catch (e) {
			return {
				available: false,
				error: _('Invalid status response'),
				stats: null,
				policies_ok: false,
				policies: [],
				ecmp_ok: false,
				ecmp: []
			};
		}
	}).catch(function(err) {
		return {
			available: false,
			error: String(err && err.message || err),
			stats: null,
			policies_ok: false,
			policies: [],
			ecmp_ok: false,
			ecmp: []
		};
	});
}

return view.extend({
	activeTab: 'config',
	protoFilter: 'all',
	sortBy: 'hits',
	lastData: null,
	pollFn: null,

	load: function() {
		return Promise.all([
			uci.load('psnat'),
			fetchStatus(),
			L.resolveDefault(callServiceList(), {})
		]);
	},

	render: function(results) {
		var self = this;
		this.lastData = results[1];
		var services = results[2] || {};

		var m = new form.Map('psnat', _('PSNAT'),
			_('Policy & ECMP-aware IPv4 source NAT for PPPoE, DHCP, static WAN, and single-arm bypass routers.'));

		var g = m.section(form.NamedSection, 'globals', 'globals', _('General Settings'));
		g.anonymous = false;
		g.addremove = false;

		var o = g.option(form.Flag, 'enabled', _('Enable PSNAT Service'),
			_('Apply policies defined below on startup, reload, and interface hotplug events. Does not affect policies managed externally (such as JP IPoE MAP-E).'));
		o.default = '1';
		o.rmempty = false;

		var s = m.section(form.GridSection, 'policy', _('SNAT Policies'),
			_('Each policy attaches to an egress interface (WAN or bypass-router LAN). Enable Gateway-Only mode on single-arm bypass routers to avoid affecting local LAN traffic.'));
		s.addremove = true;
		s.anonymous = false;
		s.sortable = false;
		s.nodescriptions = true;

		s.tab('general', _('General'));
		s.tab('advanced', _('Advanced'));

		o = s.taboption('general', form.Flag, 'enabled', _('Enabled'));
		o.default = '1';
		o.rmempty = false;
		o.editable = true;

		o = s.taboption('general', widgets.NetworkSelect, 'interface', _('Network Interface'),
			_('Logical OpenWrt interface (for example wan or lan). Leave blank if specifying a raw device name in Advanced.'));
		o.nocreate = true;
		o.optional = true;

		o = s.taboption('general', form.Flag, 'masquerade', _('Dynamic IP (Masquerade)'),
			_('Resolve the outgoing IPv4 address dynamically (recommended for PPPoE, DHCP, and bypass routers). ECMP entries for the old address are automatically flushed on IP change.'));
		o.default = '1';
		o.rmempty = false;
		o.editable = false;

		o = s.taboption('general', form.Flag, 'ecmp', _('ECMP Optimization'),
			_('Passively time TCP handshakes and initial UDP replies to high-latency destinations (>= 50 ms) and prefer faster source ports over a 30-minute sliding window.'));
		o.default = '1';
		o.rmempty = false;
		o.editable = true;

		o = s.taboption('general', form.Flag, 'gateway_only', _('Bypass Router (Gateway Only)'),
			_('Only process gateway-routed public IPv4 destinations and skip same-subnet LAN and private/CGNAT ranges. Enable this when attaching to br-lan on a single-arm bypass router.'));
		o.default = '0';
		o.rmempty = false;
		o.editable = true;

		/* One choice for eim_udp and eif_udp, since EIF needs EIM. */
		o = s.taboption('general', form.ListValue, '_udp_nat', _('UDP NAT Type'),
			_('EIM keeps a stable external UDP port per LAN endpoint across destinations (RFC 4787). Full Cone also lets any remote endpoint reach active forwarded UDP mappings.'));
		o.value('off', _('Off'));
		o.value('eim', _('EIM'));
		o.value('eif', _('Full Cone (EIM + EIF)'));
		o.default = 'off';
		o.rmempty = false;
		o.editable = true;
		o.load = function(section_id) {
			var on = function(option) {
				return /^(1|on|true|yes|enabled)$/.test(uci.get('psnat', section_id, option) || '');
			};

			return !on('eim_udp') ? 'off' : (on('eif_udp') ? 'eif' : 'eim');
		};
		o.write = function(section_id, value) {
			uci.set('psnat', section_id, 'eim_udp', value === 'off' ? '0' : '1');
			uci.set('psnat', section_id, 'eif_udp', value === 'eif' ? '1' : '0');
		};

		o = s.taboption('general', form.DynamicList, 'eif_service', _('Full Cone for Proxy Services'),
			_('Services on this router that send UDP for LAN devices, such as a transparent proxy. Pick a running service or enter its name. Full Cone then also covers the UDP it sends directly. Traffic through a proxy node keeps the NAT type of that node. Any remote host can reach the open UDP ports of these services. Plain DNS queries are left out.'));
		Object.keys(services).sort().forEach(function(name) {
			if (Object.keys(services[name].instances || {}).length)
				o.value(name);
		});
		o.optional = true;
		o.modalonly = true;
		o.retain = true;
		o.depends('_udp_nat', 'eif');
		o.validate = function(section_id, value) {
			return !value || /^[A-Za-z0-9_.-]+$/.test(value) ||
				_('Service names may only contain letters, digits, dots, hyphens and underscores.');
		};

		o = s.taboption('advanced', form.Value, 'device', _('Raw Device Name'),
			_('Optional explicit Linux netdevice name (for example pppoe-wan, eth0, or br-lan). Overrides the Network Interface lookup when set.'));
		o.optional = true;
		o.modalonly = true;

		o = s.taboption('advanced', form.Value, 'public_ip', _('Static Public IPv4'),
			_('Required only when Dynamic IP (Masquerade) is disabled.'));
		o.datatype = 'ip4addr("nomask")';
		o.optional = false;
		o.rmempty = false;
		o.modalonly = true;
		o.depends('masquerade', '0');

		o = s.taboption('advanced', form.Value, 'ports', _('Port Ranges'),
			_('Allowed outbound source ports (for example 1024-65535 or 4096-4111,8192-8207). Optional in Masquerade mode (defaults to 1024-65535).'));
		o.placeholder = '1024-65535';
		o.optional = true;
		o.modalonly = true;
		o.validate = function(section_id, value) {
			var masqOpt = this.section.getOption('masquerade');
			var masq = masqOpt ? masqOpt.formvalue(section_id) : uci.get('psnat', section_id, 'masquerade');
			if (masq === '0' && !String(value || '').trim())
				return _('Port ranges are required when Dynamic IP (Masquerade) is disabled.');
			return true;
		};

		o = s.taboption('advanced', form.Value, 'reserve', _('Reserved Ports'),
			_('Ports or ranges to exclude from outbound SNAT (for example ports used by port forwarding).'));
		o.optional = true;
		o.modalonly = true;

		o = s.taboption('advanced', form.Value, 'ingress_dev', _('Ingress Device Override'),
			_('Optional physical or VLAN device for UDP ECMP measurement under software flow offloading (for example eth0 or eth0.2). Automatically detected for UCI PPPoE interfaces.'));
		o.optional = true;
		o.modalonly = true;
		o.depends('ecmp', '1');

		o = s.taboption('advanced', form.Value, 'budget', _('Probe Budget'),
			_('Maximum port probes per connection (0 = module default).'));
		o.datatype = 'uinteger';
		o.placeholder = '0';
		o.optional = true;
		o.modalonly = true;

		return m.render().then(function(mapNode) {
			var statusPane = E('div', { 'class': 'psnat-hidden' });
			var configBtn = E('button', {
				'type': 'button',
				'class': 'cbi-button psnat-tab-btn active',
				'click': function() { self.switchTab('config', configBtn, statusBtn, mapNode, statusPane); }
			}, [ txt(_('Configuration')) ]);
			var statusBtn = E('button', {
				'type': 'button',
				'class': 'cbi-button psnat-tab-btn',
				'click': function() { self.switchTab('status', configBtn, statusBtn, mapNode, statusPane); }
			}, [ txt(_('Status & ECMP')) ]);

			self.statusPane = statusPane;
			self.renderStatus(self.lastData);

			self.pollFn = function() {
				if (self.activeTab !== 'status')
					return Promise.resolve();
				return fetchStatus().then(function(data) {
					self.lastData = data;
					self.renderStatus(data);
				});
			};
			poll.add(self.pollFn, POLL_INTERVAL);

			return E('div', {}, [
				E('style', {}, VIEW_CSS),
				E('div', { 'class': 'psnat-tabs' }, [ configBtn, statusBtn ]),
				mapNode,
				statusPane
			]);
		});
	},

	switchTab: function(tab, configBtn, statusBtn, mapNode, statusPane) {
		var self = this;
		this.activeTab = tab;
		configBtn.classList.toggle('active', tab === 'config');
		statusBtn.classList.toggle('active', tab === 'status');
		mapNode.classList.toggle('psnat-hidden', tab !== 'config');
		statusPane.classList.toggle('psnat-hidden', tab !== 'status');
		if (tab === 'status') {
			fetchStatus().then(function(data) {
				self.lastData = data;
				self.renderStatus(data);
			});
		}
	},

	renderStatus: function(data) {
		var self = this;
		var pane = this.statusPane;
		if (!pane)
			return;

		var nodes = [];
		var toolbar = E('div', { 'class': 'psnat-toolbar' }, [
			E('span', { 'class': 'psnat-toolbar-spacer' }, [
				txt(fmt(_('Auto-refreshes every %d seconds'), POLL_INTERVAL))
			]),
			E('button', {
				'type': 'button',
				'class': 'cbi-button cbi-button-action',
				'click': function() {
					fetchStatus().then(function(fresh) {
						self.lastData = fresh;
						self.renderStatus(fresh);
					});
				}
			}, [ txt(_('Refresh')) ])
		]);
		nodes.push(toolbar);

		if (!data || !data.available || !data.stats) {
			nodes.push(E('div', { 'class': 'alert-message warning psnat-pre' }, [
				txt(fmt(_('Kernel module unavailable: %s'), (data && data.error) || _('kmod-psnat not loaded')))
			]));
			L.dom.content(pane, nodes);
			return;
		}

		var st = data.stats;
		var fullCone = (data.policies || []).some(function(p) { return p.eif_udp; });
		var ecmpTotal = (st.ecmp_hits || 0) + (st.ecmp_explores || 0) + (st.ecmp_fallbacks || 0);
		var hitRate = ecmpTotal > 0 ? ((st.ecmp_hits * 100) / ecmpTotal).toFixed(1) + '%' : '-';
		var fails = (st.nat_fail || 0) + (st.exhausted || 0) + (st.budget_miss || 0) + (st.claim_overflow || 0);

		nodes.push(E('div', { 'class': 'psnat-cards' }, [
			E('div', { 'class': 'psnat-card' }, [
				E('div', { 'class': 'psnat-card-label' }, [ txt(_('Hook Status')) ]),
				E('div', { 'class': 'psnat-card-value' }, [
					txt(st.hook_registered ? _('Active') : _('Idle'))
				]),
				E('div', { 'class': 'psnat-card-sub' }, [
					txt(data.policies_ok === false ?
						_('Policy query failed') :
						fmt(_('%d active policies'), (data.policies || []).length))
				])
			]),
			E('div', { 'class': 'psnat-card' }, [
				E('div', { 'class': 'psnat-card-label' }, [ txt(_('SNAT Selected')) ]),
				E('div', { 'class': 'psnat-card-value' }, [ txt(st.selected || 0) ]),
				E('div', { 'class': 'psnat-card-sub' }, [
					txt(fmt(_('Pending hits: %d, Active claims: %d'), st.pending_hits || 0, st.active_claims || 0))
				])
			]),
			E('div', { 'class': 'psnat-card' }, [
				E('div', { 'class': 'psnat-card-label' }, [ txt(_('ECMP Hit Rate')) ]),
				E('div', { 'class': 'psnat-card-value' }, [ txt(hitRate) ]),
				E('div', { 'class': 'psnat-card-sub' }, [
					txt(fmt(_('Hits %d / Explores %d / Fallbacks %d'),
						st.ecmp_hits || 0, st.ecmp_explores || 0, st.ecmp_fallbacks || 0))
				])
			]),
			E('div', { 'class': 'psnat-card' }, [
				E('div', { 'class': 'psnat-card-label' }, [ txt(_('ECMP Samples')) ]),
				E('div', { 'class': 'psnat-card-value' }, [ txt(st.ecmp_samples || 0) ]),
				E('div', { 'class': 'psnat-card-sub' }, [
					txt(fmt(_('Targets: %d, Timeouts: %d'), st.ecmp_dsts_active || 0, st.ecmp_timeouts || 0))
				])
			]),
			E('div', { 'class': 'psnat-card' }, [
				E('div', { 'class': 'psnat-card-label' }, [ txt(fullCone ? _('UDP Full Cone') : _('UDP EIM')) ]),
				E('div', { 'class': 'psnat-card-value' }, [ txt(st.eim_hits || 0) ]),
				E('div', { 'class': 'psnat-card-sub' }, [
					txt(fmt(_('Active: %d, Misses: %d, Conflicts: %d'),
						st.eim_active || 0, st.eim_misses || 0, st.eim_conflicts || 0))
				])
			]),
			E('div', { 'class': 'psnat-card' }, [
				E('div', { 'class': 'psnat-card-label' }, [ txt(_('Allocation Errors')) ]),
				E('div', { 'class': fails > 0 ? 'psnat-card-value psnat-warn' : 'psnat-card-value' }, [
					txt(fails)
				]),
				E('div', { 'class': 'psnat-card-sub' }, [
					txt(fmt(_('NAT fail: %d, Exhausted: %d, Budget: %d'),
						st.nat_fail || 0, st.exhausted || 0, st.budget_miss || 0))
				])
			])
		]));

		// Active kernel policies table
		nodes.push(E('h3', {}, [ txt(_('Active Kernel Policies')) ]));
		var policies = data.policies || [];
		if (data.policies_ok === false) {
			nodes.push(E('div', { 'class': 'alert-message warning' }, [
				txt(_('Failed to query active kernel policies.'))
			]));
		} else if (policies.length === 0) {
			nodes.push(E('p', { 'class': 'psnat-empty' }, [ txt(_('No active kernel policies.')) ]));
		} else {
			var pRows = [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, [ txt(_('Device')) ]),
					E('th', { 'class': 'th' }, [ txt(_('Egress IP')) ]),
					E('th', { 'class': 'th' }, [ txt(_('Ports')) ]),
					E('th', { 'class': 'th' }, [ txt(_('Features')) ]),
					E('th', { 'class': 'th' }, [ txt(_('Ingress Device')) ])
				])
			];
			policies.forEach(function(p) {
				var badges = [];
				if (p.masquerade) badges.push(E('span', { 'class': 'psnat-badge' }, [ txt(_('Masquerade')) ]));
				if (p.ecmp) badges.push(E('span', { 'class': 'psnat-badge' }, [ txt('ECMP') ]));
				/* Full Cone includes EIM. */
				if (p.eim_udp) badges.push(E('span', { 'class': 'psnat-badge' }, [ txt(p.eif_udp ? _('UDP Full Cone') : _('UDP EIM')) ]));
				(p.eif_cgroups || []).forEach(function(path) {
					badges.push(E('span', { 'class': 'psnat-badge' }, [ txt('Full Cone: ' + path.replace(/^services\//, '')) ]));
				});
				if (p.gateway_only) badges.push(E('span', { 'class': 'psnat-badge' }, [ txt(_('Gateway Only')) ]));
				if (badges.length === 0) badges.push(E('span', {}, [ txt('-') ]));

				pRows.push(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td psnat-mono' }, [ txt(p.ifname || p.iface || p.ifindex) ]),
					E('td', { 'class': 'td psnat-mono' }, [ txt(p.masquerade ? _('Dynamic (Masquerade)') : p.public_ip) ]),
					E('td', { 'class': 'td' }, [ txt(p.port_count) ]),
					E('td', { 'class': 'td' }, badges),
					E('td', { 'class': 'td psnat-mono' }, [ txt(p.ingress_dev || '-') ])
				]));
			});
			nodes.push(E('div', { 'class': 'psnat-table-wrap' }, [
				E('table', { 'class': 'table' }, pRows)
			]));
		}

		// Tracked ECMP destinations table
		var ecmpAll = (data.ecmp || []).slice();
		var filtered = ecmpAll.filter(function(r) {
			return self.protoFilter === 'all' || r.proto === self.protoFilter;
		});
		filtered.sort(function(a, b) {
			if (self.sortBy === 'gain') {
				var ga = (a.best_us > 0 && a.baseline_us > a.best_us) ? (a.baseline_us - a.best_us) : -1;
				var gb = (b.best_us > 0 && b.baseline_us > b.best_us) ? (b.baseline_us - b.best_us) : -1;
				if (gb !== ga) return gb - ga;
			}
			if (b.hits !== a.hits) return b.hits - a.hits;
			return b.port_count - a.port_count;
		});

		var ecmpHeader = E('div', { 'class': 'psnat-toolbar' }, [
			E('h3', { 'style': 'margin:0 auto 0 0' }, [
				txt(fmt(_('Tracked ECMP Targets (%d)'), filtered.length))
			]),
			E('select', {
				'class': 'cbi-input-select',
				'style': 'width:auto',
				'change': function(ev) {
					self.protoFilter = ev.target.value;
					self.renderStatus(self.lastData);
				}
			}, [
				E('option', { 'value': 'all', 'selected': self.protoFilter === 'all' ? '' : null }, [ txt(_('All Protocols')) ]),
				E('option', { 'value': 'tcp', 'selected': self.protoFilter === 'tcp' ? '' : null }, [ txt('TCP') ]),
				E('option', { 'value': 'udp', 'selected': self.protoFilter === 'udp' ? '' : null }, [ txt('UDP') ])
			]),
			E('select', {
				'class': 'cbi-input-select',
				'style': 'width:auto',
				'change': function(ev) {
					self.sortBy = ev.target.value;
					self.renderStatus(self.lastData);
				}
			}, [
				E('option', { 'value': 'hits', 'selected': self.sortBy === 'hits' ? '' : null }, [ txt(_('Sort by Hits')) ]),
				E('option', { 'value': 'gain', 'selected': self.sortBy === 'gain' ? '' : null }, [ txt(_('Sort by RTT Gain')) ])
			])
		]);
		nodes.push(ecmpHeader);

		if (data.ecmp_ok === false) {
			nodes.push(E('div', { 'class': 'alert-message warning' }, [
				txt(_('Failed to query tracked ECMP targets.'))
			]));
		} else if (filtered.length === 0) {
			nodes.push(E('p', { 'class': 'psnat-empty' }, [ txt(_('No tracked ECMP destinations yet.')) ]));
		} else {
			var shown = filtered.slice(0, 100);
			var eRows = [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, [ txt(_('Proto')) ]),
					E('th', { 'class': 'th' }, [ txt(_('Destination')) ]),
					E('th', { 'class': 'th' }, [ txt(_('Egress IP')) ]),
					E('th', { 'class': 'th' }, [ txt(_('Baseline')) ]),
					E('th', { 'class': 'th' }, [ txt(_('Best')) ]),
					E('th', { 'class': 'th' }, [ txt(_('Saved')) ]),
					E('th', { 'class': 'th' }, [ txt(_('Best Port')) ]),
					E('th', { 'class': 'th' }, [ txt(_('Ports')) ]),
					E('th', { 'class': 'th' }, [ txt(_('Hits')) ])
				])
			];
			shown.forEach(function(r) {
				var gainUs = (r.best_us > 0 && r.baseline_us > r.best_us) ? (r.baseline_us - r.best_us) : 0;
				eRows.push(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, [ txt(String(r.proto || '').toUpperCase()) ]),
					E('td', { 'class': 'td psnat-mono' }, [ txt(r.dst_ip + ':' + r.dst_port) ]),
					E('td', { 'class': 'td psnat-mono' }, [ txt(r.public_ip || '-') ]),
					E('td', { 'class': 'td' }, [ txt(fmtMs(r.baseline_us)) ]),
					E('td', { 'class': 'td' }, [ txt(fmtMs(r.best_us)) ]),
					E('td', { 'class': gainUs >= 5000 ? 'td psnat-gain' : 'td' }, [
						txt(gainUs > 0 ? ('-' + (gainUs / 1000).toFixed(1) + ' ms') : '-')
					]),
					E('td', { 'class': 'td psnat-mono' }, [ txt(r.best_port ? r.best_port : '-') ]),
					E('td', { 'class': 'td' }, [ txt(r.port_count || 0) ]),
					E('td', { 'class': 'td' }, [ txt(r.hits || 0) ])
				]));
			});
			nodes.push(E('div', { 'class': 'psnat-table-wrap' }, [
				E('table', { 'class': 'table' }, eRows)
			]));
			if (filtered.length > shown.length) {
				nodes.push(E('p', { 'class': 'psnat-empty' }, [
					txt(fmt(_('Showing top %d of %d tracked destinations.'), shown.length, filtered.length))
				]));
			}
		}

		L.dom.content(pane, nodes);
	},

	handleSaveApply: function(ev) {
		var self = this;
		return this.handleSave(ev).then(function() {
			return callUciCommit('psnat');
		}).then(function(commitRes) {
			if (commitRes !== undefined && commitRes !== null && commitRes !== 0)
				return Promise.reject(new Error(fmt(_('UCI commit failed (%s).'), String(commitRes))));
			return fs.exec(APPLY_SCRIPT, []);
		}).then(function(res) {
			if (!res || res.code !== 0) {
				var msg = (res && (res.stderr || res.stdout)) || _('Failed to apply PSNAT policies.');
				ui.addNotification(null, E('p', { 'class': 'psnat-pre' }, [ txt(msg) ]), 'error');
			} else {
				ui.addNotification(null, E('p', {}, [ txt(_('PSNAT policies applied.')) ]), 'info');
			}
			return fetchStatus().then(function(data) {
				self.lastData = data;
				self.renderStatus(data);
			});
		}).catch(function(err) {
			ui.addNotification(null, E('p', { 'class': 'psnat-pre' }, [
				txt(String(err && err.message || err || _('Failed to apply PSNAT policies.')))
			]), 'error');
		});
	}
});
