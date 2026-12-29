// SPDX-License-Identifier: GPL-2.0-only
// Synthetic PHY, wdev enumeration, RPC transport and reload outcome.
// The service's transaction and netifd's real address table run together.
import * as allocator from './wireless-macaddr.uc';
import { mld_config_id } from './mld-config.uc';

let hostapd = { data: { mld: {}, config: { 'phy0.1': { bss: [] } } }, printf: () => {} };
let fail, refuse, external = [];
let nl80211 = {
	const: { NL80211_CMD_GET_INTERFACE: 5, NLM_F_DUMP: 0x300 },
	request: () => external, error: () => null
};
function transport(obj, method, data) {
	if (obj != 'network.wireless')
		die('Unexpected object');
	if (method == 'macaddr_sync' && refuse && data.macaddr[refuse]) {
		let name = refuse;
		refuse = null;
		return { refused: [name] };
	}
	return allocator[method](data);
}
let ubus = { call: transport, defer: transport };
function phy_open(phy, radio) {
	return { phy, radio, macaddr_get: (bus, owner, name, args) =>
		bus.call('network.wireless', 'macaddr_get', { ...args, owner, name, phy, radio }) };
}
function mld_collect_reload(plan) { plan['phy0.1'] = true; }
function mld_reload_interfaces(plan, done, detach) {
	let ok = detach || !fail;
	if (!ok)
		fail = false;
	done(ok);
}
function is_equal(a, b) { return sprintf('%J', a) == sprintf('%J', b); }
function wdev_remove() {}
function check(pass, why) { if (!pass) die(why); }

// INCLUDE_REAL_HELPERS

let base = { phy: 'phy0', radios: [1, 2, 0], ssid: 'fixture', mode: 'ap', encryption: 'sae' };
function setup(name, expected) {
	let replies = [];
	let ok = mld_set_config({ [name]: { ...base, ifname: name } }, value => push(replies, value));
	check(ok && length(replies) == 1 && replies[0] === expected && !hostapd.data.mld_transaction,
	      'Wrong transaction result for ' + name);
}
setup('old', true);
let first = hostapd.data.mld.old;
let address = first.macaddr;
check(address && first.anchor_radio == 1, 'Wrong anchor');
let bss = { ifname: 'old', mld_ap: true, default_macaddr: true, mld_anchor_radio: 1 };
check(bss_mld_share({ radio: 1 }, {}, bss) == 'old', 'Anchor address not shared');
check(!bss_mld_share({ radio: 0 }, {}, bss), 'Non-anchor reuses address');
check(!bss_mld_share({ radio: 1 }, { mbssid: true }, bss), 'MBSSID reservation bypassed');
check(!length(mld_address_transfers({ a: base, b: base }, { old: first })), 'Ambiguous identity moved');
check(!length(mld_address_transfers({ a: { ...base, key: 'synthetic-change' } }, { old: first })),
      'Different security profile moved');
check(!length(mld_address_transfers({ a: { ...base, phy: 'phy1' } }, { old: first })), 'Wrong PHY');
check(!length(mld_address_transfers({ a: { ...base, macaddr: address } }, { old: first })), 'Explicit address moved');

let link = allocator.macaddr_get({
	owner: 'hostapd', name: 'phy0.1/old', group: 'phy0.1',
	phy: 'phy0', radio: 1, ifname: 'old', share: 'old', macaddr: address
});
check(link.macaddr == address, 'Anchor allocation failed');
external = [{ ifname: 'other', mac: address }];
check(!mld_set_config({ another: base }) && hostapd.data.mld.old == first, 'External owner ignored');
external = [];
setup('current', true);
check(hostapd.data.mld.current.macaddr == address, 'Rename changed MAC');
fail = true;
setup('rollback', false);
check(hostapd.data.mld.current.macaddr == address, 'Activation rollback lost MAC');
refuse = 'refused';
setup('refused', false);
check(!refuse && hostapd.data.mld.current.macaddr == address, 'Refusal rollback lost MAC');
setup('last', true);
// Moving a link reserves it as stale until the replacement BSS
// asks for the address during the radio reload.
let held = allocator.macaddr_list({ phy: 'phy0' }).entries;
check(length(held) == 2 && !length(filter(held, row => row.ifname != 'last' ||
      row.macaddr != address || (row.group == 'mld' ? row.stale : !row.stale))),
      'Wrong transfer state before BSS start: ' + sprintf('%J', held));
let reclaimed = allocator.macaddr_get({
	owner: 'hostapd', name: 'phy0.1/last', group: 'phy0.1',
	phy: 'phy0', radio: 1, ifname: 'last', share: 'last', macaddr: address
});
check(reclaimed.macaddr == address, 'The new link did not reclaim its reservation');
let rows = allocator.macaddr_list({ phy: 'phy0' });
let live = filter(rows.entries, row => !row.stale);
check(length(live) == 2 && !length(filter(live, row => row.macaddr != address ||
	(row.name != 'last' && row.name != 'phy0.1/last'))), 'Stale MAC ownership: ' + sprintf('%J', rows));
print('MLD transaction and reservations passed\n');
