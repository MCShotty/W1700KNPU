#!/usr/bin/ucode
// SPDX-License-Identifier: GPL-2.0-only
// Read-only per-link station counters. Output omits station and interface
// addresses. The station aggregate is never apportioned among the links.
'use strict';
import * as nl from 'nl80211';

function fail(reason) {
	warn("tx8_mlo_stats: " + reason + "\n");
	exit(1);
}

function request(command, flags, options) {
	let data = nl.request(command, flags, options);
	if (data == null)
		fail("nl80211 request failed");
	return data;
}

function read_links(dev) {
	let iface = request(nl.const.NL80211_CMD_GET_INTERFACE, 0, { dev });
	let freq = {};

	if (type(iface) != "object" || type(iface.mlo_links) != "array" || iface.wdev == null)
		fail("expected an MLO interface");
	for (let link in iface.mlo_links) {
		if (link == null)
			continue;
		let id = link.link_id;
		if (type(id) != "int" || id < 0 || id > 14 || exists(freq, id))
			fail("invalid or duplicate interface link");
		freq[id] = link.wiphy_freq;
	}
	return { wdev: iface.wdev, freq };
}

function add_counter(total, value) {
	// Keep a missing member missing, even if other peers have that field.
	if (total == null || type(value) != "int" || value < 0)
		return null;
	let sum = total + value;
	return type(sum) == "int" && sum >= total && sum >= value ? sum : null;
}

function sample(dev) {
	let first = read_links(dev);
	let rows = request(nl.const.NL80211_CMD_GET_STATION, nl.const.NLM_F_DUMP,
	                   { dev, sta_dump_link_stats: true });
	let last = read_links(dev);
	let seen = {}, result = {};
	let fields = [ "tx_bytes64", "rx_bytes64", "tx_packets", "rx_packets",
	               "tx_duration", "rx_duration" ];

	if (type(rows) != "array" || first.wdev != last.wdev)
		fail("incomplete dump or interface replaced");
	for (let row in rows) {
		if (type(row) != "object")
			fail("invalid station record");
		// Backports 7.2 emits both aggregate and per-link messages.
		if (row.mlo_links == null)
			continue;
		if (type(row.mlo_links) != "array" || !row.mac)
			fail("incomplete station identity");
		for (let link in row.mlo_links) {
			if (link == null)
				continue;
			let id = link.link_id;
			let key = row.mac + "/" + id;
			let mhz = first.freq[id];
			if (type(id) != "int" || type(mhz) != "int" || mhz <= 0 ||
			    mhz != last.freq[id] || type(link.sta_info) != "object" || seen[key])
				fail("duplicate, missing or changing link");
			seen[key] = true;
			if (!result[id]) {
				result[id] = { freq: mhz, peers: 0 };
				for (let field in fields)
					result[id][field] = 0;
			}
			let item = result[id];
			item.peers++;
			for (let field in fields)
				item[field] = add_counter(item[field], link.sta_info[field]);
		}
	}
	if (!length(keys(result)))
		fail("no per-link station reports");
	for (let id = 0; id <= 14; id++) {
		let item = result[id];
		if (!item)
			continue;
		let line = sprintf("mlo_link id=%d mhz=%d peers=%d", id, item.freq, item.peers);
		for (let field in fields)
			line += " " + field + "=" + (item[field] ?? "n/a");
		print(line, "\n");
	}
}

if (length(ARGV) != 1 || !match(ARGV[0], /^[a-zA-Z0-9_.-]{1,15}$/))
	fail("usage: ucode tx8_mlo_stats.uc <interface>");
sample(ARGV[0]);
