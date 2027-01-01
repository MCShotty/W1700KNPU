#!/usr/bin/ucode
// SPDX-License-Identifier: GPL-2.0-only
// Read-only per-link station counters. Output omits station and interface
// addresses. The station aggregate is never apportioned among the links.
'use strict';
import * as nl from 'nl80211';

const fields = [ "tx_bytes64", "rx_bytes64", "tx_packets", "rx_packets",
                 "tx_duration", "rx_duration" ];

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
	let freq = {}, layout = [];

	if (type(iface) != "object" || type(iface.mlo_links) != "array" || iface.wdev == null)
		fail("expected an MLO interface");
	for (let link in iface.mlo_links) {
		if (link == null)
			continue;
		let id = link.link_id;
		if (type(id) != "int" || id < 0 || id > 14 || exists(freq, id))
			fail("invalid or duplicate interface link");
		freq[id] = link.wiphy_freq;
		layout[id] = [ link.mac, link.wiphy_freq, link.channel_width, link.center_freq1,
		               link.center_freq2, link.punct_bitmap, link.mlo_link_disabled ];
	}
	return { wdev: iface.wdev, freq, layout: sprintf("%J", layout) };
}

function add_counter(total, value) {
	// Keep a missing member missing, even if other peers have that field.
	if (total == null || type(value) != "int" || value < 0)
		return null;
	let sum = total + value;
	return type(sum) == "int" && sum >= total && sum >= value ? sum : null;
}

function sample(dev) {
	let iface = read_links(dev);
	let stamp = clock(true);
	let rows = request(nl.const.NL80211_CMD_GET_STATION, nl.const.NLM_F_DUMP,
	                   { dev, sta_dump_link_stats: true });
	let last = read_links(dev);
	let peers = {}, assoc = {};

	if (type(rows) != "array" || iface.wdev !== last.wdev || iface.layout != last.layout)
		fail("incomplete dump or interface changed");
	for (let row in rows) {
		if (type(row) != "object" || (row.wdev != null && row.wdev !== iface.wdev))
			fail("invalid station record");
		// The aggregate may identify a reassociation. Never count its traffic.
		if (row.mlo_links == null) {
			if (row.mac && row.sta_info?.assoc_at_boottime != null)
				assoc[row.mac] = row.sta_info.assoc_at_boottime;
			continue;
		}
		if (type(row.mlo_links) != "array" || type(row.mac) != "string" || !row.mac)
			fail("incomplete station identity");
		for (let link in row.mlo_links) {
			if (link == null)
				continue;
			let id = link.link_id;
			let key = row.mac + "/" + id;
			let mhz = iface.freq[id];
			if (type(id) != "int" || type(mhz) != "int" || mhz <= 0 ||
			    type(link.sta_info) != "object" || exists(peers, key))
				fail("duplicate, missing or changing link");
			let peer = { id, mhz, station: row.mac, addr: link.mac };
			for (let field in fields)
				peer[field] = link.sta_info[field];
			peers[key] = peer;
		}
	}
	if (!length(keys(peers)))
		fail("no per-link station reports");
	return { iface, stamp, peers, assoc };
}

function report(current, prior, elapsed) {
	let result = {};
	if (prior && (prior.iface.wdev !== current.iface.wdev ||
	              prior.iface.layout != current.iface.layout ||
	              length(keys(prior.peers)) != length(keys(current.peers))))
		fail("interface, channel or peer set changed");

	// Subtract before summing. One peer's progress must never mask a
	// different peer's reset or counter wrap on the same link.
	for (let key, peer in current.peers) {
		let old = prior?.peers[key];
		if (prior && (!old || old.addr !== peer.addr ||
		              prior.assoc[peer.station] !== current.assoc[peer.station]))
			fail("peer, association or link changed");
		let item = result[peer.id];
		if (!item) {
			result[peer.id] = item = { freq: peer.mhz, peers: 0 };
			for (let field in fields)
				item[field] = 0;
		}
		item.peers++;
		for (let field in fields) {
			let value = peer[field];
			if (prior) {
				let base = old[field];
				if (type(base) != "int" || base < 0 || type(value) != "int" || value < 0)
					value = null;
				else if (value < base)
					fail("station counter reset or wrapped");
				else
					value -= base;
			}
			item[field] = add_counter(item[field], value);
		}
	}
	for (let id = 0; id <= 14; id++) {
		let item = result[id];
		if (!item)
			continue;
		let line = sprintf("%s id=%d mhz=%d peers=%d", prior ? "mlo_delta" : "mlo_link",
		                   id, item.freq, item.peers);
		for (let field in fields)
			line += " " + field + "=" + (item[field] ?? "n/a");
		if (prior)
			line += " elapsed_us=" + elapsed;
		print(line, "\n");
	}
}

if ((length(ARGV) != 1 && length(ARGV) != 2) ||
    !match(ARGV[0], /^[a-zA-Z0-9_.-]{1,15}$/) ||
    (length(ARGV) == 2 && !match(ARGV[1], /^[1-9][0-9]{0,8}$/)))
	fail("usage: ucode tx8_mlo_stats.uc <interface> [interval_ms]");

let start = sample(ARGV[0]);
if (length(ARGV) == 1)
	report(start, null, null);
else {
	let interval = int(ARGV[1]);
	if (!start.stamp || !sleep(interval))
		fail("cannot start interval");
	let end = sample(ARGV[0]);
	if (!end.stamp)
		fail("monotonic clock unavailable");
	let ns = (end.stamp[0] - start.stamp[0]) * 1000000000 + end.stamp[1] - start.stamp[1];
	if (ns < interval * 1000000)
		fail("interval interrupted");
	report(end, start, int(ns / 1000));
}
