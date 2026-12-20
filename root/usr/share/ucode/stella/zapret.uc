// Zapret 2: парсеры каталога (ZMS Zapret2, Flowseal), хостлисты, сборка аргументов nfqws2 и автоподбор.

'use strict';

import { readfile, writefile, unlink, glob, stat } from 'fs';
import { shq, try_json, NFQWS_DESYNC_MARK, ZAPRET_DIR, ZAPRET_BIN, ZAPRET_LUA_DIR, ZAPRET_FAKE_DIR, ZAPRET_QNUM, ZT_QNUM, RUN_DIR, PROC_TAG, read_json, wait_until, run_parallel, stop_pid, mem_total_kb, uci, opt, set_main, fetch_any, queue_bound, zapret_used } from 'stella.core';
import { parse_list } from 'stella.lists';

const FS_KEEP_PROFILES = [ 'Domain Quic', 'Discord Voice', 'Discord Media', 'Youtube', 'Googlevideo', 'Domain TLS' ];
const FS_EXCLUDE = '/opt/zapret2/ipset/zapret-hosts-flowseal-exclude.txt';
export const FAKE_DIR = ZAPRET_FAKE_DIR;

const ZMS_RAW = 'https://raw.githubusercontent.com/StressOzz/Zapret-Manager/main';
const ZMS2_URL = `${ZMS_RAW}/files/Zapret2/zapret2`;
const FLOWSEAL_TGZ = 'https://codeload.github.com/Flowseal/zapret-discord-youtube/tar.gz/refs/heads/main';
const DPI_SUITE = 'https://raw.githubusercontent.com/hyperion-cs/dpi-checkers/main/ru/tcp-16-20/suite.v2.json';

export const ZT_PORTS = '20000-20999';
const ZT_PARALLEL = 4;
export const ZT_CONNECT = 3;
export const ZT_MAX = 6;

const HOSTLISTS = {
	google: {
		pkg: '/opt/zapret2/ipset/zapret-hosts-google.txt',
		url: 'https://raw.githubusercontent.com/1andrevich/zapret2-openwrt/zap1/zapret2/ipset/zapret-hosts-google.txt',
		zms_extra: true
	},
	discord: {
		pkg: '/opt/zapret2/ipset/zapret_hosts_discord.txt',
		url: `${ZMS_RAW}/files/Zapret2/zapret_hosts_discord.txt`
	},
	exclude: {
		pkg: '/opt/zapret2/ipset/zapret-hosts-user-exclude.txt',
		url: `${ZMS_RAW}/zapret-hosts-user-exclude.txt`
	},
	exclude_fs: {
		pkg: FS_EXCLUDE,
		url: 'https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/main/lists/list-exclude.txt',
		fallback: '/opt/zapret2/ipset/zapret-hosts-user-exclude.txt'
	}
};

const BUILTIN_BLOBS = {
	fake_default_http: true,
	fake_default_tls: true,
	fake_default_quic: true
};

const BLOB_ALIASES = {
	'tls_clienthello_www_4pda_to.bin': [ 'tls_clienthello_4pda_to.bin', '4pda.bin' ],
	'tls_clienthello_4pda_to.bin': [ 'tls_clienthello_www_4pda_to.bin', '4pda.bin' ],
	'tls_clienthello_t2_ru.bin': [ 't2.bin' ],
	'tls_clienthello_max_ru.bin': [ 'max.bin', 'tls_clienthello_www_max_ru.bin' ],
	'tls_clienthello_www_max_ru.bin': [ 'tls_clienthello_max_ru.bin', 'max.bin' ],
	'tls_clienthello_www_onetrust_com.bin': [ 'tls_clienthello_max_ru.bin', 'max.bin' ]
};

const FS_BLOBS_FALLBACK = {
	ACTIVE_DISCORD: 'ACTIVE_DISCORD_UDP.bin',
	ACTIVE_GAME: 'ACTIVE_GAME_UDP.bin',
	quic_4pda: 'quic_initial_4pda_to.bin',
	quic_google: 'quic_initial_www_google_com.bin',
	quic_google2: 'quic_initial_www_google_com_2.bin',
	quic_google3: 'quic_initial_www_google_com_3.bin',
	quic_rutube: 'quic_initial_rutube_ru.bin',
	stun: 'stun.bin',
	stun2: 'stun2.bin',
	tls_4pda: 'tls_clienthello_4pda_to.bin',
	tls_google: 'tls_clienthello_www_google_com.bin',
	tls_google2: 'tls_clienthello_www_google_com_2.bin',
	tls_google3: 'tls_clienthello_www_google_com_3.bin',
	tls_onetrust: 'tls_clienthello_max_ru.bin',
	tls_sferum: 'tls_clienthello_www_sferum_ru.bin',
	tls_sochi_park: 'tls_clienthello_sochi_park.bin'
};

const EXTRA_LUA_FUNCS = {
	quic_upgrade: 'quic-upgrade.lua',
	wssize_compensate: 'wssize-compensate.lua',
	wssize_first_retry: 'wssize-retry.lua'
};

function split_args(line) {
	let out = [], cur = '', q = null, has = false;
	for (let i = 0; i < length(line); i++) {
		let ch = substr(line, i, 1);
		if (q) {
			if (ch == q)
				q = null;
			else
				cur += ch;
		}
		else if (ch == '"' || ch == "'") {
			q = ch;
			has = true;
		}
		else if (ch == ' ' || ch == '\t') {
			if (has) {
				push(out, cur);
				cur = '';
				has = false;
			}
		}
		else {
			cur += ch;
			has = true;
		}
	}
	if (has)
		push(out, cur);
	return out;
}

export function flowseal_blobs(lua) {
	let res = {}, in_tbl = false;
	for (let line in split(lua || '', /\r?\n/)) {
		if (!in_tbl) {
			if (match(line, /^local[ \t]+blobs[ \t]*=/))
				in_tbl = true;
			continue;
		}
		if (match(line, /^[ \t]*\}/))
			break;
		let m = match(line, /^[ \t]*([A-Za-z0-9_]+)[ \t]*=[ \t]*"([^"]+\.bin)"/);
		if (m)
			res[m[1]] = m[2];
	}
	return res;
};

export function flowseal_strategy(bat, name, lua_dir) {
	lua_dir ||= `${ZAPRET_DIR}/lua`;
	let globals = [], profiles = [], cur = null, seen_profile = false;
	let flush_cur = () => {
		if (cur && (cur.name in FS_KEEP_PROFILES) && length(cur.args))
			push(profiles, cur.args);
		cur = null;
	};

	for (let raw in split(bat || '', /\r?\n/)) {
		let line = trim(replace(raw, /[ \t]*\^$/, ''));
		if (line == '' || substr(line, 0, 2) == '::')
			continue;
		let toks = split_args(line);
		for (let t in toks) {
			if (t == '--new') {
				flush_cur();
				continue;
			}
			if (substr(t, 0, 7) == '--name=') {
				flush_cur();
				seen_profile = true;
				cur = { name: substr(t, 7), args: [] };
				continue;
			}
			if (substr(t, 0, 11) == '--template=') {
				seen_profile = true;
				cur = null;
				continue;
			}
			if (!seen_profile) {
				let lm = match(t, /^--lua-init=@%LUA%(.+)$/);
				if (lm) {
					if (!(lm[1] in [ 'blobs.lua', 'zapret-lib.lua', 'zapret-antidpi.lua' ]))
						push(globals, `--lua-init=@${lua_dir}/${lm[1]}`);
				}
				else if (match(t, /^--(lua-init|blob)=/))
					push(globals, t);
				continue;
			}
			if (!cur || substr(t, 0, 2) != '--')
				continue;
			if (match(t, /^--(ipset|ipset-exclude)=/) || t == '--import=i' ||
			    match(t, /^--hostlist=%LISTS%list-general/) ||
			    t == '--hostlist-exclude=%LISTS%list-exclude-user.txt')
				continue;
			if (t == '--import=h')
				t = `--hostlist-exclude=${FS_EXCLUDE}`;
			else {
				t = replace(t, '%LISTS%list-exclude.txt', FS_EXCLUDE);
				t = replace(t, '%LISTS%list-google.txt', HOSTLISTS.google.pkg);
			}
			push(cur.args, t);
		}
	}
	flush_cur();

	if (!length(profiles))
		return null;
	let out = [ ...globals ];
	for (let i, p in profiles) {
		if (i > 0)
			push(out, '--new');
		push(out, ...p);
	}
	return { name, family: 'fs', args: out };
};

function parse_uci_sections(text) {
	let secs = [], cur = null, in_script = false;
	for (let line in split(text || '', /\r?\n/)) {
		if (in_script) {
			let em = match(line, /^(.*)'[ \t]*$/);
			if (em) {
				if (em[1] != '')
					push(cur.script, em[1]);
				in_script = false;
			}
			else
				push(cur.script, line);
			continue;
		}
		let cm = match(line, /^config[ \t]+([A-Za-z0-9_]+)[ \t]+'([^']+)'/);
		if (cm) {
			cur = { kind: cm[1], name: cm[2], opts: {}, lists: {}, script: [] };
			push(secs, cur);
			continue;
		}
		if (!cur)
			continue;
		let sm = match(line, /^[ \t]*option[ \t]+script[ \t]+'(.*)$/);
		if (sm) {
			let rest = sm[1];
			let em = match(rest, /^(.*)'[ \t]*$/);
			if (em) {
				if (em[1] != '')
					push(cur.script, em[1]);
			}
			else {
				if (rest != '')
					push(cur.script, rest);
				in_script = true;
			}
			continue;
		}
		let om = match(line, /^[ \t]*(option|list)[ \t]+([A-Za-z0-9_]+)[ \t]+'([^']*)'/);
		if (om) {
			if (om[1] == 'option')
				cur.opts[om[2]] = om[3];
			else {
				cur.lists[om[2]] ??= [];
				push(cur.lists[om[2]], om[3]);
			}
		}
	}
	return secs;
}

function build_zms2_profile(sec, force_exclude) {
	if (!sec)
		return null;
	let args = [];
	if (length(sec.lists.filter_l3))
		push(args, `--filter-l3=${join(',', sec.lists.filter_l3)}`);
	if (sec.opts.port) {
		let protos = length(sec.lists.protocol) ? sec.lists.protocol : [ 'tcp' ];
		for (let p in protos)
			push(args, `--filter-${p}=${sec.opts.port}`);
	}
	if (length(sec.lists.filter_l7))
		push(args, `--filter-l7=${join(',', sec.lists.filter_l7)}`);
	for (let h in sec.lists.hostlist || []) {
		if (h == 'list_hosts_auto' || h == 'list_hosts_user')
			return null;
		if (h == 'list_hosts_youtube' || h == 'list_hosts_google')
			push(args, `--hostlist=${HOSTLISTS.google.pkg}`);
		else if (h == 'list_hosts_discord')
			push(args, `--hostlist=${HOSTLISTS.discord.pkg}`);
	}
	let has_excl = false;
	for (let h in sec.lists.hostlist_exclude || []) {
		if (h == 'list_hosts_user_exclude') {
			push(args, `--hostlist-exclude=${HOSTLISTS.exclude.pkg}`);
			has_excl = true;
		}
	}
	if (force_exclude && !has_excl)
		push(args, `--hostlist-exclude=${HOSTLISTS.exclude.pkg}`);
	for (let raw in sec.script) {
		let s = trim(raw);
		if (s == '' || substr(s, 0, 1) == '#')
			continue;
		for (let t in split_args(s))
			push(args, t);
	}
	return length(args) ? args : null;
}

function merge_profiles(list) {
	let out = [];
	for (let p in filter(list, (x) => length(x))) {
		if (length(out))
			push(out, '--new');
		push(out, ...p);
	}
	return length(out) ? out : null;
}

export function zms2_catalog(text) {
	let blobs = {}, by_name = {};
	for (let sec in parse_uci_sections(text)) {
		if (sec.kind == 'blob' && sec.opts.path)
			blobs[sec.name] = replace(sec.opts.path, /^.*\//, '');
		else if (sec.kind == 'strategy')
			by_name[sec.name] = sec;
	}

	let add_list = (dst, name, family, parts) => {
		let merged = merge_profiles(parts);
		if (merged)
			push(dst, { name, family, args: merged });
	};

	let v = [], yv = [], dv = [], gv = [];
	let v_names = [
		'V_circular', 'Routerich_circular', 'default',
		...sort(filter(keys(by_name), (n) => match(n, /^v[0-9]+$/) != null), (a, b) => +substr(a, 1) - +substr(b, 1)),
		'alt11', 'MAIN_TLS_v1'
	];
	for (let n in v_names)
		add_list(v, n, 'v', [ build_zms2_profile(by_name[n], true) ]);

	let yv_names = [
		'Youtube_circular', 'Yv_circular', 'Yt',
		...sort(filter(keys(by_name), (n) => match(n, /^Yv[0-9]+$/) != null), (a, b) => +substr(a, 2) - +substr(b, 2)),
		'YT_TLS_wssize_multidisorder', 'YT_TLS_fake_multisplit', 'YT_TLS_fakeddisorder', 'YT_QUIC_fake11'
	];
	for (let n in yv_names) {
		let p = [ build_zms2_profile(by_name[n], false) ];
		if (n == 'Yt' && by_name.Youtube_UDP)
			push(p, build_zms2_profile(by_name.Youtube_UDP, false));
		add_list(yv, n, 'yv', p);
	}

	for (let pair in [
		[ 'Discord_fixed', 'discord_media_fixed' ],
		[ 'Discord_circular', 'discord_media' ],
		[ 'Discord_MAIN_v1', 'Discord_MEDIA_v1' ]
	])
		add_list(dv, pair[0], 'dv', [ build_zms2_profile(by_name[pair[0]], false), build_zms2_profile(by_name[pair[1]], false) ]);

	let voice_args = build_zms2_profile(by_name.discord_udp || by_name.Discord_VOICE_v1, false);
	let voice = voice_args ? { name: 'voice', family: 'voice', args: voice_args } : null;

	for (let pair in [
		[ 'games', 'games_udp', 'games_tcp' ],
		[ 'games_v1', 'Games_UDP_v1', 'Games_TCP_v1' ],
		[ 'games_udp_1', 'games_udp_1', 'games_tcp' ]
	]) {
		if (by_name[pair[1]])
			add_list(gv, pair[0], 'gv', [ build_zms2_profile(by_name[pair[1]], false), build_zms2_profile(by_name[pair[2]], false) ]);
	}

	return { blobs, v, yv, dv, voice, gv };
};

function sh_func(script, name) {
	let i = index(script || '', `\n${name}() {`);
	if (i < 0)
		return null;
	let body = '';
	for (let line in split(substr(script, i + 1), '\n')) {
		body += line + '\n';
		if (!match(line, /\\$/) && match(line, /; *\}$/))
			break;
	}
	return body;
}

function printf_items(text) {
	let i = index(text || '', 'printf ');
	if (i < 0)
		return [];
	return filter(map(match(substr(text, i), /"[^"]*"/g) || [], (m) => substr(m[0], 1, length(m[0]) - 2)), (a) => a != '%s\\n' && a != '%s\n');
}

export function zms_gp_domains(script) {
	return filter(printf_items(sh_func(script, 'ADD_GP_DOMAINS')), (d) => match(d, /^[a-z0-9.-]+\.[a-z]+$/));
};

export function zms_yt_targets(script) {
	let m = match(script || '', /(^|\n)DOMAINS="([^"]*)"/);
	let res = [], seen = {};
	for (let d in split(m?.[2] || '', /[ \t]+/)) {
		if (!match(d, /^[a-z0-9.-]+\.[a-z]+$/))
			continue;
		let p = split(d, '.');
		let base = `${p[length(p) - 2]}.${p[length(p) - 1]}`;
		if (!seen[base]) {
			seen[base] = true;
			push(res, d);
		}
	}
	return res;
};

function strategy_text(s) {
	return join('\n', [ `#${s.name}`, ...s.args ]);
}

function block_ports(args) {
	let res = { tcp: [], udp: [] };
	for (let a in args || []) {
		let m = match(a, /^--filter-(tcp|udp)=([0-9,-]+)$/);
		if (m)
			push(res[m[1]], m[2]);
	}
	return res;
}

export function test_list(catalog, scope, cur) {
	let list = filter(catalog, (s) => s.family in [ 'v', 'fs', 'yv' ] &&
		(scope == 'all' || (scope == 'main' && s.family != 'yv') || s.family == scope || s.name == scope));
	if (length(cur.args) && length(filter(list, (s) => s.family != 'yv')) && !length(filter(list, (s) => s.name == cur.name)))
		push(list, filter(catalog, (s) => s.name == cur.name && s.family in [ 'v', 'fs' ])[0] ||
			{ name: cur.name || 'текущая', family: 'current', args: cur.args });
	return list;
};

export function localize(args, paths) {
	return map(args, (a) => {
		for (let from, to in paths)
			a = replace(a, from, to);
		return a;
	});
};

export function missing_files(args, exists) {
	let res = {};
	for (let a in args) {
		let m = match(a, /^--(hostlist|hostlist-exclude|ipset|ipset-exclude)=(\/.+)$/) ||
			match(a, /^--lua-init=@(\/.+)$/) ||
			match(a, /^--blob=[^:]+:@(\/.+)$/);
		let p = m ? m[length(m) - 1] : null;
		if (p && !exists(p))
			res[p] = true;
	}
	return keys(res);
};

export function merge_ports(list) {
	let iv = [];
	for (let part in split(join(',', list), ',')) {
		let m = match(trim(part), /^([0-9]+)(-([0-9]+))?$/);
		if (m)
			push(iv, [ +m[1], m[3] ? +m[3] : +m[1] ]);
	}
	iv = sort(iv, (a, b) => a[0] - b[0]);
	let out = [];
	for (let r in iv) {
		let last = out[length(out) - 1];
		if (last && r[0] <= last[1] + 1)
			last[1] = max(last[1], r[1]);
		else
			push(out, [ r[0], r[1] ]);
	}
	return join(',', map(out, (r) => (r[0] == r[1]) ? `${r[0]}` : `${r[0]}-${r[1]}`));
};

export function compose(opts) {
	let blocks = [ opts.yt?.args ], extra = [], globals = [];
	if (opts.discord) {
		let voice = opts.voice?.args || [];
		if (opts.discord_fake) {
			voice = map(voice, (a) => replace(a, /(blob)=(blob_stun|ACTIVE_DISCORD)/g, (m, k) => `${k}=stella_discord_fake`));
			push(globals, `--blob=stella_discord_fake:@${opts.discord_fake}`);
		}
		push(blocks, voice, opts.discord.args);
		push(extra, ...voice, ...opts.discord.args);
	}
	if (opts.games) {
		let g = opts.games.args;
		if (opts.games_fake) {
			g = map(g, (a) => replace(a, /(blob|pattern|seqovl_pattern)=(blob_stun|ACTIVE_GAME)/g, (m, k) => `${k}=stella_games_fake`));
			push(globals, `--blob=stella_games_fake:@${opts.games_fake}`);
		}
		push(blocks, g);
		push(extra, ...g);
	}
	push(blocks, opts.main);

	let p_args = [];
	for (let b in filter(blocks, (b) => length(b))) {
		let prof = [];
		for (let a in b) {
			if (match(a, /^--(lua-init|blob)=/))
				push(globals, a);
			else
				push(prof, a);
		}
		if (!length(prof))
			continue;
		if (length(p_args))
			push(p_args, '--new');
		push(p_args, ...prof);
	}
	let tcp = [], udp = [];
	if (length(opts.main)) {
		push(tcp, opts.tcp_ports || '80,443');
		push(udp, opts.udp_ports || '443');
	}
	if (opts.yt) {
		let yp = block_ports(opts.yt.args);
		if (length(yp.tcp) || length(yp.udp))
			push(extra, ...opts.yt.args);
		else
			push(tcp, '443');
	}
	let p = block_ports(extra);
	push(tcp, ...p.tcp);
	push(udp, ...p.udp);
	return { args: [ ...globals, ...p_args ], tcp_ports: merge_ports(tcp), udp_ports: merge_ports(udp) };
};

function resolve_blob(name, blobs, fake_user_dir, fake_pkg_dir, exists) {
	let cands = [], add = (f) => { if (f && !(f in cands)) push(cands, f); };
	let mapped = blobs?.[name] || FS_BLOBS_FALLBACK[name];
	add(mapped);
	if (substr(name, 0, 5) == 'blob_') {
		let s = substr(name, 5);
		add(match(s, /\.bin$/) ? s : `${s}.bin`);
	}
	add(match(name, /\.bin$/) ? name : `${name}.bin`);
	for (let c in [ ...cands ])
		for (let alt in BLOB_ALIASES[c] || [])
			add(alt);
	for (let f in cands)
		for (let dir in [ fake_user_dir, fake_pkg_dir ])
			if (dir && exists(`${dir}/${f}`))
				return `${dir}/${f}`;
	return `${fake_pkg_dir || fake_user_dir || FAKE_DIR}/${cands[0]}`;
}

export function nfqws2_args(args, opts) {
	let lua_dir = opts.lua_dir || ZAPRET_LUA_DIR;
	let lua_user_dir = opts.lua_user_dir || `${ZAPRET_DIR}/lua`;
	let exists = opts.exists || ((f) => stat(f) != null);
	let extra_lua = [], extra_blobs = [], prof = [], declared = {}, need_lua = {};

	for (let a in args || []) {
		if (match(a, /^--dpi-desync/))
			return { error: 'стратегия от Zapret 1 (--dpi-desync) несовместима с Zapret 2 — выберите новую в каталоге' };
		if (substr(a, 0, 11) == '--lua-init=') {
			let v = substr(a, 11);
			if (!(a in extra_lua))
				push(extra_lua, a);
			let vm = match(v, /^([A-Za-z0-9_.-]+)=/);
			if (vm && substr(v, 0, 1) != '@')
				declared[vm[1]] = true;
		}
		else if (substr(a, 0, 7) == '--blob=') {
			let bm = match(substr(a, 7), /^([A-Za-z0-9_.-]+):/);
			if (bm)
				declared[bm[1]] = true;
			if (!(a in extra_blobs))
				push(extra_blobs, a);
		}
		else if (a == '--new') {
			if (length(prof) && prof[length(prof) - 1] != '--new')
				push(prof, '--new');
		}
		else {
			push(prof, a);
			let cm = match(a, /^--lua-desync=tls_client_hello_clone:.*blob=([A-Za-z0-9_.-]+)/);
			if (cm)
				declared[cm[1]] = true;
			for (let fn, file in EXTRA_LUA_FUNCS)
				if (index(a, fn) >= 0)
					need_lua[file] = true;
		}
	}
	while (length(prof) && prof[length(prof) - 1] == '--new')
		pop(prof);

	for (let file in keys(need_lua)) {
		let lu = `--lua-init=@${lua_user_dir}/${file}`;
		if (!(lu in extra_lua))
			push(extra_lua, lu);
	}

	let auto_blobs = [], renames = {};
	for (let a in prof) {
		for (let m in match(a, /(blob|pattern|seqovl_pattern)=([A-Za-z0-9_.-]+)/g) || []) {
			let b = m[2];
			if (BUILTIN_BLOBS[b] || declared[b] || match(b, /^0x[0-9a-fA-F]+$/i))
				continue;
			let id = replace(replace(b, /\.bin$/, ''), /[^A-Za-z0-9_]/g, '_');
			if (id != b)
				renames[b] = id;
			if (!declared[id]) {
				declared[id] = true;
				push(auto_blobs, `--blob=${id}:@${resolve_blob(b, opts.blobs, opts.fake_user_dir, opts.fake_pkg_dir, exists)}`);
			}
		}
	}
	if (length(keys(renames)))
		prof = map(prof, (a) => replace(a, /(blob|pattern|seqovl_pattern)=([A-Za-z0-9_.-]+)/g,
			(m, k, v) => `${k}=${renames[v] || v}`));

	return {
		args: [
			`--qnum=${opts.qnum}`,
			sprintf('--fwmark=0x%x', opts.fwmark ?? NFQWS_DESYNC_MARK),
			`--lua-gc=${opts.lua_gc ?? 600}`,
			'--bind-fix4',
			'--ipcache-hostname',
			'--user=daemon',
			`--lua-init=@${lua_dir}/zapret-lib.lua`,
			`--lua-init=@${lua_dir}/zapret-antidpi.lua`,
			`--lua-init=@${lua_dir}/zapret-auto.lua`,
			...extra_lua,
			...extra_blobs,
			...auto_blobs,
			...prof
		]
	};
};

/* ---- CLI / runtime Zapret 2 ---- */

function strategy_lines(text) {
	let res = [];
	for (let line in split(text || '', /\r?\n/)) {
		line = trim(line);
		if (line == '' || substr(line, 0, 1) == '#')
			continue;
		for (let t in split_args(line))
			if (!match(t, /^<HOSTLIST(_NOAUTO)?>$/))
				push(res, t);
	}
	return res;
}

export function needs_tcp_ts(args) {
	let list = (type(args) == 'string') ? strategy_lines(args) : (args || []);
	for (let a in list)
		if (substr(a, 0, 13) == '--lua-desync=' &&
		    match(a, /:tcp_ts=-?[0-9]+(:|$)/) != null &&
		    match(a, /:(badsum|tcp_md5|tcp_seq=|tcp_ack=|ip_ttl=|ip_autottl=|ip6_ttl=|ip6_autottl=|fool=)/) == null)
			return true;
	return false;
};

function zapret_paths() {
	let res = {};
	for (let name, h in HOSTLISTS) {
		let own = `${ZAPRET_DIR}/hosts-${name}.txt`;
		if (stat(own)?.size > 0)
			res[h.pkg] = own;
		else if (h.fallback)
			res[h.pkg] = h.fallback;
	}
	return res;
}

function zapret_readable() {
	system(`chmod a+x ${shq(replace(ZAPRET_DIR, /\/[^\/]+\/?$/, '') || '/')} 2>/dev/null; chmod -R a+rX ${shq(ZAPRET_DIR)} 2>/dev/null`);
}

export function zapret_exclude_files() {
	let res = [];
	for (let n in [ 'exclude', 'exclude_fs' ]) {
		let own = `${ZAPRET_DIR}/hosts-${n}.txt`;
		let f = (stat(own)?.size > 0) ? own : HOSTLISTS.exclude.pkg;
		if (!(f in res))
			push(res, f);
	}
	return res;
};

function zapret_localize(args) {
	let own = map([ HOSTLISTS.exclude.pkg, HOSTLISTS.exclude_fs.pkg ], (f) => `--hostlist-exclude=${f}`);
	let excl = map(zapret_exclude_files(), (f) => `--hostlist-exclude=${f}`);
	let out = [];
	for (let a in args)
		if (a in own)
			push(out, ...excl);
		else
			push(out, a);
	return localize(out, zapret_paths());
}

function zapret_blobs() {
	return { ...FS_BLOBS_FALLBACK, ...read_json(`${ZAPRET_DIR}/blobs.json`, {}) };
}

function file_exists(f) {
	return stat(f) != null || stat(`${f}.gz`) != null;
}

function nfqws2_runtime_opts(qnum) {
	let kb = mem_total_kb();
	return {
		qnum,
		fwmark: NFQWS_DESYNC_MARK,
		lua_gc: (kb > 0 && kb <= 262144) ? 300 : 600,
		lua_dir: ZAPRET_LUA_DIR,
		lua_user_dir: `${ZAPRET_DIR}/lua`,
		fake_user_dir: `${ZAPRET_DIR}/fake`,
		fake_pkg_dir: FAKE_DIR,
		blobs: zapret_blobs(),
		exists: file_exists
	};
}

function zapret_pick(cat, key, family) {
	let v = opt('main', key, '');
	for (let st in cat)
		if (v != '' && st.family == family && st.name == v)
			return st;
	return null;
}

function zapret_parts(special) {
	let cat = read_json(`${ZAPRET_DIR}/catalog.json`, []);
	let z = compose({
		main: special ? [] : strategy_lines(opt('main', 'zapret_opts', '')),
		yt: zapret_pick(cat, 'zapret_yt', 'yv'),
		discord: zapret_pick(cat, 'zapret_discord', 'dv'),
		voice: filter(cat, (st) => st.family == 'voice')[0],
		games: zapret_pick(cat, 'zapret_games', 'gv'),
		games_fake: opt('main', 'zapret_games_fake', null),
		discord_fake: opt('main', 'zapret_discord_fake', null),
		tcp_ports: opt('main', 'zapret_tcp_ports', '80,443'),
		udp_ports: opt('main', 'zapret_udp_ports', '443')
	});
	z.args = zapret_localize(z.args);
	return z;
}

export function zapret_ports() {
	let z = zapret_parts();
	let special = zapret_parts(true);
	let cat = read_json(`${ZAPRET_DIR}/catalog.json`, []);
	let gp = block_ports(zapret_pick(cat, 'zapret_games', 'gv')?.args);
	let games_tcp = merge_ports(gp.tcp), games_udp = merge_ports(gp.udp);
	return {
		tcp_ports: z.tcp_ports, udp_ports: z.udp_ports, games_tcp, games_udp,
		special: opt('main', 'default_action', 'direct') == 'direct' && length(special.args)
			? { qnum: ZAPRET_QNUM + 1, tcp_ports: special.tcp_ports, udp_ports: special.udp_ports, games_tcp, games_udp }
			: null
	};
};

export function zapret_exclude_domains() {
	let res = {};
	for (let f in zapret_exclude_files())
		for (let d in parse_list(readfile(f) || '').domains)
			res[d] = true;
	return keys(res);
};

function nfqws2_dry_run(bin, args) {
	let log = `${RUN_DIR}/nfqws-dry.${PROC_TAG}.log`;
	let rc = system(`${shq(bin)} ${join(' ', map(args, shq))} --dry-run >${shq(log)} 2>&1`);
	let out = readfile(log) || '';
	unlink(log);
	if (rc == 0)
		return null;
	let lines = filter(map(split(out, /\r?\n/), (l) => trim(l)), (l) => l != '' && !match(l, /^github version /));
	return length(lines) ? lines[length(lines) - 1] : `код ${rc}`;
}

export function cmd_zapret_cmd(mode) {
	if (!zapret_used(uci()))
		return 1;
	let special = mode == 'special';
	if (special && opt('main', 'default_action', 'direct') != 'direct')
		return 1;
	let z = zapret_parts(special);
	if (!length(z.args))
		return 1;
	let bin = opt('main', 'zapret_bin', ZAPRET_BIN);
	let built = nfqws2_args(z.args, nfqws2_runtime_opts(ZAPRET_QNUM + (special ? 1 : 0)));
	let miss_path = `${RUN_DIR}/zapret-missing.json`, err_path = `${RUN_DIR}/zapret-error`;
	system(`mkdir -p ${shq(RUN_DIR)}`);
	zapret_readable();
	if (built.error) {
		if (!special) {
			unlink(miss_path);
			writefile(err_path, built.error);
		}
		warn(`nfqws2 не запущен: ${built.error}\n`);
		return 1;
	}
	let missing = missing_files(built.args, file_exists);
	if (!stat(bin))
		unshift(missing, bin);
	if (length(missing)) {
		if (!special) {
			writefile(miss_path, sprintf('%J', missing));
			unlink(err_path);
		}
		warn(`nfqws2 не запущен: нет файлов ${join(', ', missing)}\n`);
		return 1;
	}
	let err = match(bin, /nfqws2$/) ? nfqws2_dry_run(bin, built.args) : null;
	if (err) {
		if (!special) {
			unlink(miss_path);
			writefile(err_path, err);
		}
		warn(`nfqws2 не запущен: ${err}\n`);
		return 1;
	}
	if (!special) {
		unlink(miss_path);
		unlink(err_path);
	}
	print(join('\n', [ bin, ...built.args ]), '\n');
	return 0;
};

export function zapret_catalog() {
	return read_json(`${ZAPRET_DIR}/catalog.json`, []);
};

export function cmd_zapret_catalog() {
	let old = zapret_catalog(), old_blobs = read_json(`${ZAPRET_DIR}/blobs.json`, {});
	let or_keep = (got, family, label) => {
		if (length(got))
			return got;
		if (label)
			warn(`${label} не получены, оставляю прежние\n`);
		return filter(old, (s) => s.family == family);
	};
	system(`mkdir -p ${shq(ZAPRET_DIR)}/fake ${shq(ZAPRET_DIR)}/lua`);

	let zms2 = fetch_any(ZMS2_URL);
	let zm = zms2 ? zms2_catalog(zms2) : { blobs: {}, v: [], yv: [], dv: [], voice: null, gv: [] };
	let v = or_keep(zm.v, 'v', 'ZMS2: стратегии v');
	let yv = or_keep(zm.yv, 'yv', 'ZMS2: стратегии YouTube');
	let dv = or_keep(zm.dv, 'dv', null);
	let vo = or_keep(zm.voice ? [ zm.voice ] : [], 'voice', null);
	let gv = or_keep(zm.gv, 'gv', 'ZMS2: игровые наборы');

	let zms = fetch_any(`${ZMS_RAW}/Zapret-Manager.sh`);
	let gp = zms_gp_domains(zms);
	let ytt = zms_yt_targets(zms);
	if (length(ytt) >= 3)
		writefile(`${ZAPRET_DIR}/yt-targets.json`, sprintf('%J', ytt));

	let fs = [], fs_blobs = {};
	let tgz = `/tmp/stella-flowseal.${PROC_TAG}.tgz`, dir = `/tmp/stella-flowseal.${PROC_TAG}`;
	let body = fetch_any(FLOWSEAL_TGZ);
	if (body != null && writefile(tgz, body) &&
	    system(`rm -rf ${shq(dir)} && mkdir -p ${shq(dir)} && tar -xzf ${shq(tgz)} -C ${shq(dir)} 2>/dev/null`) == 0) {
		for (let f in glob(`${dir}/*/bin/*.bin`) || [])
			system(`cp -f ${shq(f)} ${shq(ZAPRET_DIR)}/fake/`);
		for (let f in glob(`${dir}/*/lua/*.lua`) || []) {
			let base = replace(f, /^.*\//, '');
			if (base == 'blobs.lua')
				fs_blobs = flowseal_blobs(readfile(f));
			else if (!(base in [ 'zapret-lib.lua', 'zapret-antidpi.lua' ]))
				system(`cp -f ${shq(f)} ${shq(ZAPRET_DIR)}/lua/`);
		}
		for (let f in sort(glob(`${dir}/*/general*.bat`) || [])) {
			let name = replace(replace(f, /^.*\//, ''), /\.bat$/, '');
			let st = flowseal_strategy(readfile(f), name, `${ZAPRET_DIR}/lua`);
			if (st)
				push(fs, st);
		}
	}
	system(`rm -rf ${shq(dir)} ${shq(tgz)}`);
	fs = or_keep(fs, 'fs', 'Flowseal: стратегии');

	let blobs = { ...old_blobs, ...zm.blobs, ...fs_blobs };
	if (length(keys(blobs)))
		writefile(`${ZAPRET_DIR}/blobs.json`, sprintf('%J', blobs));

	for (let name, h in HOSTLISTS) {
		let hbody = fetch_any(h.url);
		let lines = filter(map(split(hbody || '', /\r?\n/), (l) => trim(l)), (l) => l != '' && substr(l, 0, 1) != '#');
		if (length(lines) < 10) {
			warn(`хостлист ${name}: не получен, оставляю прежний\n`);
			continue;
		}
		if (h.zms_extra && length(gp)) {
			let seen = {};
			for (let l in lines) seen[l] = true;
			for (let d in gp)
				if (!seen[d]) {
					seen[d] = true;
					push(lines, d);
				}
		}
		let path = `${ZAPRET_DIR}/hosts-${name}.txt`, data = join('\n', lines) + '\n';
		if (readfile(path) != data)
			writefile(path, data);
	}

	let suite = fetch_any(DPI_SUITE);
	if (suite && type(try_json(suite)) == 'array')
		writefile(`${ZAPRET_DIR}/suite.json`, suite);

	zapret_readable();

	let all = [ ...v, ...yv, ...fs, ...dv, ...vo, ...gv ];
	let data = sprintf('%J', all);
	if (length(all) && readfile(`${ZAPRET_DIR}/catalog.json`) != data)
		writefile(`${ZAPRET_DIR}/catalog.json`, data);
	if (zms2 != null || body != null)
		writefile(`${ZAPRET_DIR}/catalog.updated`, `${time()}`);
	else
		return 1;
	printf('Каталог: v %d, YouTube %d, Flowseal %d, Discord %d%s, игры %d\n', length(v), length(yv), length(fs), length(dv),
		length(vo) ? '' : ' (без голоса)', length(gv));
	return length(all) ? 0 : 1;
};

function zt_targets(family) {
	let yt = filter(read_json(`${ZAPRET_DIR}/yt-targets.json`, []), (h) => type(h) == 'string');
	if (family == 'yv')
		return yt;
	let hosts = [], suite = read_json(`${ZAPRET_DIR}/suite.json`, []);
	for (let s in suite)
		for (let p in s?.providers || [])
			if (p?.domain && p.country != 'RU' && !(p.domain in hosts))
				push(hosts, p.domain);
	hosts = slice(hosts, 0, ZT_MAX);
	for (let y in slice(yt, 0, 2))
		if (!(y in hosts))
			push(hosts, y);
	return hosts;
}

function zt_probe(hosts) {
	let cmds = [];
	for (let i, h in hosts) {
		let out = `${RUN_DIR}/zt.${PROC_TAG}.${i}`;
		push(cmds, sprintf("(curl -s -o /dev/null --local-port %s --connect-timeout %d --max-time %d -r 0-65535 -w '%%{size_download}' %s >%s 2>/dev/null; echo \" $?\" >>%s)",
			ZT_PORTS, ZT_CONNECT, ZT_MAX, shq(`https://${h}/`), shq(out), shq(out)));
	}
	run_parallel(cmds, ZT_PARALLEL);
	let ok = [];
	for (let i, h in hosts) {
		let out = `${RUN_DIR}/zt.${PROC_TAG}.${i}`;
		let m = match(readfile(out) || '', /^([0-9]+) +([0-9]+)/);
		unlink(out);
		if (m && (+m[2] == 0 || +m[1] >= 24576))
			push(ok, h);
	}
	return ok;
}

export function zt_nft(on) {
	if (!on)
		return system('nft delete table inet stella_ztest 2>/dev/null');
	let script = join('\n', [
		'table inet stella_ztest',
		'delete table inet stella_ztest',
		'table inet stella_ztest {',
		'	chain predefrag {',
		'		type filter hook output priority -401; policy accept;',
		sprintf('		meta mark & 0x%x != 0 notrack', NFQWS_DESYNC_MARK),
		'	}',
		'	chain out {',
		'		type filter hook output priority mangle; policy accept;',
		sprintf('		meta mark & 0x%x != 0 return', NFQWS_DESYNC_MARK),
		`		tcp sport ${ZT_PORTS} ct original packets 1-25 queue flags bypass to ${ZT_QNUM}`,
		`		udp sport ${ZT_PORTS} ct original packets 1-9 queue flags bypass to ${ZT_QNUM}`,
		'	}',
		'	chain in {',
		'		type filter hook prerouting priority filter; policy accept;',
		'		icmp type time-exceeded ct state invalid drop',
		`		tcp dport ${ZT_PORTS} ct reply packets 1-5 queue flags bypass to ${ZT_QNUM}`,
		`		udp dport ${ZT_PORTS} ct reply packets 1-3 queue flags bypass to ${ZT_QNUM}`,
		'	}',
		'}', ''
	]);
	let nft = `${RUN_DIR}/ztest.${PROC_TAG}.nft`;
	writefile(nft, script);
	let rc = system(`nft -f ${shq(nft)}`);
	unlink(nft);
	return rc;
};

export function zt_start(bin, args) {
	args = zapret_localize(args);
	let built = nfqws2_args(args, nfqws2_runtime_opts(ZT_QNUM));
	if (built.error)
		return { error: built.error };
	let all = built.args;
	let missing = missing_files(all, file_exists);
	if (length(missing))
		return { error: `нет файлов: ${join(', ', missing)}` };
	let log = `${RUN_DIR}/ztest.${PROC_TAG}.nfqws.log`;
	let pidf = `${RUN_DIR}/ztest.${PROC_TAG}.nfqws.pid`;
	system(`${shq(bin)} ${join(' ', map(all, shq))} >${shq(log)} 2>&1 & echo $! >${shq(pidf)}`);
	let pid = trim(readfile(pidf) || '');
	unlink(pidf);
	let alive = () => pid != '' && system(`kill -0 ${pid} 2>/dev/null`) == 0;
	if (queue_bound(ZT_QNUM) == null)
		sleep(400);
	else
		wait_until(() => !alive() || queue_bound(ZT_QNUM), 2000);
	if (!alive()) {
		let lines = filter(split(trim(readfile(log) || ''), '\n'), (l) => trim(l) != '');
		unlink(log);
		return { error: length(lines) ? `nfqws2: ${trim(lines[length(lines) - 1])}` : 'nfqws2 не запустился' };
	}
	unlink(log);
	return { pid };
};

export function zt_stop(pid) {
	stop_pid(pid, 200, true);
};

function is_circular(args) {
	return length(filter(args || [], (a) => index(a, 'lua-desync=circular') >= 0)) > 0;
}

function circular_test_args(args) {
	return map(args, (a) => (index(a, 'lua-desync=circular') < 0) ? a :
		match(a, /:fails=[0-9]+/) ? replace(a, /:fails=[0-9]+/, ':fails=1') : `${a}:fails=1`);
}

function zt_run(bin, args, hosts) {
	let circ = is_circular(args);
	let z = zt_start(bin, circ ? circular_test_args(args) : args);
	if (z.error)
		return z;
	let ok = [];
	if (circ) {
		let pending = [ ...hosts ];
		for (let r = 0; r < 4 && length(pending); r++) {
			let hit = zt_probe(pending);
			for (let h in hit)
				if (!(h in ok))
					push(ok, h);
			pending = filter(pending, (h) => !(h in hit));
		}
	}
	else
		ok = zt_probe(hosts);
	zt_stop(z.pid);
	return ok;
}

function zapret_apply(st) {
	set_main((st.family == 'yv') ? { zapret_yt: st.name } : { zapret_strategy: st.name, zapret_opts: strategy_text(st) });
}

export function cmd_zapret_test(...argv) {
	let apply = ('--apply' in argv), scheduled = ('--scheduled' in argv);
	let scope = filter(argv, (a) => !(a in [ '--apply', '--scheduled' ]))[0] || 'all';
	let bin = opt('main', 'zapret_bin', ZAPRET_BIN);
	let cur_lines = map(split(opt('main', 'zapret_opts', ''), /\r?\n/), (l) => trim(l));
	let cur_args = filter(cur_lines, (l) => l != '' && substr(l, 0, 1) != '#');
	let first_line = filter(cur_lines, (l) => l != '')[0] || '';
	let cur_name = opt('main', 'zapret_strategy', '') || match(first_line, /^#(.+)$/)?.[1] || '';
	let list = test_list(zapret_catalog(), scope, { name: cur_name, args: cur_args });
	system(`mkdir -p ${shq(RUN_DIR)} ${shq(ZAPRET_DIR)}`);
	let progress = `${RUN_DIR}/ztest.json`;
	writefile(progress, sprintf('%J', { state: 'running', done: 0, total: 0, scope }));
	let fail = (msg) => {
		writefile(progress, sprintf('%J', { state: 'done', done: 0, total: 0, scope, message: msg }));
		warn(msg + '\n');
		return 1;
	};
	if (!length(list))
		return fail('нет стратегий для проверки — обновите каталог');
	if (!stat(bin))
		return fail(`nfqws2 не найден (${bin}) — установите zapret2`);
	zapret_readable();

	let stopf = `${RUN_DIR}/ztest.stop`;
	unlink(stopf);
	let res_path = `${ZAPRET_DIR}/results.json`;
	let res = read_json(res_path, { items: {} });
	res.items ??= {};

	let fams = uniq(map(list, (s) => (s.family == 'yv') ? 'yv' : 'general'));
	for (let fam in fams)
		if (!length(zt_targets(fam)))
			return fail(`нет целей проверки${fam == 'yv' ? ' YouTube' : ''} — обновите каталог`);
	if (zt_nft(true) != 0)
		return fail('nft не принял правила проверки — нужен модуль ядра kmod-nft-queue');

	let baseline = {};
	for (let fam in fams) {
		let hosts = zt_targets(fam);
		baseline[fam] = { ok: length(zt_probe(hosts)), total: length(hosts) };
	}
	res.baseline = { ...(res.baseline || {}), ...baseline };

	let tested = 0;
	for (let i, st in list) {
		if (readfile(stopf) != null)
			break;
		writefile(progress, sprintf('%J', { state: 'running', done: i, total: length(list), current: st.name, scope }));
		let hosts = zt_targets((st.family == 'yv') ? 'yv' : 'general');
		let ok = zt_run(bin, st.args, hosts);
		res.items[st.name] = (type(ok) == 'array')
			? { family: st.family, ok: length(ok), total: length(hosts), at: time() }
			: { family: st.family, ok: -1, total: length(hosts), at: time(), error: ok.error };
		tested++;
	}
	zt_nft(false);
	let known = {};
	for (let st in zapret_catalog())
		known[st.name] = true;
	for (let name, r in res.items)
		if (!known[name] && r?.family != 'current')
			delete res.items[name];
	res.at = time();
	writefile(res_path, sprintf('%J', res));

	let stopped = readfile(stopf) != null;
	let msg = stopped ? 'Проверка остановлена' : 'Проверка закончена';
	if (apply && !stopped) {
		let msgs = [], yt_cur = opt('main', 'zapret_yt', '');
		for (let yt in [ false, true ]) {
			let on = yt ? yt_cur != '' : length(cur_args) > 0;
			if (scheduled && !on)
				continue;
			let best = null;
			for (let st in list)
				if (st.family != 'current' && (st.family == 'yv') == yt && res.items[st.name]?.ok >= 0 &&
				    (!best || res.items[st.name].ok > res.items[best.name].ok))
					best = st;
			if (!best)
				continue;
			let cur = on ? (res.items[yt ? yt_cur : (cur_name || 'текущая')]?.ok ?? -1) : -1;
			let base = res.baseline?.[yt ? 'yv' : 'general']?.ok ?? -1;
			let got = res.items[best.name];
			if (got.ok > max(cur, base)) {
				zapret_apply(best);
				push(msgs, sprintf('%s: %s (%d из %d)', yt ? 'YouTube' : 'основная', best.name, got.ok, got.total));
			}
		}
		msg = length(msgs) ? 'Применена ' + join(', ', msgs) : 'Текущие стратегии не хуже лучших из проверенных — оставлены';
	}
	writefile(progress, sprintf('%J', { state: stopped ? 'stopped' : 'done', done: tested, total: length(list), scope, message: msg }));
	unlink(stopf);
	print(msg, '\n');
	return 0;
};

export function cmd_zapret_apply(name) {
	for (let st in zapret_catalog())
		if (st.name == name) {
			zapret_apply(st);
			return 0;
		}
	warn(`стратегия «${name}» не найдена в каталоге\n`);
	return 1;
};
