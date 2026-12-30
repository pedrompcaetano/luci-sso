import { describe, it, assert, contains } from 'utest';
import * as fs from 'fs';
import * as uci from 'uci';
import * as local_login from 'luci_sso.local_login';

// System bucket: local_login.sync() on REAL UCI files in a scratch
// configuration directory, so /etc/config/rpcd in the container is untouched.
// The suspended entries must keep every option and their order; the only
// change is the section type. libuci materialises an anonymous section when
// its type changes (giving it a generated name), so a restored anonymous entry
// is a named login section with the same options.

const DIR = "/tmp/luci-sso-local-login-test";

const RPCD = `config rpcd
	option socket '/var/run/ubus/ubus.sock'
	option timeout '30'

config login
	option username 'root'
	option password '$p$root'
	list read '*'
	list write '*'

config login 'guest'
	option username 'guest'
	option password '$p$guest'
	list read 'luci-base'

config login 'luci_sso_admin'
	option username 'sso:admin'
	list read '*'
	list write '*'
`;

function setup(rpcd) {
	system(`rm -rf ${DIR}; mkdir -p ${DIR}/delta`);
	fs.writefile(`${DIR}/rpcd`, rpcd);
}

function cursor() {
	return uci.cursor(DIR, `${DIR}/delta`);
}

function sections() {
	let out = [];
	cursor().foreach("rpcd", null, (s) => push(out, s));
	return out;
}

function by_username(username) {
	for (let s in sections())
		if (s.username == username) return s;
	return null;
}

function options(s) {
	return {
		type: s[".type"],
		username: s.username,
		password: s.password,
		read: s.read,
		write: s.write
	};
}

function with_dir(fn) {
	let failure = null;
	try { fn(); } catch (e) { failure = e; }
	system(`rm -rf ${DIR}`);
	if (failure != null) die(failure);
}

describe('system: local_login.sync — suspend and restore', () => {
	it('suspends local logins by changing their type, preserving every option', () => {
		with_dir(() => {
			setup(RPCD);
			let logs = [];
			let res = local_login.sync(cursor(), false, (l, m) => push(logs, [ l, m ]));
			assert.match({ ok: true, changed: 2 }, res);
			assert.match([["info", "Suspended 2 local password login entries; password login is disabled while the identity provider is reachable"]], logs);

			let root = by_username("root");
			assert.match(contains({ ".type": "saved_login", username: "root", password: "$p$root", read: [ "*" ], write: [ "*" ] }), root);
			let guest = by_username("guest");
			assert.match(contains({ ".type": "saved_login", username: "guest", password: "$p$guest", read: [ "luci-base" ] }), guest);
			assert.match("login", cursor().get_all("rpcd", "luci_sso_admin")[".type"], "the SSO role entry is untouched");
			assert.match(2, length(filter(sections(), (s) => s[".type"] == "login")), "only the SSO role entry is still a login");
		});
	});

	it('restores the entries exactly, and a second run is a no-op', () => {
		with_dir(() => {
			setup(RPCD);
			let before = sections();
			local_login.sync(cursor(), false, null);
			let logs = [];
			let res = local_login.sync(cursor(), true, (l, m) => push(logs, [ l, m ]));
			assert.match({ ok: true, changed: 2 }, res);
			assert.match([["info", "Restored 2 local password login entries; password login is allowed"]], logs);
			assert.match(map(before, options), map(sections(), options), "same sections, options, order and collection types");
			assert.match("login", by_username("root")[".type"]);

			let after = fs.readfile(`${DIR}/rpcd`);
			let again = local_login.sync(cursor(), true, null);
			assert.match({ ok: true, changed: 0 }, again);
			assert.match(after, fs.readfile(`${DIR}/rpcd`), "a no-op does not rewrite the file");
		});
	});

	it('a suspended configuration with only SSO entries is left alone', () => {
		with_dir(() => {
			setup(`config login 'luci_sso_admin'\n\toption username 'sso:admin'\n\tlist read '*'\n`);
			let before = fs.readfile(`${DIR}/rpcd`);
			assert.match({ ok: true, changed: 0 }, local_login.sync(cursor(), false, null));
			assert.match(before, fs.readfile(`${DIR}/rpcd`));
		});
	});
});
