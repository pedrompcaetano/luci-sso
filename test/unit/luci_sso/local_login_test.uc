import { describe, it, assert, mock, spy } from 'utest';
import * as local_login from 'luci_sso.local_login';

// Unit bucket: the local_login module's policy decision and the UCI changes it
// stages. Real-UCI persistence and round trips are covered in the system bucket.

function sync_with(sections, allow, logs) {
	let result, calls;
	mock.inject('uci', { strict: true, data: { rpcd: sections } }, (uci) => {
		let cur = uci.cursor();
		result = local_login.sync(cur, allow, logs ? (l, m) => push(logs, [ l, m ]) : null);
		calls = cur.__utest__.calls;
	});
	return { result, calls };
}

const SECTIONS = {
	root: { ".type": "login", username: "root", password: "$p$root", read: [ "*" ], write: [ "*" ] },
	guest: { ".type": "login", username: "guest", password: "$p$guest", read: [ "luci-base" ] },
	luci_sso_admin: { ".type": "login", username: "sso:admin", read: [ "*" ], write: [ "*" ] },
	older: { ".type": "saved_login", username: "older", password: "$p$older" }
};

describe('local_login: allowed', () => {
	const FALLBACK = { password_login: "fallback" };
	const ALWAYS = { password_login: "always" };

	it('always allows local login when SSO is off or misconfigured (null config)', () => {
		assert.match(true, local_login.allowed(null, true));
		assert.match(true, local_login.allowed(null, false));
	});

	it('allows local login with the always policy, whether or not the IdP answers', () => {
		assert.match(true, local_login.allowed(ALWAYS, true));
		assert.match(true, local_login.allowed(ALWAYS, false));
	});

	it('with fallback, allows local login only when the IdP is unreachable', () => {
		assert.match(false, local_login.allowed(FALLBACK, true));
		assert.match(true, local_login.allowed(FALLBACK, false));
	});
});

describe('local_login: is_local_section', () => {
	it('treats every rpcd login section not named luci_sso_* as a local login', () => {
		for (let n in [ "root", "guest", "admin", "luci_sso" ])
			assert.match(true, local_login.is_local_section(n), n);
		for (let n in [ "luci_sso_admin", "luci_sso_viewer", "luci_sso_" ])
			assert.match(false, local_login.is_local_section(n), n);
		assert.match(false, local_login.is_local_section(null));
		assert.match(false, local_login.is_local_section({}));
	});
});

describe('local_login: sync — suspend', () => {
	it('changes only non-luci_sso_ login sections to saved_login and commits once', () => {
		let r = sync_with(SECTIONS, false);
		let result = r.result, calls = r.calls;
		assert.match({ ok: true, changed: 2 }, result);
		let sets = map(calls.set, (c) => [ c[0], c[1], c[2] ]);
		assert.match([
			[ "rpcd", "root", "saved_login" ],
			[ "rpcd", "guest", "saved_login" ]
		], sets);
		assert.match([ [ "rpcd" ] ], map(calls.commit, (c) => [ c[0] ]));
	});

	it('logs the transition once', () => {
		let logs = [];
		sync_with(SECTIONS, false, logs);
		assert.match([[ "info", "Suspended 2 local password login entries; password login is disabled while the identity provider is reachable" ]], logs);
	});

	it('does nothing when there is no local login entry left', () => {
		let r = sync_with({
			luci_sso_admin: { ".type": "login", username: "sso:admin" },
			root: { ".type": "saved_login", username: "root", password: "$p$root" }
		}, false, []);
		let result = r.result, calls = r.calls;
		assert.match({ ok: true, changed: 0 }, result);
		assert.match(0, length(calls.set || []));
		assert.match(0, length(calls.commit || []));
	});
});

describe('local_login: sync — restore', () => {
	it('changes saved_login sections back to login, leaving active logins and luci_sso_* alone', () => {
		let r = sync_with({
			root: { ".type": "saved_login", username: "root", password: "$p$root", read: [ "*" ], write: [ "*" ] },
			luci_sso_admin: { ".type": "login", username: "sso:admin" }
		}, true);
		let result = r.result, calls = r.calls;
		assert.match({ ok: true, changed: 1 }, result);
		assert.match([[ "rpcd", "root", "login" ]], map(calls.set, (c) => [ c[0], c[1], c[2] ]));
		assert.match(1, length(calls.commit));
	});

	it('does nothing when there is nothing to restore', () => {
		let r = sync_with({
			root: { ".type": "login", username: "root", password: "$p$root" }
		}, true);
		let result = r.result, calls = r.calls;
		assert.match({ ok: true, changed: 0 }, result);
		assert.match(0, length(calls.set || []));
		assert.match(0, length(calls.commit || []));
	});
});

describe('local_login: sync — commit failure', () => {
	it('reports an error and no change if the commit fails', () => {
		let result;
		mock.inject('uci', {
			strict: true,
			data: { rpcd: { root: { ".type": "login", username: "root" } } },
			behavior: { commit: () => false }
		}, (uci) => {
			result = local_login.sync(uci.cursor(), false, null);
		});
		assert.match({ ok: false, changed: 0, error: "COMMIT_FAILED" }, result);
	});
});
