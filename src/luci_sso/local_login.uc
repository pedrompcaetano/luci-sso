"use strict";

/**
 * Local (password) login entries in /etc/config/rpcd and the password_login
 * policy that suspends and restores them.
 *
 * A local password login is any rpcd `login` section whose name does not
 * start with `luci_sso_` (that prefix belongs to the SSO roles). To suspend
 * local logins without discarding the administrator's entries, the section
 * type is changed from `login` to `saved_login`. rpcd only looks at sections
 * whose type is `login` (rpc_login_test_login), so while suspended no
 * password can log in, and every option (username, password hash, read and
 * write lists) stays in place. Restoring changes the type back.
 *
 * `password_login` in /etc/config/luci-sso:
 *   always    local password logins are always allowed (default)
 *   fallback  local password logins are allowed only when the IdP is
 *             unreachable; while it is reachable, they are suspended
 */

export const CONFIG = "rpcd";
export const LOGIN_TYPE = "login";
export const SAVED_TYPE = "saved_login";
export const SECTION_PREFIX = "luci_sso_";
export const POLICY_ALWAYS = "always";
export const POLICY_FALLBACK = "fallback";

/** How long the availability probe may wait for the IdP's discovery document. */
export const PROBE_TIMEOUT_MS = 3000;

/**
 * Whether an rpcd section name is a local login entry (not one of our SSO
 * role entries). Null or non-string names are not local sections.
 */
export function is_local_section(name) {
	return type(name) == "string" && substr(name, 0, length(SECTION_PREFIX)) != SECTION_PREFIX;
};

/**
 * Whether the local password login is allowed for this loaded config and
 * IdP availability. A null config means SSO is disabled or misconfigured:
 * failure to have a working SSO always lets the local login through, so a
 * broken SSO setup cannot lock the administrator out.
 *
 * @param {?object} config - The loaded configuration, or null
 * @param {boolean} idp_reachable - Whether the IdP answered its discovery URL
 * @returns {boolean}
 */
export function allowed(config, idp_reachable) {
	if (!config) return true;
	if (config.password_login != POLICY_FALLBACK) return true;
	return !idp_reachable;
};

/**
 * Suspends or restores every local login entry in /etc/config/rpcd.
 *
 * `cursor` is a UCI cursor on /etc/config (production passes one with a
 * private delta directory). Changes are committed here, and only when
 * something changed: an already-correct configuration is left untouched.
 *
 * @param {object} cursor - UCI cursor
 * @param {boolean} allow - true restores saved logins; false suspends them
 * @param {?function} log - optional (level, message) logger for transitions
 * @returns {object} - { ok, changed, error }
 */
export function sync(cursor, allow, log) {
	let from = allow ? SAVED_TYPE : LOGIN_TYPE;
	let to = allow ? LOGIN_TYPE : SAVED_TYPE;
	let changed = 0;

	cursor.foreach(CONFIG, from, (s) => {
		if (!is_local_section(s[".name"])) return;
		cursor.set(CONFIG, s[".name"], to);
		changed++;
	});

	if (!changed)
		return { ok: true, changed: 0 };

	if (cursor.commit(CONFIG) === false)
		return { ok: false, changed: 0, error: "COMMIT_FAILED" };

	if (log) {
		if (allow)
			log("info", `Restored ${changed} local password login ${changed == 1 ? "entry" : "entries"}; password login is allowed`);
		else
			log("info", `Suspended ${changed} local password login ${changed == 1 ? "entry" : "entries"}; password login is disabled while the identity provider is reachable`);
	}
	return { ok: true, changed };
};
