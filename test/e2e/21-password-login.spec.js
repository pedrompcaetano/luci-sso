'use strict';
const { test, expect } = require('@playwright/test');
const { loginAsRoot, ubus, loginViaSSO } = require('./helpers');

// password_login=fallback: local password login is suspended while the IdP
// answers discovery and restored while it is unreachable.
//
// The settings are changed through the logged-in root session on `page`; the
// login page is exercised in a fresh browser context so it has no session
// cookie. The finally block restores the config and asks ?action=password_login
// to put the local rpcd login entries back.

async function setOption(page, option, value) {
    let r = await ubus(page, 'uci', 'set', { config: 'luci-sso', section: 'default', values: { [option]: value } });
    expect(r.status).toBe(0);
}

async function deleteOption(page, option) {
    let r = await ubus(page, 'uci', 'delete', { config: 'luci-sso', section: 'default', option });
    expect(r.status).toBe(0);
}

async function apply(page) {
    let r = await ubus(page, 'uci', 'apply', { rollback: false });
    expect([0, 5]).toContain(r.status);
}

async function getOption(page, option) {
    let r = await ubus(page, 'uci', 'get', { config: 'luci-sso', section: 'default', option });
    return r.data && r.data.value;
}

test.describe('Password login policy', () => {
    test('fallback suspends local login while the IdP answers, and restores it when unreachable', async ({ page, browser }) => {
        await loginAsRoot(page);
        const issuer = await getOption(page, 'issuer_url');
        const oldPolicy = await getOption(page, 'password_login');
        const baseURL = new URL(page.url()).origin;
        let anonContext;

        try {
            await setOption(page, 'password_login', 'fallback');
            await apply(page);

            await test.step('While the IdP is reachable the login page shows SSO only and rpcd refuses the password login', async () => {
                anonContext = await browser.newContext({ baseURL });
                const anon = await anonContext.newPage();
                await anon.goto('/');
                await expect(anon.locator('#luci-sso-login-btn')).toBeVisible();
                await expect(anon.locator('input[name="luci_username"]')).not.toBeVisible();
                await expect(anon.locator('input[name="luci_password"]')).not.toBeVisible();

                const reply = await anon.evaluate(async () => {
                    const r = await fetch('/ubus/', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            jsonrpc: '2.0', id: 1, method: 'call',
                            params: ['00000000000000000000000000000000', 'session', 'login',
                                { username: 'root', password: 'admin' }]
                        })
                    });
                    return await r.json();
                });
                expect(reply.result ? reply.result[0] : -1).not.toBe(0);

                await loginViaSSO(anon);
                await anonContext.close();
                anonContext = null;
            });

            await test.step('When the IdP is unreachable the password form and login work again', async () => {
                await setOption(page, 'issuer_url', 'https://127.0.0.1:1');
                await apply(page);

                anonContext = await browser.newContext({ baseURL });
                const anon = await anonContext.newPage();
                await anon.goto('/');
                await expect(anon.locator('#luci-sso-login-btn')).toBeVisible();
                await expect(anon.locator('input[name="luci_username"]')).toBeVisible();
                await anon.fill('input[name="luci_username"]', 'root');
                await anon.fill('input[name="luci_password"]', 'admin');
                await anon.click('button.cbi-button-positive');
                await anon.waitForURL(/\/cgi-bin\/luci/);
                await expect(anon.locator('a[href*="/logout"]')).toBeVisible();
                await anonContext.close();
                anonContext = null;
            });
        } finally {
            if (anonContext) await anonContext.close();
            await setOption(page, 'issuer_url', issuer);
            if (oldPolicy == null)
                await deleteOption(page, 'password_login');
            else
                await setOption(page, 'password_login', oldPolicy);
            await apply(page);
            // Run the policy sync so the local rpcd login entries are restored
            // whatever state the failed test left them in.
            await page.evaluate(async () => {
                await fetch('/cgi-bin/luci-sso?action=password_login', { credentials: 'same-origin' });
            });
        }
    });
});
