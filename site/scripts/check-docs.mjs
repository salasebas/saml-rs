import assert from 'node:assert/strict';
import { access, readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { stableVersion } from '../src/docs-version.mjs';

const dist = new URL('../dist/', import.meta.url);
const page = (route) => readFile(new URL(`${route}index.html`, dist), 'utf8');

async function excerpt(route) {
	const html = await page(route);
	const code = Array.from(html.matchAll(/<pre\b[^>]*>([\s\S]*?)<\/pre>/g), ([, body]) =>
		body.replace(/<[^>]*>/g, ''),
	);
	return code.join('\n');
}

test('public install and SP guide describe the published API', async () => {
	assert.match(await excerpt('start/install/'), /^cargo add saml-rs$/m);
	assert.match(await excerpt('guides/service-provider-sso/'), /ServiceProvider::new\(/);
	assert.ok((await page('tutorial/run-the-sso-example/')).includes(`/blob/v${stableVersion}/examples/sso.rs`));
});

test('Next describes the API and installation from main', async () => {
	assert.match(await excerpt('next/start/install/'), /^cargo add saml-rs --git .* --branch main$/m);
	assert.match(await excerpt('next/guides/service-provider-sso/'), /session\.session_indexes\(/);
	assert.ok((await page('next/guides/upgrade/')).includes('/tree/main/docs/migrations/0.8.x-to-0.9.0'));
});

test('Next guides show no rustdoc setup lines', async () => {
	const code = await excerpt('next/guides/service-provider-sso/');
	assert.match(code, /ServiceProvider::builder\(/);
	assert.ok(!code.includes('# use '), 'A hidden import is rendered');
	assert.ok(!code.includes('# Ok(()) }'), 'A hidden function end is rendered');
});

test('home and guide links stay in their version', async () => {
	const guide = 'guides/service-provider-sso/';
	const record = 'reference/conformance/identifiers/';
	for (const prefix of ['', 'next/']) {
		const home = await page(prefix);
		const guideHtml = await page(`${prefix}${guide}`);
		const main = guideHtml.match(/<main\b[\s\S]*?<\/main>/)?.[0];
		const actions = home.match(/<div class="actions">([\s\S]*?)<\/div>/)?.[1];
		assert.ok(actions, `Hero action on /${prefix}`);
		assert.equal([...actions.matchAll(/<a\b/g)].length, 1, `Single hero action on /${prefix}`);
		assert.ok(actions.includes(`href="/${prefix}start/install/"`), `Install action on /${prefix}`);
		assert.match(actions, />\s*Get Started\s*<\/a>/);
		assert.ok(home.includes(`href="/${prefix}${guide}"`), `SP guide card on /${prefix}`);
		assert.ok(main?.includes(`href="/${prefix}${record}"`), `Conformance link in /${prefix}${guide}`);
		await page(`${prefix}${record}`);
		await access(new URL(`${prefix}pagefind/pagefind.js`, dist));
	}
});

test('an absolute link to the docs site follows the current version', async () => {
	const acceptance = await page('next/reference/conformance/web-browser-sso-acceptance/');
	const main = acceptance.match(/<main\b[\s\S]*?<\/main>/)?.[0];
	assert.ok(main?.includes('href="/next/explanation/validation-presets/"'));
	await page('next/explanation/validation-presets/');
});

test('the version dropdown is in the guide sidebar or home header and marks the current version', async () => {
	for (const prefix of ['', 'next/']) {
		const guide = await page(`${prefix}guides/service-provider-sso/`);
		const home = await page(prefix);
		const sidebar = guide.match(/<sl-sidebar-pane\b[\s\S]*?<\/sl-sidebar-pane>/)?.[0];
		const header = home.match(/<header\b[\s\S]*?<\/header>/)?.[0];
		for (const [location, html] of [['sidebar', sidebar], ['header', header]]) {
			assert.ok(html, `The ${location} exists for /${prefix}`);
			const trigger = html.match(/<button\b[^>]*popovertarget="docs-versions"[^>]*>([\s\S]*?)<\/button>/)?.[1];
			assert.ok(trigger, `Version picker button is in the ${location} for /${prefix}`);
			assert.equal(trigger.replace(/<[^>]*>/g, '').trim(), prefix ? 'Next' : `v${stableVersion}`);
			const picker = html.match(/<nav\b[^>]*id="docs-versions"[^>]*>[\s\S]*?<\/nav>/)?.[0];
			assert.ok(picker, `Version menu is in the ${location} for /${prefix}`);
			assert.match(picker, /href="\/"[^>]*>\s*<span\b[^>]*>Stable <small\b[^>]*>v[\d.]+<\/small>/);
			assert.match(picker, /href="\/next\/"[^>]*>\s*<span\b[^>]*>Next <small\b[^>]*>Unreleased<\/small>/);
			assert.ok(picker.includes(`href="/${prefix}" aria-current="true"`), `Current version on /${prefix}`);
		}
	}
});

test('Stable links to the published migration guide', async () => {
	const guide = await page('guides/upgrade/');
	assert.ok(guide.includes(`/tree/v${stableVersion}/docs/migrations/0.8.x-to-0.9.0`));
});

test('conformance pages and retired routes stay in their version', async () => {
	for (const prefix of ['', 'next/']) {
		const index = await page(`${prefix}reference/conformance/`);
		const logout = `${prefix}reference/conformance/single-logout/`;
		assert.ok(index.includes(`href="/${logout}#soap-binding"`));
		assert.ok((await page(logout)).includes('id="soap-binding"'));
		const schema = await page(`${prefix}reference/conformance/xml-schema-validation/`);
		assert.ok(schema.includes('<main'));
		for (const [old, route, anchor] of [
			['guides/raw-compatibility', 'guides/upgrade', ''],
			['reference/conformance/xml-signature-processing', 'reference/conformance/xml-security-algorithms', 'reference-and-coverage-processing'],
			['reference/conformance/extended-and-authority-modes', 'reference/conformance/idp-sp-operational-modes', 'extended-idp-and-sp'],
			prefix
				? ['reference/conformance/enhanced-client-proxy', 'reference/conformance/ecp', '']
				: ['reference/conformance/enhanced-client-proxy', 'reference/conformance/idp-sp-operational-modes', 'exchanges-not-implemented'],
		]) {
			const target = `${prefix}${route}/`;
			const redirect = await page(`${prefix}${old}/`);
			assert.ok(redirect.includes(`url=/${target}${anchor ? '#' + anchor : ''}`), old);
			const html = await page(target);
			if (anchor) assert.ok(html.includes(`id="${anchor}"`), anchor);
		}
	}
});
