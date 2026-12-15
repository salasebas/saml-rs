export const stableVersion = '0.8.3';
export const nextBase = '/next';

export function docsPath(base, href) {
	return href.startsWith('/') && !href.startsWith('//') ? `${base.replace(/\/$/, '')}${href}` : href;
}
