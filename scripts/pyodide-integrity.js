import { createHash } from 'node:crypto';

const PYPI_HOST = 'pypi.org';
const FILES_HOST = 'files.pythonhosted.org';
const CDN_HOST = 'cdn.jsdelivr.net';
const normalizeProject = (name) => name.toLowerCase().replace(/[-_.]+/g, '-');

export function assertCompatiblePyodideVersion(existingPackage, installedVersion) {
	if (existingPackage && existingPackage.version !== installedVersion) {
		throw new Error(
			`Static Pyodide pin ${existingPackage.version ?? 'missing'} does not match installed ${installedVersion}`
		);
	}
}

export function createRestrictedFetch({
	fetchImpl = globalThis.fetch,
	pyodideVersion,
	allowedPyPIProjects = [],
	allowedWheelFilenames = [],
	allowedWheelSha256 = {}
}) {
	const cdnPrefix = `/pyodide/v${pyodideVersion}/full/`;
	const pypiProjects = new Set(allowedPyPIProjects.map(normalizeProject));
	const wheelFilenames = new Set(allowedWheelFilenames);
	const wheelHashes =
		allowedWheelSha256 instanceof Map
			? allowedWheelSha256
			: new Map(Object.entries(allowedWheelSha256));

	return async (input, init = {}) => {
		const url = new URL(input instanceof Request ? input.url : input);
		const pypiMatch = url.pathname.match(
			/^\/(?:pypi\/([A-Za-z0-9._-]+)(?:\/[A-Za-z0-9._-]+)?\/json|simple\/([A-Za-z0-9._-]+)\/?)$/
		);
		const isPyPIJson =
			url.hostname === PYPI_HOST &&
			pypiMatch &&
			pypiProjects.has(normalizeProject(pypiMatch[1] ?? pypiMatch[2])) &&
			!url.search &&
			!url.hash;
		const wheelFilename = decodeURIComponent(url.pathname.split('/').pop());
		const isWheel =
			url.hostname === FILES_HOST &&
			url.pathname.startsWith('/packages/') &&
			wheelFilename.endsWith('.whl') &&
			wheelFilenames.has(wheelFilename);
		const isPyodideAsset = url.hostname === CDN_HOST && url.pathname.startsWith(cdnPrefix);
		const allowed =
			url.protocol === 'https:' &&
			!url.username &&
			!url.password &&
			!url.port &&
			!url.search &&
			!url.hash &&
			(isPyPIJson || isWheel || isPyodideAsset);

		if (!allowed) {
			throw new Error(`Pyodide URL is not allowlisted: ${url.origin}${url.pathname}`);
		}

		const response = await fetchImpl(input, { ...init, redirect: 'manual' });
		if (
			(response.status >= 300 && response.status < 400) ||
			response.type === 'opaqueredirect' ||
			(response.url && response.url !== url.href)
		) {
			throw new Error(`Pyodide download redirect rejected: ${url.origin}${url.pathname}`);
		}

		const downloadedWheel = isWheel || (isPyodideAsset && wheelFilename.endsWith('.whl'));
		if (downloadedWheel && response.ok) {
			const expectedSha256 = wheelHashes.get(wheelFilename);
			if (!expectedSha256) {
				throw new Error(`Missing pinned SHA-256 for ${wheelFilename}`);
			}
			verifySha256(Buffer.from(await response.clone().arrayBuffer()), expectedSha256);
		}

		return response;
	};
}

export function verifySha256(bytes, expectedSha256) {
	if (!/^[a-f\d]{64}$/i.test(expectedSha256)) {
		throw new Error('Invalid expected SHA-256 digest');
	}

	const actualSha256 = createHash('sha256').update(bytes).digest('hex');
	if (actualSha256 !== expectedSha256.toLowerCase()) {
		throw new Error(`SHA-256 mismatch: expected ${expectedSha256}, got ${actualSha256}`);
	}

	return true;
}
