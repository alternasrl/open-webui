import {
	assertCompatiblePyodideVersion,
	createRestrictedFetch,
	verifySha256
} from './pyodide-integrity.js';
import { loadPyodide } from 'pyodide';
import { setGlobalDispatcher, ProxyAgent } from 'undici';
import { writeFile, readFile, copyFile, readdir, mkdir, rm } from 'fs/promises';

const packages = [
	'micropip',
	'packaging',
	'requests',
	'beautifulsoup4',
	'numpy',
	'pandas',
	'matplotlib',
	'scikit-learn',
	'scipy',
	'regex',
	'sympy',
	'tiktoken',
	'pytz',
	'black',
	'openai',
	'lxml'
];

// Pure-Python packages whose wheels must be downloaded from PyPI and saved into
// static/pyodide/ so that the browser can install them offline via micropip.
// Packages already provided by the Pyodide distribution (click, platformdirs,
// typing_extensions, etc.) do NOT need to be listed here.
// Spell them canonically (dashed): that is the only form pyodide resolves lock entries by.
const pypiPackages = [
	'black',
	'pathspec',
	'mypy-extensions',
	'pytokens',
	'openpyxl',
	'et-xmlfile',
	'seaborn',
	'python-pptx',
	'python-docx',
	'xlsxwriter'
];

const pypiDepends = {
	black: ['click', 'mypy-extensions', 'packaging', 'pathspec', 'platformdirs', 'pytokens'],
	openpyxl: ['et-xmlfile'],
	seaborn: ['matplotlib', 'numpy', 'pandas'],
	'python-pptx': ['lxml', 'pillow', 'xlsxwriter', 'typing-extensions'],
	'python-docx': ['lxml', 'typing-extensions']
};

const normalizePackageName = (name) => name.toLowerCase().replace(/[-_.]+/g, '-');
const pyodidePackageJson = JSON.parse(await readFile('node_modules/pyodide/package.json', 'utf-8'));
const pyodideVersion = pyodidePackageJson.version;
const allowedPyPIProjects = [...packages, ...pypiPackages, ...Object.values(pypiDepends).flat()];
const allowedWheelSha256 = new Map();
for (const lockPath of [
	'node_modules/pyodide/pyodide-lock.json',
	'static/pyodide/pyodide-lock.json'
]) {
	try {
		const lockData = JSON.parse(await readFile(lockPath, 'utf-8'));
		for (const entry of Object.values(lockData.packages ?? {})) {
			if (entry.file_name?.endsWith('.whl') && entry.sha256) {
				const filename = entry.file_name.split('/').pop();
				const existingHash = allowedWheelSha256.get(filename);
				if (existingHash && existingHash !== entry.sha256) {
					throw new Error(`Conflicting pinned SHA-256 for ${filename}`);
				}
				allowedWheelSha256.set(filename, entry.sha256);
			}
		}
	} catch (error) {
		if (error.code !== 'ENOENT') throw error;
	}
}

globalThis.fetch = createRestrictedFetch({
	pyodideVersion,
	allowedPyPIProjects,
	allowedWheelFilenames: [...allowedWheelSha256.keys()],
	allowedWheelSha256
});

/**
 * Loading network proxy configurations from the environment variables.
 * And the proxy config with lowercase name has the highest priority to use.
 */
function initNetworkProxyFromEnv() {
	// we assume all subsequent requests in this script are HTTPS:
	// https://cdn.jsdelivr.net
	// https://pypi.org
	// https://files.pythonhosted.org
	const allProxy = process.env.all_proxy || process.env.ALL_PROXY;
	const httpsProxy = process.env.https_proxy || process.env.HTTPS_PROXY;
	const httpProxy = process.env.http_proxy || process.env.HTTP_PROXY;
	const preferedProxy = httpsProxy || allProxy || httpProxy;
	/**
	 * use only http(s) proxy because socks5 proxy is not supported currently:
	 * @see https://github.com/nodejs/undici/issues/2224
	 */
	if (!preferedProxy || !preferedProxy.startsWith('http')) return;
	let preferedProxyURL;
	try {
		preferedProxyURL = new URL(preferedProxy).toString();
	} catch {
		console.warn('Invalid network proxy URL in environment');
		return;
	}
	const dispatcher = new ProxyAgent({ uri: preferedProxyURL });
	setGlobalDispatcher(dispatcher);
	console.log('Initialized network proxy from environment');
}

async function downloadPackages() {
	console.log('Setting up pyodide + micropip');

	const lockPath = 'static/pyodide/pyodide-lock.json';
	const lockData = JSON.parse(await readFile(lockPath, 'utf-8'));
	const pyodide = await loadPyodide({ packageCacheDir: 'static/pyodide' });
	await pyodide.loadPackage('micropip');

	const micropip = pyodide.pyimport('micropip');
	console.log('Installing pinned Pyodide packages:', packages);
	for (const pkg of packages) {
		const entry = lockData.packages[normalizePackageName(pkg)];
		if (!entry?.version) {
			throw new Error(`Missing pinned Pyodide version for ${pkg}`);
		}
		await micropip.install(`${pkg}==${entry.version}`);
	}

	const frozenLock = JSON.parse(await micropip.freeze());
	const frozenPackages = frozenLock.packages ?? {};
	for (const pkg of packages) {
		const name = normalizePackageName(pkg);
		const pinnedEntry = lockData.packages[name];
		const installedEntry = frozenPackages[name];
		if (!pinnedEntry || !installedEntry || pinnedEntry.version !== installedEntry.version) {
			throw new Error(`Installed Pyodide package does not match the lock entry: ${pkg}`);
		}
	}
	for (const [name, entry] of Object.entries(frozenPackages)) {
		const normalizedName = normalizePackageName(name);
		const pinnedEntry = lockData.packages[normalizedName];
		if (!pinnedEntry || pinnedEntry.version !== entry.version) {
			throw new Error(`Pyodide package pin changed while freezing: ${name}`);
		}
	}

	console.log('Installed packages match the pinned Pyodide lock');
}

async function copyPyodide() {
	console.log('Copying Pyodide files into static directory');
	const destination = 'static/pyodide';
	const lockPath = `${destination}/pyodide-lock.json`;
	let existingLock;
	let existingPackage;
	try {
		existingLock = JSON.parse(await readFile(lockPath, 'utf-8'));
		existingPackage = JSON.parse(await readFile(`${destination}/package.json`, 'utf-8'));
	} catch (error) {
		if (error.code !== 'ENOENT') throw error;
	}

	const sourceLock = JSON.parse(await readFile('node_modules/pyodide/pyodide-lock.json', 'utf-8'));
	const lockData = { ...sourceLock, packages: { ...sourceLock.packages } };
	if (process.env.USE_SLIM !== 'true') {
		assertCompatiblePyodideVersion(existingPackage, pyodideVersion);
		for (const pkg of pypiPackages) {
			const name = normalizePackageName(pkg);
			const entry = existingLock?.packages?.[name];
			if (!entry?.version || !entry?.file_name || !entry?.sha256) {
				throw new Error(`Missing pinned PyPI wheel metadata for ${pkg}`);
			}
			lockData.packages[name] = entry;
		}
	}

	await mkdir(destination, { recursive: true });
	for await (const entry of await readdir('node_modules/pyodide')) {
		if (entry === 'pyodide-lock.json') continue;
		await copyFile(`node_modules/pyodide/${entry}`, `${destination}/${entry}`);
	}
	await writeFile(lockPath, JSON.stringify(lockData, null, 2));
}

async function downloadPyPIWheels() {
	const lockPath = 'static/pyodide/pyodide-lock.json';
	const lockData = JSON.parse(await readFile(lockPath, 'utf-8'));

	for (const pkg of pypiPackages) {
		const name = normalizePackageName(pkg);
		const entry = lockData.packages[name];
		if (!entry?.version || !entry?.file_name || !entry?.sha256) {
			throw new Error(`Missing pinned PyPI wheel metadata for ${pkg}`);
		}

		console.log(`Verifying PyPI metadata for ${pkg}==${entry.version}`);
		const res = await fetch(`https://pypi.org/pypi/${pkg}/${entry.version}/json`);
		if (!res.ok) {
			throw new Error(`Failed to fetch PyPI metadata for ${pkg}: ${res.status}`);
		}
		const meta = await res.json();
		if (meta.info.version !== entry.version) {
			throw new Error(
				`PyPI version mismatch for ${pkg}: expected ${entry.version}, got ${meta.info.version}`
			);
		}

		const wheel = (meta.urls ?? []).find((file) => file.filename === entry.file_name);
		if (!wheel || wheel.digests?.sha256 !== entry.sha256) {
			throw new Error(`PyPI wheel metadata does not match the pinned lock entry for ${pkg}`);
		}

		const dest = `static/pyodide/${entry.file_name}`;
		try {
			const bytes = await readFile(dest);
			verifySha256(bytes, entry.sha256);
			console.log(`  Verified cached wheel: ${entry.file_name}`);
		} catch (error) {
			if (error.code !== 'ENOENT') throw error;
			const wheelRes = await fetch(wheel.url);
			if (!wheelRes.ok) {
				throw new Error(`Failed to download ${entry.file_name}: ${wheelRes.status}`);
			}
			const bytes = Buffer.from(await wheelRes.arrayBuffer());
			verifySha256(bytes, wheel.digests.sha256);
			await writeFile(dest, bytes);
			console.log(`  Downloaded and verified: ${entry.file_name} (${bytes.length} bytes)`);
		}
	}
}

// A package with no bundled wheel is installed from PyPI in the user's browser instead.
async function verifyBundledWheels() {
	const lockPath = 'static/pyodide/pyodide-lock.json';
	const lockData = JSON.parse(await readFile(lockPath, 'utf-8'));
	const missing = [];

	for (const pkg of new Set([...packages, ...pypiPackages, ...Object.values(pypiDepends).flat()])) {
		const entry = lockData.packages[normalizePackageName(pkg)];
		if (!entry?.file_name || !entry?.sha256) {
			missing.push(pkg);
			continue;
		}
		try {
			const bytes = await readFile(`static/pyodide/${entry.file_name}`);
			verifySha256(bytes, entry.sha256);
		} catch (error) {
			if (error.code !== 'ENOENT') throw error;
			missing.push(pkg);
		}
	}

	if (missing.length) {
		throw new Error(`No wheel bundled for: ${missing.join(', ')}`);
	}
	console.log('All listed packages are bundled');
}

initNetworkProxyFromEnv();
if (process.env.USE_SLIM === 'true') {
	// Rebuild generated assets so a previous full build cannot leave bundled wheels behind.
	await rm('static/pyodide', { recursive: true, force: true });
	await copyPyodide();

	const lockPath = 'static/pyodide/pyodide-lock.json';
	const lockData = JSON.parse(await readFile(lockPath, 'utf-8'));
	for (const pkg of Object.values(lockData.packages)) {
		pkg.file_name = new URL(
			pkg.file_name,
			`https://cdn.jsdelivr.net/pyodide/v${pyodideVersion}/full/`
		).href;
	}
	await writeFile(lockPath, JSON.stringify(lockData, null, 2));
} else {
	await copyPyodide();
	await downloadPackages();
	await downloadPyPIWheels();
	await verifyBundledWheels();
}
