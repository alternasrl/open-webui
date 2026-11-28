import { describe, expect, it, vi } from 'vitest';
import * as integrity from './pyodide-integrity.js';
import { assertCompatiblePyodideVersion } from './pyodide-integrity.js';

describe('Pyodide download integrity', () => {
	it('allows regenerating ignored static package metadata from a clean Git export', () => {
		expect(() => assertCompatiblePyodideVersion(undefined, '314.0.3')).not.toThrow();
	});

	it('rejects existing static package metadata for a different Pyodide version', () => {
		expect(() => assertCompatiblePyodideVersion({ version: '313.1.0' }, '314.0.3')).toThrow(
			/Static Pyodide pin 313\.1\.0 does not match installed 314\.0\.3/
		);
	});

	it('allows only the approved package and version asset URLs', async () => {
		const fetchImpl = vi.fn(
			async (input) => new Response(String(input).endsWith('.whl') ? 'wheel content' : 'ok')
		);
		const restrictedFetch = integrity.createRestrictedFetch({
			fetchImpl,
			pyodideVersion: '314.0.3',
			allowedPyPIProjects: ['black'],
			allowedWheelFilenames: ['black-26.10.1-py3-none-any.whl'],
			allowedWheelSha256: {
				'black-26.10.1-py3-none-any.whl':
					'a97fd600481e6e7dfeb7aed24120e3e9aba03c5364c6ad77fd40f3bbdf1e42ad'
			}
		});

		await restrictedFetch('https://pypi.org/pypi/black/26.10.1/json');
		await restrictedFetch('https://pypi.org/simple/black/');
		await restrictedFetch(
			'https://files.pythonhosted.org/packages/example/black-26.10.1-py3-none-any.whl'
		);
		await restrictedFetch('https://cdn.jsdelivr.net/pyodide/v314.0.3/full/pyodide-lock.json');

		await expect(restrictedFetch('https://example.com/packages/black.whl')).rejects.toThrow(
			/not allowlisted/
		);
		await expect(restrictedFetch('https://pypi.org/pypi/unlisted/1.0/json')).rejects.toThrow(
			/not allowlisted/
		);
		await expect(
			restrictedFetch('https://pypi.org/pypi/black/26.10.1/json?extra=1')
		).rejects.toThrow(/not allowlisted/);
		await expect(
			restrictedFetch('https://files.pythonhosted.org/packages/example/unlisted.whl')
		).rejects.toThrow(/not allowlisted/);
		await expect(
			restrictedFetch('https://cdn.jsdelivr.net/pyodide/v314.0.4/full/pyodide-lock.json')
		).rejects.toThrow(/not allowlisted/);
	});

	it('rejects redirects instead of following them', async () => {
		const fetchImpl = vi.fn(
			async () => new Response(null, { status: 302, headers: { location: 'https://example.com/' } })
		);
		const restrictedFetch = integrity.createRestrictedFetch({
			fetchImpl,
			pyodideVersion: '314.0.3',
			allowedPyPIProjects: ['black'],
			allowedWheelFilenames: ['black-26.10.1-py3-none-any.whl']
		});

		await expect(restrictedFetch('https://pypi.org/pypi/black/26.10.1/json')).rejects.toThrow(
			/redirect/
		);
		expect(fetchImpl).toHaveBeenCalledWith(
			'https://pypi.org/pypi/black/26.10.1/json',
			expect.objectContaining({ redirect: 'manual' })
		);
	});

	it('rejects a fetch implementation that followed a redirect', async () => {
		const fetchImpl = vi.fn(async () => ({
			status: 200,
			type: 'basic',
			url: 'https://files.pythonhosted.org/packages/redirected.whl'
		}));
		const restrictedFetch = integrity.createRestrictedFetch({
			fetchImpl,
			pyodideVersion: '314.0.3',
			allowedPyPIProjects: ['black'],
			allowedWheelFilenames: ['black-26.10.1-py3-none-any.whl']
		});

		await expect(restrictedFetch('https://pypi.org/pypi/black/26.10.1/json')).rejects.toThrow(
			/redirect/
		);
	});

	it('rejects wheel bytes that do not match the pinned digest', async () => {
		const fetchImpl = vi.fn(async () => new Response('tampered wheel'));
		const restrictedFetch = integrity.createRestrictedFetch({
			fetchImpl,
			pyodideVersion: '314.0.3',
			allowedWheelFilenames: ['black-26.10.1-py3-none-any.whl'],
			allowedWheelSha256: {
				'black-26.10.1-py3-none-any.whl':
					'a97fd600481e6e7dfeb7aed24120e3e9aba03c5364c6ad77fd40f3bbdf1e42ad'
			}
		});

		await expect(
			restrictedFetch(
				'https://files.pythonhosted.org/packages/example/black-26.10.1-py3-none-any.whl'
			)
		).rejects.toThrow(/SHA-256 mismatch/);
	});

	it('verifies artifact bytes against the expected SHA-256', () => {
		const bytes = Buffer.from('wheel content');

		expect(
			integrity.verifySha256(
				bytes,
				'a97fd600481e6e7dfeb7aed24120e3e9aba03c5364c6ad77fd40f3bbdf1e42ad'
			)
		).toBe(true);
		expect(() =>
			integrity.verifySha256(
				bytes,
				'0000000000000000000000000000000000000000000000000000000000000000'
			)
		).toThrow(/SHA-256 mismatch/);
	});
});
