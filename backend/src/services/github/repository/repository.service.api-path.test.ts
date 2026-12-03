/**
 * GitHub API path segments (CodeQL js/request-forgery).
 *
 * `listOrgRepositories` and `getRepository` put caller-supplied names into an
 * api.github.com path and send the user's OAuth token with the request. A name
 * such as `../user` or `x/../../user/keys?` used to reach `fetch` as typed, so
 * the token was sent to whichever API endpoint the name resolved to. These
 * tests drive the real service with `fetch` stubbed and prove an invalid name
 * never reaches it, while a valid one still produces the intended URL.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

vi.mock('../../../db/client.js', () => ({
  db: { execute: vi.fn() },
}));

vi.mock('../../../utils/logger.js', () => ({
  logger: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

vi.mock('../oauth/github-oauth.service.js', () => ({
  getGitHubOAuthService: () => ({ getAccessToken: async () => 'test-access-token' }),
}));

import { GitHubRepositoryService, githubApiPathSegment } from './repository.service.js';

const fetchMock = vi.fn();

beforeEach(() => {
  fetchMock.mockReset();
  fetchMock.mockResolvedValue(new Response('[]', { status: 200 }));
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

const HOSTILE = ['..', '.', '../user', 'x/../../user', 'org?per_page=1', 'org#frag', 'a%2F..', 'org name', ''];

describe('githubApiPathSegment', () => {
  it('accepts GitHub names unchanged', () => {
    for (const name of ['octocat', 'my-org', 'repo.js', 'under_score', 'A1']) {
      expect(githubApiPathSegment(name, 'owner')).toBe(name);
    }
  });

  it('refuses anything that could add, remove or escape a path segment', () => {
    for (const name of HOSTILE) {
      expect(() => githubApiPathSegment(name, 'owner'), name).toThrow(/Invalid GitHub owner name/);
    }
  });
});

describe('GitHubRepositoryService API paths', () => {
  const service = new GitHubRepositoryService();

  it('listOrgRepositories never sends the token for a hostile organization name', async () => {
    for (const org of HOSTILE) {
      await expect(service.listOrgRepositories({ connectionId: 'c', org } as never), org).rejects.toThrow(/Invalid GitHub organization name/);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('listOrgRepositories still requests the organization it was given', async () => {
    await service.listOrgRepositories({ connectionId: 'c', org: 'my-org' } as never);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(String(fetchMock.mock.calls[0][0])).toMatch(/^https:\/\/api\.github\.com\/orgs\/my-org\/repos\?/);
  });

  it('getRepository never sends the token for a hostile owner or repository name', async () => {
    for (const name of HOSTILE) {
      await expect(service.getRepository('c', name, 'repo'), `owner ${name}`).rejects.toThrow(/Invalid GitHub owner name/);
      await expect(service.getRepository('c', 'owner', name), `repo ${name}`).rejects.toThrow(/Invalid GitHub repository name/);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('getRepository still requests owner/repo', async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({
      id: 1, owner: { login: 'octocat' }, name: 'hello.js', full_name: 'octocat/hello.js', default_branch: 'main',
      private: false, html_url: 'h', clone_url: 'c', size: 1,
    }), { status: 200 }));
    await service.getRepository('c', 'octocat', 'hello.js');
    expect(String(fetchMock.mock.calls[0][0])).toBe('https://api.github.com/repos/octocat/hello.js');
  });
});
