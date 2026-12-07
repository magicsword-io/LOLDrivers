"""PUB-005: production publisher against local bare Git remotes, harmless text."""
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest

HELPER = Path(__file__).resolve().parents[1] / 'publish-generated.py'
OUTPUT = 'loldrivers.io/data/metrics.json'
MANIFEST = 'detections/.generated-files.json'


class GeneratedPublicationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.env = dict(os.environ, GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_TERMINAL_PROMPT='0', GIT_AUTHOR_NAME='Fixture',
                        GIT_AUTHOR_EMAIL='fixture@example.invalid', GIT_COMMITTER_NAME='Fixture',
                        GIT_COMMITTER_EMAIL='fixture@example.invalid')
        self.remote = self.root / 'remote.git'
        self.run_git(self.root, 'init', '--bare', '--initial-branch=main', str(self.remote))
        self.writer = self.clone('writer')
        for name, content in {MANIFEST: json.dumps({'owner': 'LOLDrivers catalog generator v1', 'files': ['detections/example.txt']}),
                              OUTPUT: 'old\n', 'detections/example.txt': 'old policy\n',
                              'README.md': 'counter 1\n', 'yaml/example.yaml': 'source 1\n'}.items():
            self.write(self.writer, name, content)
        self.commit(self.writer)
        self.run_git(self.writer, 'push', 'origin', 'main')
        self.repo = self.clone('publisher')
        self.source = self.run_git(self.repo, 'rev-parse', 'HEAD').stdout.strip()

    def run_git(self, cwd, *args):
        result = subprocess.run(['git', *args], cwd=cwd, env=self.env,
                                text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def clone(self, name):
        target = self.root / name
        self.run_git(self.root, 'clone', str(self.remote), str(target))
        return target

    def write(self, repo, name, content):
        target = repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)

    def commit(self, repo):
        self.run_git(repo, 'add', '.')
        self.run_git(repo, 'commit', '-m', 'fixture change')

    def advance(self, name, content):
        self.write(self.writer, name, content)
        self.commit(self.writer)
        self.run_git(self.writer, 'push', 'origin', 'main')

    def publish(self, success=True, repo=None, source=None):
        result = subprocess.run([sys.executable, str(HELPER), '--source', source or self.source],
                                cwd=repo or self.repo, env={k: v for k, v in self.env.items()
                                if not k.startswith(('GIT_AUTHOR_', 'GIT_COMMITTER_'))},
                                text=True, capture_output=True)
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        return result

    def remote_text(self, path):
        return self.run_git(self.remote, 'show', 'main:' + path).stdout

    def remote_head(self):
        return self.run_git(self.remote, 'rev-parse', 'main').stdout.strip()

    def test_noop_succeeds_without_commit_or_push(self):
        # Reject every push: a no-op must still succeed.
        self.reject_pushes()
        self.assertIn('nothing to publish', self.publish().stdout)
        self.assertEqual(self.remote_head(), self.source)
        self.assertEqual(self.run_git(self.repo, 'rev-parse', 'HEAD').stdout.strip(), self.source)

    def test_first_publication_stages_only_owned_outputs(self):
        self.write(self.repo, OUTPUT, 'new\n')
        self.write(self.repo, 'unrelated.txt', 'do not publish\n')
        valid = 'loldrivers.io/content/drivers/12345678-abcd-1234-abcd-123456789abc.md'
        invalid = 'loldrivers.io/content/drivers/' + '-' * 36 + '.md'
        self.write(self.repo, valid, 'generated page\n')
        self.write(self.repo, invalid, 'not a UUID page\n')
        self.publish()
        self.assertEqual(self.remote_text(OUTPUT), 'new\n')
        self.assertIn('Generation-Source: ' + self.source,
                      self.run_git(self.remote, 'log', '-1', '--format=%B', 'main').stdout)
        changed = self.run_git(self.remote, 'diff', '--name-only', self.source, 'main').stdout.splitlines()
        self.assertEqual(set(changed), {OUTPUT, valid})

    def test_readme_advance_preserves_counter(self):
        self.write(self.repo, OUTPUT, 'new\n')
        self.advance('README.md', 'counter 2\n')
        self.publish()
        self.assertEqual(self.remote_text('README.md'), 'counter 2\n')
        self.assertEqual(self.remote_text(OUTPUT), 'new\n')

    def test_shallow_file_clone_rebases_readme_advance(self):
        self.advance('README.md', 'counter 2\n')
        shallow = self.root / 'shallow'
        self.run_git(self.root, 'clone', '--depth=1', self.remote.as_uri(), str(shallow))
        self.assertEqual(self.run_git(shallow, 'rev-parse', '--is-shallow-repository').stdout.strip(), 'true')
        source = self.run_git(shallow, 'rev-parse', 'HEAD').stdout.strip()
        self.assertEqual(self.run_git(shallow, 'rev-list', '--count', 'HEAD').stdout.strip(), '1')
        self.write(shallow, OUTPUT, 'fresh shallow output\n')
        self.advance('README.md', 'counter 3\n')
        self.publish(repo=shallow, source=source)
        self.assertEqual(self.remote_text('README.md'), 'counter 3\n')
        self.assertEqual(self.remote_text(OUTPUT), 'fresh shallow output\n')
        self.assertIn('Generation-Source: ' + source,
                      self.run_git(self.remote, 'log', '-1', '--format=%B', 'main').stdout)

    def test_source_advance_skips_stale_then_fresh_snapshot_publishes(self):
        self.write(self.repo, OUTPUT, 'stale\n')
        self.advance('yaml/example.yaml', 'source 2\n')
        advanced = self.remote_head()
        self.assertIn('Obsolete generation', self.publish().stdout)
        self.assertEqual(self.remote_head(), advanced)
        self.assertEqual(self.remote_text(OUTPUT), 'old\n')
        fresh = self.clone('fresh')
        self.write(fresh, OUTPUT, 'fresh\n')
        self.publish(repo=fresh, source=advanced)
        self.assertEqual(self.remote_text(OUTPUT), 'fresh\n')

    def test_competing_output_advance_skips_stale_metrics(self):
        self.write(self.repo, OUTPUT, 'stale\n')
        self.advance(OUTPUT, 'other generator\n')
        advanced = self.remote_head()
        self.assertIn('Obsolete generation', self.publish().stdout)
        self.assertEqual(self.remote_head(), advanced)
        self.assertEqual(self.remote_text(OUTPUT), 'other generator\n')

    def test_unrelated_staged_files_fail_without_commit(self):
        self.write(self.repo, OUTPUT, 'new\n')
        self.write(self.repo, 'README.md', 'unrelated staged\n')
        self.run_git(self.repo, 'add', 'README.md')
        self.assertIn('Unrelated pre-staged', self.publish(success=False).stderr)
        self.assertEqual(self.run_git(self.repo, 'rev-parse', 'HEAD').stdout.strip(), self.source)
        self.assertEqual(self.remote_head(), self.source)

    def reject_pushes(self):
        hook = self.remote / 'hooks/pre-receive'
        hook.write_text('#!/bin/sh\necho fixture rejection >&2\nexit 1\n')
        hook.chmod(0o755)

    def test_fatal_push_rejection_fails(self):
        self.write(self.repo, OUTPUT, 'new\n')
        self.reject_pushes()
        self.assertIn('Non-race push failure', self.publish(success=False).stderr)
        self.assertEqual(self.remote_head(), self.source)

    def test_rejecting_hook_with_source_advance_is_still_fatal(self):
        self.write(self.repo, OUTPUT, 'must not publish\n')
        self.write(self.writer, 'yaml/example.yaml', 'source 2\n')
        self.commit(self.writer)
        hook = self.repo / '.git/hooks/pre-push'
        hook.write_text('#!/bin/sh\nset -eu\n' +
                        'git -C ' + shlex.quote(str(self.writer)) + ' push origin main\n' +
                        'echo fatal-publication-rejection >&2\nexit 1\n')
        hook.chmod(0o755)
        result = self.publish(success=False)
        self.assertIn('Non-race push failure', result.stderr)
        self.assertIn('fatal-publication-rejection', result.stderr)
        self.assertNotIn('Obsolete generation', result.stdout)
        self.assertEqual(self.remote_text('yaml/example.yaml'), 'source 2\n')
        self.assertEqual(self.remote_text(OUTPUT), 'old\n')

    def test_readme_race_during_push_retries_pinned_tip(self):
        self.write(self.repo, OUTPUT, 'new\n')
        hook = self.repo / '.git/hooks/pre-push'
        # Real competing push after helper fetch, before its push reaches the remote.
        hook.write_text('#!/bin/sh\nset -eu\nrm -- "$0"\n' +
                        'git -C ' + shlex.quote(str(self.writer)) + ' push origin main\n')
        hook.chmod(0o755)
        self.write(self.writer, 'README.md', 'counter race\n')
        self.commit(self.writer)
        self.publish()
        self.assertEqual(self.remote_text('README.md'), 'counter race\n')
        self.assertEqual(self.remote_text(OUTPUT), 'new\n')

    def test_repeated_readme_races_stop_after_three_pushes(self):
        self.write(self.repo, OUTPUT, 'new\n')
        hook = self.repo / '.git/hooks/pre-push'
        writer = shlex.quote(str(self.writer))
        hook.write_text('#!/bin/sh\nset -eu\n' +
                        'echo race >> ' + shlex.quote(str(self.writer / 'README.md')) + '\n' +
                        'git -C ' + writer + ' add README.md\n' +
                        'git -C ' + writer + ' -c user.name=Fixture -c user.email=fixture@example.invalid commit -m race\n' +
                        'git -C ' + writer + ' push origin main\n')
        hook.chmod(0o755)
        self.assertIn('bounded publication attempts exhausted', self.publish(success=False).stderr)
        self.assertEqual(self.remote_text('README.md'), 'counter 1\nrace\nrace\nrace\n')
        self.assertEqual(self.remote_text(OUTPUT), 'old\n')


if __name__ == '__main__':
    unittest.main()
