"""LFS-CACHE-001..004: real Bash/Git LFS, harmless bytes and local remotes only."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import zipfile

import yaml

ROOT = Path(__file__).resolve().parents[2]
ACTION = yaml.safe_load((ROOT / '.github/actions/git-lfs/action.yml').read_text())
RELEASE = yaml.safe_load((ROOT / '.github/workflows/release.yml').read_text())
SAMPLES = {'one.bin': b'Harmless fixture one\n', 'two.bin': b'Harmless fixture two\n'}


class LfsActionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.env = dict(os.environ, GIT_CONFIG_NOSYSTEM='1',
                        GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT='0',
                        GIT_LFS_SKIP_SMUDGE='1')
        self.origin = self.root / 'origin.git'
        self.run_cmd(self.root, 'git', 'init', '--bare', str(self.origin))
        producer = self.root / 'producer'
        self.run_cmd(self.root, 'git', 'init', str(producer))
        self.run_cmd(producer, 'git', 'lfs', 'install', '--local')
        (producer / '.gitattributes').write_text('drivers/*.bin filter=lfs diff=lfs merge=lfs -text\n')
        (producer / 'drivers').mkdir()
        (producer / 'yaml').mkdir()
        (producer / 'yaml/example.yaml').write_text('Id: harmless-fixture\n')
        for name, data in SAMPLES.items():
            (producer / 'drivers' / name).write_bytes(data)
        self.run_cmd(producer, 'git', 'add', '.')
        self.run_cmd(producer, 'git', '-c', 'user.name=Fixture', '-c',
                     'user.email=fixture@example.invalid', 'commit', '-m', 'fixture')
        self.run_cmd(producer, 'git', 'remote', 'add', 'origin', str(self.origin))
        self.run_cmd(producer, 'git', 'tag', 'v0.0.1')
        self.run_cmd(producer, 'git', 'push', 'origin', 'HEAD:main', 'refs/tags/v0.0.1')

    def run_cmd(self, cwd, *args, check=True, env=None):
        result = subprocess.run(args, cwd=cwd, env=env or self.env,
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if check and result.returncode:
            self.fail(f'{args}: {result.stdout}')
        return result

    def clone(self, name):
        target = self.root / name
        self.run_cmd(self.root, 'git', 'clone', '--branch', 'v0.0.1', str(self.origin), str(target))
        for filename in SAMPLES:
            self.assertTrue((target / 'drivers' / filename).read_bytes().startswith(b'version https://git-lfs'))
        return target

    def shell_step(self, repo, name, fetch='all', include='', check=True):
        step = next(step for step in ACTION['runs']['steps'] if step.get('name') == name)
        env = dict(self.env, LFS_FETCH=fetch, LFS_INCLUDE=include,
                   GITHUB_OUTPUT=str(repo / 'output'), GITHUB_STEP_SUMMARY=str(repo / 'summary'))
        return self.run_cmd(repo, 'bash', '--noprofile', '--norc', '-e', '-o', 'pipefail',
                            '-c', step['run'], env=env, check=check)

    def hydrate(self, repo, **kwargs):
        return self.shell_step(repo, 'Fetch Git LFS objects', **kwargs)

    def assert_bytes(self, repo):
        for name, data in SAMPLES.items():
            self.assertEqual((repo / 'drivers' / name).read_bytes(), data)
        self.run_cmd(repo, 'git', 'diff', '--exit-code')

    def test_cold_fetch_and_warm_restore_without_remote_objects(self):
        """LFS-CACHE-001: cold local transfer; warm restored objects need no remote."""
        cold = self.clone('cold')
        self.shell_step(cold, 'Fingerprint Git LFS inventory')
        cold_key = (cold / 'output').read_text()
        self.hydrate(cold)
        self.assert_bytes(cold)
        warm = self.clone('warm')
        self.shell_step(warm, 'Fingerprint Git LFS inventory')
        self.assertEqual((warm / 'output').read_text(), cold_key)
        shutil.copytree(cold / '.git/lfs/objects', warm / '.git/lfs/objects', dirs_exist_ok=True)
        shutil.rmtree(self.origin / 'lfs/objects')
        self.hydrate(warm)
        self.assert_bytes(warm)

    def test_partial_cache_then_full_fetch(self):
        """LFS-CACHE-002: partial restore must still fetch missing objects."""
        partial = self.clone('partial')
        self.hydrate(partial, fetch='include', include='drivers/one.bin')
        self.assertEqual((partial / 'drivers/one.bin').read_bytes(), SAMPLES['one.bin'])
        self.assertTrue((partial / 'drivers/two.bin').read_bytes().startswith(b'version https://git-lfs'))
        full = self.clone('full')
        shutil.copytree(partial / '.git/lfs/objects', full / '.git/lfs/objects', dirs_exist_ok=True)
        self.hydrate(full)
        self.assert_bytes(full)

    def test_corrupt_restored_object_fails_closed(self):
        """LFS-CACHE-003: same-size tampering cannot pass release hydration."""
        cold = self.clone('cold')
        self.hydrate(cold)
        warm = self.clone('warm')
        shutil.copytree(cold / '.git/lfs/objects', warm / '.git/lfs/objects', dirs_exist_ok=True)
        oid = hashlib.sha256(SAMPLES['one.bin']).hexdigest()
        (warm / '.git/lfs/objects' / oid[:2] / oid[2:4] / oid).write_bytes(b'X' * len(SAMPLES['one.bin']))
        self.assertNotEqual(self.hydrate(warm, check=False).returncode, 0)

    def test_unavailable_object_fails_closed(self):
        """LFS-CACHE-003: unavailable remote bytes cannot become a successful fetch."""
        repo = self.clone('missing')
        shutil.rmtree(self.origin / 'lfs/objects')
        self.assertNotEqual(self.hydrate(repo, check=False).returncode, 0)

    def test_include_and_full_keys_are_distinct(self):
        """LFS-CACHE-002: partial stores cannot occupy the full inventory key."""
        repo = self.clone('keys')
        keys = []
        for mode, include in [('all', ''), ('include', 'drivers/one.bin'), ('include', 'drivers/two.bin')]:
            (repo / 'output').write_text('')
            self.shell_step(repo, 'Fingerprint Git LFS inventory', mode, include)
            values = dict(line.split('=', 1) for line in (repo / 'output').read_text().splitlines())
            keys.append(values['primary'])
        self.assertEqual(len(set(keys)), 3)

    def test_tag_archive_contains_exact_fixture_bytes(self):
        """LFS-CACHE-004: execute actual release shell on a detached tag."""
        repo = self.clone('release')
        self.assertNotEqual(self.run_cmd(repo, 'git', 'symbolic-ref', '-q', 'HEAD', check=False).returncode, 0)
        self.hydrate(repo)
        steps = RELEASE['jobs']['create_release']['steps']
        build = next(s for s in steps if s.get('name') == 'Build drivers.zip')
        self.run_cmd(repo, 'bash', '--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', build['run'])
        with zipfile.ZipFile(repo / 'build/drivers.zip') as archive:
            for name, data in SAMPLES.items():
                members = [p for p in archive.namelist() if p.startswith('drivers/') and p.endswith('/' + name)]
                self.assertEqual(len(members), 1)
                self.assertEqual(archive.read(members[0]), data)
            metadata = [p for p in archive.namelist() if p.startswith('metadata/') and p.endswith('/example.yaml')]
            self.assertEqual(len(metadata), 1)
            self.assertEqual(archive.read(metadata[0]), b'Id: harmless-fixture\n')
        self.assertEqual(RELEASE['permissions'], {'contents': 'read'})
        self.assertEqual(next(s for s in steps if s.get('uses') == './.github/actions/git-lfs')['with']['fetch'], 'all')


if __name__ == '__main__':
    unittest.main()
