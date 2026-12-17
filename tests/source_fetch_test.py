#!/usr/bin/env python3
"""Verify cone-mode sparse paths for directory and individual-file source locks."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('fetch_sources', Path(__file__).resolve().parents[1] / 'tools/fetch-sources.py')
fetch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fetch)


class SourceFetchTest(unittest.TestCase):
    def test_sparse_paths_are_repository_relative(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / 'deps/linux'
            required = directory / 'include/net/example.h'
            required.parent.mkdir(parents=True)
            required.write_text('fixture')
            source = {'commit': 'locked', 'paths': ['/include/', '/net/core/skbuff.c'],
                      'required': ['include/net/example.h']}
            with patch.object(fetch, 'ROOT', root), patch.object(fetch, 'git', side_effect=['locked', '']), \
                    patch.object(fetch.subprocess, 'run') as run:
                fetch.resolve('linux', source, False)
            self.assertEqual(run.call_args.args[0], ['git', '-C', str(directory), 'sparse-checkout', 'add',
                                                     '--skip-checks', 'include', 'net/core/skbuff.c'])

    def test_moved_branch_tip_fetches_pinned_sha(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / 'deps/freebsd'
            source = {
                'url': 'https://example.invalid/freebsd.git',
                'ref': 'releng/15.1',
                'commit': '95719d8a895bf8170851e9844d9b4092b1d2b6fe',
                'paths': ['/sys/sys/'],
                'required': ['sys/sys/types.h'],
            }
            calls = []

            def fake_run(cmd, check=True):
                calls.append(cmd)
                if cmd[:2] == ['git', 'clone']:
                    req = directory / 'sys/sys/types.h'
                    req.parent.mkdir(parents=True)
                    req.write_text('fixture')

            with patch.object(fetch, 'ROOT', root), \
                    patch.object(fetch, 'git', side_effect=['moved_tip_sha', source['commit'], '']), \
                    patch.object(fetch.subprocess, 'run', side_effect=fake_run):
                info = fetch.resolve('freebsd', source, False)
            self.assertEqual(info['revision'], source['commit'])
            self.assertEqual(calls[1], ['git', '-C', str(directory), 'fetch', '--depth', '1', 'origin', source['commit']])
            self.assertEqual(calls[2], ['git', '-C', str(directory), 'checkout', '--detach', source['commit']])


if __name__ == '__main__':
    unittest.main()
