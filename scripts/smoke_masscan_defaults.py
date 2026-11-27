#!/usr/bin/env python3
"""Prove the private backend ignores implicit system targets, without scanning.

A test-only library redirects the system config lookup to a temporary fixture.
Neither /etc nor the operator's real configuration is modified. Both native
processes use --echo and send no probes.
"""
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from warden.environment import configure_path

SHIM = r'''
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static const char *rewrite(const char *path) {
    const char *fixture = getenv("WARDEN_FAKE_MASSCAN_CONF");
    return fixture && strcmp(path, "/etc/masscan/masscan.conf") == 0 ? fixture : path;
}
int access(const char *path, int mode) {
    int (*original)(const char *, int) = dlsym(RTLD_NEXT, "access");
    return original(rewrite(path), mode);
}
FILE *fopen(const char *path, const char *mode) {
    FILE *(*original)(const char *, const char *) = dlsym(RTLD_NEXT, "fopen");
    return original(rewrite(path), mode);
}
FILE *fopen64(const char *path, const char *mode) {
    FILE *(*original)(const char *, const char *) = dlsym(RTLD_NEXT, "fopen64");
    return original(rewrite(path), mode);
}
'''


def main():
    configure_path()
    stock = Path('/usr/bin/masscan')
    private = Path(shutil.which('masscan'))
    assert private.resolve() != stock.resolve(), 'The system binary must remain separate'
    with tempfile.TemporaryDirectory(prefix='warden-masscan-defaults-') as temporary:
        root = Path(temporary)
        source = root / 'redirect.c'
        source.write_text(SHIM)
        library = root / 'redirect.so'
        subprocess.run(['gcc', '-shared', '-fPIC', '-o', str(library), str(source), '-ldl'],
                       capture_output=True, check=True, timeout=30)
        config = root / 'global.conf'
        config.write_text('range = 192.0.2.123\nports = 1\nrate = 99999\n')
        env = {**os.environ, 'LD_PRELOAD': str(library), 'WARDEN_FAKE_MASSCAN_CONF': str(config)}
        flags = ['127.0.0.1', '-p', '443', '--rate', '5', '--echo']
        old = subprocess.run([str(stock), *flags], env=env, capture_output=True, text=True, timeout=10, check=False)
        new = subprocess.run([str(private), *flags], env=env, capture_output=True, text=True, timeout=10, check=False)
        assert old.returncode == new.returncode == 0
        assert '192.0.2.123' in old.stdout, 'Positive control must prove the fake global configuration was loaded'
        assert '192.0.2.123' not in new.stdout
        assert '127.0.0.1' in new.stdout
        result = {'passed': True, 'target_probes_sent': 0, 'system_configuration_modified': False,
                  'stock_merged_foreign_seed': True, 'private_ignored_foreign_seed': True,
                  'private_binary': str(private), 'private_echo': new.stdout}
        Path('reports/masscan-defaults-live.json').write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps(result))


if __name__ == '__main__':
    main()
