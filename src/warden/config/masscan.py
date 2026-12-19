"""Pinned Masscan capture fix: idle pcap reads must not block shutdown."""
import hashlib
from pathlib import Path

SOURCE_URL = 'https://github.com/robertdavidgraham/masscan.git'
SOURCE_TAG = '1.3.2'
SOURCE_COMMIT = '06902c40d1494881c17b7968ef530e1d6bbd320c'
BUILD_VERSION = 'warden-nonblock-v2'
SOURCE_HASHES = {
    'stub-pcap.h': '07aa306d335cd12f5bf3c574571be2fe7a3fe8693d20c3fe49d90149ff24513c',
    'stub-pcap.c': 'e7995ee10bfd9acc0bab26669f8d7d43eb79993c43d322d5fc4752372210c2e2',
    'rawsock.c': 'fe4f5e1f7d8acc6b0d81e9716e768fc9d55f6c1b8662eae1f811f590c9d90677',
    'masscan-version.h': 'bb0ed12d44a01936a9ee389e7e9dec7a41718492343a52e53320b93dce4852b0',
    'main.c': 'e9c94f51b6322e9cb998a1af1df7f60e75ceab216a29e44ae69b0aa55d43ec93',
}


def patch_source(root: Path):
    from ..core import Rejected

    sources = {}
    for name, expected in SOURCE_HASHES.items():
        path = root / 'src' / name
        if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise Rejected('Masscan source differs from the pinned release: ' + name)
        sources[name] = path.read_text()

    def replace(name, before, after):
        if sources[name].count(before) != 1:
            raise Rejected('Masscan source patch anchor differs: ' + name)
        sources[name] = sources[name].replace(before, after, 1)

    replace('stub-pcap.h', 'typedef int         (*PCAP_SETDIRECTION)(pcap_t *, pcap_direction_t);',
            'typedef int         (*PCAP_SETDIRECTION)(pcap_t *, pcap_direction_t);\n'
            'typedef int         (*PCAP_SETNONBLOCK)(pcap_t *, int, char *);')
    replace('stub-pcap.h', '    PCAP_ACTIVATE            activate;',
            '    PCAP_ACTIVATE            activate;\n    PCAP_SETNONBLOCK         setnonblock;')
    replace('stub-pcap.c', 'static const char *null_PCAP_DATALINK_VAL_TO_NAME(int dlt)',
            'static int null_PCAP_SETNONBLOCK(pcap_t *p, int enabled, char *errbuf)\n'
            '{\n#ifdef STATICPCAP\n    return pcap_setnonblock(p, enabled, errbuf);\n#endif\n'
            '    UNUSEDPARM(p); UNUSEDPARM(enabled);\n'
            '    seterr(errbuf, "nonblocking capture unavailable");\n    return -1;\n}\n'
            'static const char *null_PCAP_DATALINK_VAL_TO_NAME(int dlt)')
    replace('stub-pcap.c', '    DOLINK(PCAP_ACTIVATE            , activate);',
            '    DOLINK(PCAP_ACTIVATE            , activate);\n'
            '    DOLINK(PCAP_SETNONBLOCK         , setnonblock);')
    replace('rawsock.c', '        LOG(1, "[+] if(%s): successfully opened\\n", adapter_name);',
            '        if (PCAP.setnonblock(adapter->pcap, 1, errbuf) != 0) {\n'
            '            LOG(0, "FAIL: nonblocking capture: %s\\n", errbuf);\n'
            '            goto pcap_error;\n        }\n'
            '        LOG(1, "[+] if(%s): successfully opened\\n", adapter_name);')
    replace('rawsock.c', '        if (*packet == NULL) {\n            if (is_pcap_file) {',
            '        if (*packet == NULL) {\n'
            '            if (!is_pcap_file) pixie_usleep(1000);\n'
            '            if (is_pcap_file) {')
    replace('masscan-version.h', '#define MASSCAN_VERSION "1.3.2"',
            '#define MASSCAN_VERSION "1.3.2-' + BUILD_VERSION + '"')
    replace('main.c',
            '    if (!masscan->is_readscan) {\n'
            '        if (access("/etc/masscan/masscan.conf", 0) == 0) {\n'
            '            masscan_read_config_file(masscan, "/etc/masscan/masscan.conf");\n'
            '        }\n    }',
            '    /* Warden supplies all targets and settings explicitly; no implicit global configuration. */')
    for name, content in sources.items():
        (root / 'src' / name).write_text(content)


def install():
    import os
    import subprocess
    import tempfile

    from .. import bootstrap as engine
    from ..core import Rejected
    from ..environment import managed_bin

    environment = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
    environment.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null', GIT_TERMINAL_PROMPT='0')
    with tempfile.TemporaryDirectory(prefix='warden-masscan-build-', dir=engine._private_root()) as temporary:
        root = Path(temporary) / 'source'
        engine._command(['git', '-c', 'core.hooksPath=/dev/null', '-c', 'protocol.file.allow=never',
                         '-c', 'protocol.ext.allow=never', 'clone', '--depth', '1', '--branch', SOURCE_TAG,
                         '--', SOURCE_URL, str(root)], env=environment, timeout=180)
        result = subprocess.run(['git', '-C', str(root), 'rev-parse', 'HEAD'],
                                env=environment, capture_output=True, text=True, timeout=10, check=False)
        if result.returncode or result.stdout.strip() != SOURCE_COMMIT:
            raise Rejected('Masscan release does not match the pinned commit')
        patch_source(root)
        engine._command(['make', '-C', str(root), '-j2'], timeout=180)
        binary = root / 'bin/masscan'
        check = subprocess.run([str(binary), '--version'], stdin=subprocess.DEVNULL,
                               capture_output=True, text=True, timeout=10, check=False)
        if check.returncode not in {0, 1} or BUILD_VERSION not in check.stdout + check.stderr:
            raise Rejected('Masscan nonblocking build verification failed')
        destination = managed_bin() / 'masscan'
        destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if destination.is_symlink():
            raise Rejected('managed Masscan destination must not be a symlink')
        binary.chmod(0o700)
        os.replace(binary, destination)
