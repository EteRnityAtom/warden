"""Offline Subzy fingerprint inputs and the reviewed proxy-only source patch."""

import hashlib
import json
from pathlib import Path

from .inputs import read_text

FINGERPRINT_URL = ('https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/'
                   '5bd4e12837911c8475486f1da922c9b9c706e632/fingerprints.json')
FINGERPRINT_SHA256 = 'a108bf6e6d10d4e4861c4293eef8c224a0fd243ec4f3a39de321de69f284c64f'
BUILD_VERSION = 'warden-proxy-v1'


def default_fingerprints() -> Path:
    from ..environment import data_root

    return data_root() / 'resources/subzy/fingerprints.json'


def validate_fingerprints(content: str) -> list[dict]:
    from ..core import Rejected

    try:
        rows = json.loads(content)
    except (ValueError, RecursionError) as exc:
        raise Rejected('Subzy fingerprints must be valid JSON') from exc
    if not isinstance(rows, list) or not 1 <= len(rows) <= 1000:
        raise Rejected('Subzy requires 1 to 1000 fingerprint records')
    for row in rows:
        if (not isinstance(row, dict) or not isinstance(row.get('service'), str)
                or not 1 <= len(row['service']) <= 256
                or not isinstance(row.get('fingerprint', ''), str)
                or len(row.get('fingerprint', '')) > 4096
                or type(row.get('nxdomain', False)) is not bool):
            raise Rejected('invalid Subzy fingerprint record')
    return rows


def selected_fingerprints(value=None) -> Path:
    from ..core import Rejected

    if value is not None and not isinstance(value, str):
        raise Rejected('fingerprints must be a file path')
    path = Path(value).expanduser() if value is not None else default_fingerprints()
    if not path.is_file() or path.stat().st_size > 2_000_000:
        raise Rejected('Subzy requires a local fingerprint file up to 2 MB; run setup or select --fingerprints')
    return path.resolve()


def stage_fingerprints(selection: str, workspace: str) -> str:
    content = read_text(selection, 2_000_000)
    validate_fingerprints(content)
    destination = Path(workspace) / 'subzy'
    destination.mkdir(mode=0o700, exist_ok=True)
    path = destination / 'fingerprints.json'
    path.write_text(content, encoding='utf-8')
    path.chmod(0o600)
    return hashlib.sha256(content.encode()).hexdigest()


def patch_source(root: Path) -> None:
    """Patch only the pinned transport, online update preflight and exit code."""
    from ..core import Rejected

    config = root / 'runner/config.go'
    content = config.read_text()
    marker = '\ttr := &http.Transport{'
    if content.count(marker) != 1 or content.count('\t"net/http"\n') != 1:
        raise Rejected('pinned Subzy transport differs from the reviewed source')
    content = content.replace('\t"net/http"\n', '\t"net/http"\n\t"fmt"\n\t"net/url"\n\t"os"\n', 1)
    content = content.replace(marker, marker + '''
        Proxy: func(req *http.Request) (*url.URL, error) {
            proxy := os.Getenv("HTTP_PROXY")
            if proxy == "" { return nil, fmt.Errorf("Warden HTTP proxy is required") }
            return url.Parse(proxy)
        },''', 1)
    config.write_text(content)
    run = root / 'cmd/run.go'
    content = run.read_text()
    begin = content.find('\t\tfingerprintsPath, err := runner.GetFingerprintPath()')
    end = content.find('\n\t\tif err := runner.Process(&opts); err != nil {', begin)
    if begin < 0 or end < 0:
        raise Rejected('pinned Subzy preflight differs from the reviewed source')
    content = content[:begin] + '''
        if os.Getenv("HTTP_PROXY") == "" { return fmt.Errorf("Warden HTTP proxy is required") }
        fingerprintsPath, err := runner.GetFingerprintPath()
        if err != nil { return err }
        if _, err := os.Stat(fingerprintsPath); err != nil {
            return fmt.Errorf("local fingerprints required; online updates are disabled: %w", err)
        }
''' + content[end:]
    content = content.replace('\t"errors"\n', '').replace('\t"io/fs"\n', '')
    run.write_text(content)
    command = root / 'cmd/root.go'
    content = command.read_text()
    if content.count('\trootCmd.Execute()') != 1:
        raise Rejected('pinned Subzy entrypoint differs from the reviewed source')
    content = content.replace('import "github.com/spf13/cobra"',
                              'import ("github.com/spf13/cobra"; "os")', 1)
    content = content.replace('\trootCmd.Execute()',
                              f'\trootCmd.Version = "{BUILD_VERSION}"\n'
                              '\tif err := rootCmd.Execute(); err != nil { os.Exit(1) }', 1)
    command.write_text(content)
