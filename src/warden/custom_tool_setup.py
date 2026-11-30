"""Interactive setup, parser previews and explicit installer/help commands."""

import asyncio
import base64
import json
import os
import shlex
import signal
from pathlib import Path

import yaml

from .config.inputs import read_text
from .custom_tools import CustomAdapter, directory, validate


def parser_preview(definition, sample):
    from .core import Controller, Job, Scope

    adapter = CustomAdapter(validate(definition))
    controller = Controller(Scope([], enforce=False), True, native_mode=True)
    job = Job('parser-preview', adapter.name, 'https://preview.invalid/', [], adapter=adapter, native_mode=True)
    progress = None
    output = adapter.definition['output']
    if output['format'] == 'json':
        records = adapter.finish(job, sample)
        for record in records:
            controller._candidate(job, json.dumps(record.record), record)
    else:
        for line in sample.splitlines():
            current = adapter.progress(line)
            if current:
                progress = {'current': current.current, 'total': current.total}
            controller._candidate(job, line)
    return {'candidates': controller.candidates[:20], 'total': len(controller.candidates),
            'dropped': controller.dropped, 'progress': progress,
            'format': output['format'], 'execution_performed': False}


async def command_capture(command, timeout=15, cwd=None):
    process = await asyncio.create_subprocess_exec(*command, cwd=cwd,
        stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        start_new_session=True)

    async def read(stream):
        saved = bytearray()
        while chunk := await stream.read(8192):
            saved.extend(chunk[:max(0, 40000 - len(saved))])
        return saved.decode('utf-8', 'replace')

    complete = False
    try:
        _code, stdout, stderr = await asyncio.wait_for(asyncio.gather(
            process.wait(), read(process.stdout), read(process.stderr)), timeout)
        complete = True
        return {'returncode': process.returncode, 'stdout': stdout, 'stderr': stderr}
    finally:
        if not complete:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                await asyncio.wait_for(process.wait(), 3)
            except TimeoutError:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                await process.wait()


async def help_for(definition):
    definition = validate(definition)
    return await command_capture([definition['executable'], *definition['help_args']], cwd=definition.get('cwd'))


async def install(definition):
    definition = validate(definition)
    import fcntl

    root = directory()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = os.open(root / '.install.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    results = []
    # Polling a nonblocking lock keeps cancellation from leaking a worker that
    # later acquires a lock after its caller has gone away.
    try:
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                await asyncio.sleep(.1)
        for command in definition.get('install', []):
            from .custom_tools import arguments

            result = await command_capture(arguments(command), 600, definition.get('cwd'))
            results.append(result)
            if result['returncode']:
                break
    finally:
        os.close(descriptor)
    return {'configured': bool(definition.get('install')), 'results': results,
            'installed': CustomAdapter(definition).report()['installed']}


def wizard(initial=None):
    data = dict(initial or {})

    def ask(label, default=''):
        answer = input(f'{label}' + (f' [{default}]' if default != '' else '') + ': ').strip()
        return answer or default

    print('Warden custom tool setup. No scans run while configuring.')
    print('Arguments may use {target}, {host}, {url}, {input_file}, {output_file}.')
    data['schema'] = 1
    data['name'] = ask('Unique tool name', data.get('name', ''))
    data['executable'] = ask('Executable name/path', data.get('executable', ''))
    data['args'] = ask('Arguments (quote paths with spaces)', shlex.join(data.get('args', ['{target}'])))
    data['input'] = {'kind': ask('Input kind: url, host, path, text', data.get('input', {}).get('kind', 'url')),
                     'mode': ask('Input mode: argument, stdin, file', data.get('input', {}).get('mode', 'argument'))}
    output = data.get('output', {})
    data['output'] = {'format': ask('Output: lines, jsonl, json, regex, csv, raw', output.get('format', 'lines')),
        'kind': ask('Result kind: auto, asset, endpoint, service, finding_candidate', output.get('kind', 'auto')),
        'source': ask('Read output from stdout or file', output.get('source', 'stdout')),
        'field': ask('JSON/CSV field (optional, e.g. results[*].url)', output.get('field', ''))}
    if data['output']['format'] == 'regex':
        data['output']['pattern'] = ask('Output regex with (?P<value>...)', output.get('pattern', ''))
    data['progress'] = ask('Optional progress regex with named current/total captures', data.get('progress', ''))
    options = data.setdefault('options', {})
    while ask('Add an editable native flag control? y/N', 'N').lower() == 'y':
        key = ask('Control name (e.g. threads)')
        kind = ask('Control type: str, int, bool, path, choice', 'str')
        option = {'flag': ask('Native flag (e.g. --threads)'), 'type': kind,
                  'label': ask('Visible label', key.replace('_', ' ').title())}
        if kind == 'choice':
            option['choices'] = [value.strip() for value in ask('Choices, comma separated').split(',')]
        default = ask('Default value (blank means no default)')
        if default:
            option['default'] = int(default) if kind == 'int' else default.lower() in {'true', 'yes', '1'} if kind == 'bool' else default
        options[key] = option
    data['help_args'] = ask('Help arguments', shlex.join(data.get('help_args', ['--help'])))
    installer = ask('Optional install command (no shell expansion)')
    if installer:
        data['install'] = [shlex.split(installer)]
    data['auto_install'] = ask('Install when missing during setup? y/N', 'N').lower() == 'y'
    return validate(data)


def read_definition(path):
    return validate(yaml.safe_load(read_text(path)))


def handle_cli(args):
    from .adapters import registry
    from .custom_tools import save
    from .daemon import request

    command = args.cmd
    if command == 'tool-output':
        async def fetch():
            saved, offset, metadata = bytearray(), 0, None
            while True:
                reply = await request(args.socket, {'cmd': command, 'job': args.job, 'offset': offset})
                if not reply.get('ok'):
                    raise ValueError(reply.get('error', 'report unavailable'))
                metadata = reply['result']
                saved.extend(base64.b64decode(metadata['base64']))
                offset = metadata['next_offset']
                if not metadata['has_more']:
                    return bytes(saved), metadata
        data, metadata = asyncio.run(fetch())
        if args.export:
            with args.export.expanduser().open('xb') as stream:
                stream.write(data)
            print(json.dumps({key: value for key, value in metadata.items() if key != 'base64'}, indent=2))
        else:
            print(data.decode('utf-8', 'replace'))
        return
    if command == 'tool-list':
        print(json.dumps({'directory': str(directory()), 'tools': registry.custom_report(),
                          'problems': registry.CUSTOM_PROBLEMS}, indent=2))
        return
    if command == 'tool-reload':
        print(json.dumps(asyncio.run(request(args.socket, {'cmd': 'tool-reload'})), indent=2))
        return
    adapter = registry.get(getattr(args, 'name', ''))
    from .install import ensure_tools, shipped_tools

    builtin = (adapter is None and getattr(args, 'name', '') in shipped_tools()) or (
        adapter is not None and not hasattr(adapter, 'definition'))
    if command == 'tool-install' and builtin:
        # Built-in tools carry no custom definition; they are repaired from the
        # declared source in install.py, which is what the amass gate points at.

        report = ensure_tools([args.name])
        row = report['tools'].get(args.name, {})
        print(json.dumps({'tool': args.name, 'state': row.get('state'), 'method': row.get('method'),
                          'path': row.get('path'), 'detail': row.get('detail', ''),
                          'installed': args.name in report['installed'],
                          'install_enabled': report['install_enabled'],
                          'notes': report['notes']}, indent=2))
        if row.get('state') not in {'ready', 'installed'}:
            raise SystemExit(1)
        return
    if command == 'tool-add':
        data = read_definition(args.config) if args.config else wizard()
        path = save(data, overwrite=args.replace)
        registry.reload_custom()
        print('Saved custom tool: ' + str(path))
    elif adapter is None:
        raise ValueError('unknown tool; use tool-list')
    elif not hasattr(adapter, 'definition'):
        raise ValueError('not a custom tool; use tool-list or install it with setup')
    elif command == 'tool-edit':
        data = read_definition(args.config) if args.config else wizard(adapter.definition)
        if data['name'] != args.name:
            raise ValueError('editing keeps the tool name; use tool-add for a new name')
        print('Saved custom tool: ' + str(save(data, overwrite=True)))
    elif command == 'tool-remove':
        path = adapter.definition_path
        if path.parent != directory().absolute():
            raise ValueError('remove the shared definition from its owning custom-tools directory')
        path.unlink()
        print('Removed definition; active jobs retain their loaded adapter.')
    elif command == 'tool-export':
        destination = Path(args.path).expanduser()
        with destination.open('x', encoding='utf-8') as stream:
            yaml.safe_dump(adapter.definition, stream, sort_keys=False)
        print(str(destination))
        return
    elif command == 'tool-help':
        print(json.dumps(asyncio.run(help_for(adapter.definition)), indent=2))
        return
    elif command == 'tool-install':
        print(json.dumps(asyncio.run(install(adapter.definition)), indent=2))
        return
    elif command == 'tool-test':
        if args.sample:
            print(json.dumps(parser_preview(adapter.definition, read_text(args.sample, 8_000_000)), indent=2))
        else:
            if not args.target:
                raise ValueError('supply a target/input, or --sample FILE for a parser-only test')
            async def smoke():
                result = await request(args.socket, {'cmd': 'run', 'tool': args.name,
                    'target': args.target, 'options': {'native_args': args.native_args or '', 'timeout': 60}})
                if not result.get('ok'):
                    return result
                identity = result['result']['id']
                while True:
                    job = await request(args.socket, {'cmd': 'why', 'job': identity})
                    if not job.get('ok') or job['result']['state'] not in {'queued', 'running'}:
                        return job
                    await asyncio.sleep(.1)
            result = asyncio.run(smoke())
            print(json.dumps(result, indent=2))
            if not result.get('ok') or result['result'].get('state') != 'succeeded':
                raise SystemExit(1)
        return
    # Definitions are saved even if this socket is offline. New daemons read them
    # automatically; a running updated daemon can reload without losing jobs.
    try:
        result = asyncio.run(request(args.socket, {'cmd': 'tool-reload'}))
        print(json.dumps(result, indent=2))
    except (OSError, ConnectionError):
        print('Definition saved. Start the daemon or run tool-reload when it is available.')
