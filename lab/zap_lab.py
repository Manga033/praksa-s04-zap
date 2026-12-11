#!/usr/bin/env python3
"""Ograniceni Docker ZAP runner sa fiksnim ciljem i obaveznim izvjestajima."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile
import time
import uuid
import sys

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE/'zap'))
from gate import odluka


def check_spec(spec):
    if spec.get('servers') != [{'url': 'http://app:8080'}]:
        raise ValueError('Jedini dozvoljeni server je http://app:8080.')
    if set(spec.get('paths', {})) != {'/api/public', '/api/private'}:
        raise ValueError('Dozvoljene su samo dvije nastavne API putanje.')
    for path, methods in spec['paths'].items():
        if set(methods) != {'get'} or 'servers' in methods['get']:
            raise ValueError('Dozvoljen je samo GET bez override servera.')
    def visit(obj):
        if isinstance(obj, dict):
            for key, value in obj.items():
                if key == '$ref' and not str(value).startswith('#/'):
                    raise ValueError('Vanjske reference nisu dozvoljene.')
                if key in ['callbacks', 'webhooks', 'externalDocs']:
                    raise ValueError('Vanjski pozivi nisu dio specifikacije.')
                if key == 'servers' and obj is not spec:
                    raise ValueError('Override servera nije dozvoljen.')
                visit(value)
        elif isinstance(obj, list):
            for item in obj: visit(item)
    visit(spec)


def read_config():
    image = json.loads((BASE/'zap/image.json').read_text())['image']
    if not re.fullmatch(r'ghcr\.io/zaproxy/zaproxy@sha256:[0-9a-f]{64}', image):
        raise ValueError('Mentor mora unijeti provjeren sluzbeni digest u zap/image.json.')
    check_spec(json.loads((BASE/'zap/openapi.json').read_text()))
    return image


def scan(mode, output, profile=None, scenario='normal', no_auth=False):
    image = read_config()
    if profile is None: profile = json.loads((BASE/'app-config.json').read_text())['profile']
    if profile not in ['prije', 'poslije']: raise ValueError('Nepoznat profil')
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    token = secrets.token_urlsafe(30)
    env = dict(os.environ, LAB04_TOKEN=token, ZAP_AUTH_HEADER_VALUE='Bearer '+token,
               ZAP_AUTH_HEADER='Authorization', ZAP_AUTH_HEADER_SITE='app')
    suffix = uuid.uuid4().hex[:12]
    network, app, scanner = ['praksa04-'+name+'-'+suffix for name in ['net', 'app', 'scan']]
    meta = {'mode': mode, 'profile': profile, 'scenario': scenario, 'image': image,
            'target': 'http://app:8080', 'raw_code': 3, 'reports_valid': False,
            'coverage_ok': False, 'decision': 'OPERATIVNA_GRESKA'}
    started = time.monotonic()

    def redact(text): return text.replace(token, '[REDACTED-LAB-TOKEN]')
    def docker(*args, timeout=30, check=True):
        r = subprocess.run(['docker', *map(str,args)], env=env, text=True, capture_output=True, timeout=timeout)
        if check and r.returncode:
            raise RuntimeError('Docker operacija nije uspjela: '+redact(r.stderr[-1500:]))
        return r

    try:
        docker('image', 'inspect', image)
        docker('network', 'create', '--internal', network)
        docker('run', '-d', '--name', app, '--network', network, '--network-alias', 'app',
               '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
               '--env', 'LAB04_TOKEN', '--mount', 'type=bind,src='+str(BASE)+',dst=/lab,readonly',
               '--entrypoint', 'python3', image, '/lab/web_lab.py', '--bind', '0.0.0.0',
               '--port', '8080', '--profile', profile)
        ready = False
        for _ in range(20):
            r = docker('exec', app, 'python3', '-c',
                       "import urllib.request; assert urllib.request.urlopen('http://127.0.0.1:8080/health',timeout=2).status==200", check=False)
            if r.returncode == 0: ready = True; break
            time.sleep(.5)
        if not ready: raise RuntimeError('Probni servis nije spreman.')
        if scenario == 'unavailable': docker('stop', '-t', '1', app)
        opts = ['run', '-d', '--name', scanner, '--network', network,
                '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges']
        if mode == 'api' and not no_auth:
            opts += ['--env', 'ZAP_AUTH_HEADER_VALUE', '--env', 'ZAP_AUTH_HEADER_SITE', '--env', 'ZAP_AUTH_HEADER']
        docker(*opts, '--entrypoint', 'sleep', image, 'infinity')
        # Radni direktorijum je unutar kontejnera, bez chmod 777 na hostu.
        docker('exec', scanner, 'mkdir', '-p', '/zap/wrk')
        for name in ['rules.conf', 'openapi.json']:
            docker('cp', BASE/'zap'/name, scanner+':/zap/wrk/'+name)
        options = ['-T', '3', '-c', 'rules.conf', '-r', 'report.html', '-J', 'report.json',
                   '-z', '-config autoupdate.checkOnStart=false -config autoupdate.installAddonUpdates=false -config ascan.maxScanDurationInMins=3 -config ascan.threadPerHost=1']
        if mode == 'baseline':
            command = ['zap-baseline.py', '-t', 'http://app:8080/', '-m', '1', '--autooff', *options]
        else:
            command = ['zap-api-scan.py', '-t', '/zap/wrk/openapi.json', '-f', 'openapi', *options]
        meta['command_without_token'] = command
        result = docker('exec', '-w', '/zap/wrk', scanner, *command, timeout=600, check=False)
        meta['raw_code'] = result.returncode
        (output/'scanner.log').write_text(redact(result.stdout+'\n'+result.stderr))
        with tempfile.TemporaryDirectory(prefix='praksa04-report-') as work:
            for name in ['report.html', 'report.json']:
                r = docker('cp', scanner+':/zap/wrk/'+name, str(Path(work)/name), check=False)
                if r.returncode == 0:
                    (output/name).write_text(redact((Path(work)/name).read_text()))
        logs = docker('logs', app, check=False)
        audit = redact(logs.stdout+'\n'+logs.stderr)
        (output/'app-audit.jsonl').write_text(audit)
        events = []
        for line in audit.splitlines():
            try: events.append(json.loads(line))
            except ValueError: pass
        private_ok = any(e.get('path') == '/api/private' and e.get('status') == 200 and e.get('authorized') for e in events)
        public_ok = any(e.get('path') in ['/', '/api/public'] and e.get('status') == 200 for e in events)
        meta['private_endpoint_200'] = private_ok
        meta['coverage_ok'] = bool(private_ok and public_ok) if mode == 'api' else bool(public_ok)
        try:
            report = json.loads((output/'report.json').read_text())
            meta['reports_valid'] = bool(report.get('site')) and (output/'report.html').stat().st_size > 100
        except (OSError, ValueError, AttributeError): pass
    except subprocess.TimeoutExpired as exc:
        parts = [part.decode(errors="replace") if isinstance(part, bytes) else part or "" for part in [exc.stdout, exc.stderr]]
        (output/"scanner.log").write_text(redact("TIMEOUT - nepotpun sken\n"+"\n".join(parts)))
        meta['error'] = 'Isteklo je ogranicenje vremena; sken je nepotpun.'
        meta['raw_code'] = 3
    except (OSError, RuntimeError) as exc:
        meta['error'] = redact(str(exc)); meta['raw_code'] = 3
    finally:
        for resource in [scanner, app]:
            try: docker('rm', '-f', resource, check=False)
            except (OSError, subprocess.TimeoutExpired): pass
        try: docker('network', 'rm', network, check=False)
        except (OSError, subprocess.TimeoutExpired): pass
        meta['duration_seconds'] = round(time.monotonic()-started, 2)
        meta['decision'], exit_code = odluka(meta['raw_code'], meta['reports_valid'], meta['coverage_ok'])
        meta['wrapper_exit_code'] = exit_code
        (output/'meta.json').write_text(json.dumps(meta, indent=2, ensure_ascii=False)+'\n')
    print(meta['decision'] + '; detalji: '+str(output/'meta.json'))
    return exit_code


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode', choices=['baseline', 'api'])
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--profile', choices=['prije', 'poslije'])
    p.add_argument('--scenario', choices=['normal', 'unavailable'], default='normal')
    p.add_argument('--no-auth', action='store_true')
    args = p.parse_args()
    return scan(args.mode, args.output, args.profile, args.scenario, args.no_auth)


if __name__ == '__main__': raise SystemExit(main())
