#!/usr/bin/env python3
"""Read-only intelligence-state backup and isolated local PostgreSQL restore drill.
Credentials stay in process memory; neither secrets nor state contents are printed.
Requires psycopg and local PostgreSQL 18 tools. Does not restore into production.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
from urllib.parse import urlsplit, unquote, parse_qs
import psycopg


def run(argv, **kwargs):
    result = subprocess.run(argv, capture_output=True, timeout=120, **kwargs)
    if result.returncode:
        raise RuntimeError('Command failed: ' + Path(argv[0]).name)
    return result.stdout


def fingerprint(connection):
    return connection.execute("SELECT count(*), md5(coalesce(string_agg(tenant_scope || ':' || schema_version::text || ':' || revision::text || ':' || state::text, E'\\n' ORDER BY tenant_scope),'')) FROM public.kotsafe_intelligence_state").fetchone()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ssh-target', required=True)
    parser.add_argument('--identity', required=True)
    parser.add_argument('--config', required=True)
    parser.add_argument('--output-directory', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    out = Path(args.output_directory).expanduser().resolve()
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    binary = Path('/usr/lib/postgresql/18/bin')
    temporary = Path(tempfile.mkdtemp(prefix='kotsafe-restore-'))
    data, socket = temporary / 'data', temporary / 'socket'
    socket.mkdir(mode=0o700)
    started = False
    try:
        raw = run(['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-i', args.identity,
                   args.ssh_target, 'sudo -n cat -- ' + shlex.quote(args.config)])
        config = json.loads(raw)
        dsn = config['service_env']['KOTSAFE_INTELLIGENCE_POSTGRES_DSN']
        parsed = urlsplit(dsn)
        if not parsed.hostname or '-pooler.' in parsed.hostname:
            raise RuntimeError('A configured direct database endpoint is required')
        env = os.environ.copy()
        env.update(PGHOST=parsed.hostname, PGPORT=str(parsed.port or 5432), PGUSER=unquote(parsed.username),
                   PGPASSWORD=unquote(parsed.password), PGDATABASE=parsed.path.lstrip('/'),
                   PGSSLMODE=parse_qs(parsed.query).get('sslmode', ['require'])[0], PGCONNECT_TIMEOUT='10')
        dump = out / 'intelligence-state.dump'
        with psycopg.connect(dsn, connect_timeout=10) as source:
            source.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
            source.execute("SET LOCAL statement_timeout = '60s'")
            snapshot = source.execute('SELECT pg_export_snapshot()').fetchone()[0]
            expected = fingerprint(source)
            run([str(binary / 'pg_dump'), '--format=custom', '--no-owner', '--no-acl',
                 '--table=public.kotsafe_intelligence_state', '--snapshot=' + snapshot, '--file=' + str(dump)], env=env)
        run([str(binary / 'initdb'), '-D', str(data), '--auth-local=trust', '--auth-host=reject'])
        run([str(binary / 'pg_ctl'), '-D', str(data), '-l', str(temporary / 'postgres.log'),
             '-o', "-c listen_addresses='' -c shared_buffers=32MB -k " + str(socket), '-w', 'start'])
        started = True
        localenv = os.environ.copy()
        for key in list(localenv):
            if key.startswith('PG'): del localenv[key]
        localenv.update(PGHOST=str(socket), PGDATABASE='postgres')
        run([str(binary / 'pg_restore'), '--exit-on-error', '--no-owner', '--no-acl', '-d', 'postgres', str(dump)], env=localenv)
        with psycopg.connect(host=str(socket), dbname='postgres') as restored:
            actual = fingerprint(restored)
        if actual != expected: raise RuntimeError('Restored state fingerprint does not match snapshot')
        report = {'verified_at_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                  'scope': 'intelligence state table only; excludes configuration and signing keys',
                  'restored_rows': actual[0], 'snapshot_matches': True,
                  'backup_bytes': dump.stat().st_size, 'backup_sha256': hashlib.sha256(dump.read_bytes()).hexdigest(),
                  'production_modified': False}
        (out / 'verification.json').write_text(json.dumps(report, indent=2) + '\n')
        print(json.dumps(report))
    except Exception as error:
        # Library errors may embed credentials or row contents: never print them.
        print(json.dumps({'verified': False, 'error_type': type(error).__name__}))
        raise SystemExit(1)
    finally:
        if started:
            try: run([str(binary / 'pg_ctl'), '-D', str(data), '-m', 'fast', '-w', 'stop'])
            except Exception: pass
        shutil.rmtree(temporary)

if __name__ == '__main__': main()
