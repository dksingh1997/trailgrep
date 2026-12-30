"""Run one step of the isolated three-VM exercise. See three-vm-validation.md."""

from __future__ import annotations

import argparse
import concurrent.futures
import ipaddress
import json
import os
import re
import subprocess
import time
from pathlib import Path

ROLES = ("reader", "writer1", "writer2")
CLIENTS = ("client1", "client2")
KILL = """
import os, signal
from pathlib import Path
children = Path('/proc/1/task/1/children').read_text().split()
targets = [int(i) for i in children
           if b'/opt/trailgrep/bin/trailgrep' in Path('/proc', i, 'cmdline').read_bytes().split(b'\\0')[:2]]
if len(targets) != 1:
    raise SystemExit('Could not validate the application child')
os.kill(targets[0], signal.SIGKILL)
print(targets[0], flush=True)
"""


def docker(*args, capture=False):
    command = ['docker', *map(str, args)]
    if capture:
        return subprocess.check_output(command, text=True).strip()
    subprocess.run(command, check=True)


def private(address):
    ip = ipaddress.IPv4Address(address)
    return any(ip in ipaddress.ip_network(space)
               for space in ('10.0.0.0/8', '192.168.0.0/16', '172.16.0.0/12'))


def require(ok, message):
    if not ok:
        raise ValueError(message)


class Lab:
    def __init__(self, root, *, scale=False):
        self.root = root.resolve()
        conf = json.loads((root / 'lab.json').read_text())
        run, self.vm = conf['run'], conf['vm']
        require(re.fullmatch('tg-[a-z0-9-]{6,40}', run), 'Use a unique tg- run name')
        require(self.vm in ('a', 'b', 'c'), 'Use vm a, b or c')
        hosts = conf['hosts']
        require(set(hosts) == set('abc') and len(set(hosts.values())) == 3
                and all(map(private, hosts.values())), 'Use three different private IPv4 addresses')
        self.ip = hosts[self.vm]
        self.nodes = ','.join('https://%s:8291' % hosts[i] for i in 'abc')
        self.image = conf['image']
        require(re.fullmatch('trailgrep-lab:[a-f0-9]{7,64}', self.image), 'Pin the image tag')
        store = conf['store']
        require(re.fullmatch('(?:s3|gs|az)://[a-z0-9][a-z0-9.-]+', store), 'Use a bucket root')
        self.scale = scale
        self.prefix = run + ('-scale-' if scale else '-') + self.vm
        self.label = 'trailgrep.lab=' + self.prefix
        self.base = store + '/' + run + ('/scale' if scale else '')
        self.index = self.base + '/index'
        self.out = self.root / run
        self.common = [
            '--pull=never', '--no-healthcheck', '--label', self.label,
            '--env-file', self.root / 'storage.env', '-e', 'TRAILGREP_ENGINE=chunk',
            '-e', 'TRAILGREP_ENGINE_URL=' + self.index, '-e', 'TRAILGREP_CHUNK_ROWS=8000',
            '-e', 'TRAILGREP_CHUNK_COMPRESSION=auto', '-e', 'TRAILGREP_CHUNK_NATIVE=require',
            '-e', 'TRAILGREP_CLUSTER_REQUIRE_TLS=1', '-e', 'SSL_CERT_FILE=/trust/roots.crt',
            '-v', str(self.root / 'roots.crt') + ':/trust/roots.crt:ro',
            '-v', str(Path(__file__).resolve().parents[1]) + ':/lab/bench:ro',
            '-w', '/lab', '-e', 'PYTHONPATH=/lab']
        self.ports = [
            '--env-file', self.root / 'metrics.env',
            '-v', str(self.root / 'node.crt') + ':/trust/node.crt:ro',
            '-v', str(self.root / 'node.key') + ':/trust/node.key:ro',
            '-e', 'TRAILGREP_CLUSTER_TLS_CERT=/trust/node.crt',
            '-e', 'TRAILGREP_CLUSTER_TLS_KEY=/trust/node.key']
        self.job = [self.base + '/raw', '--source', 'aws:cloudtrail', '--index', 'flaws',
                    '--all-files', '--partitions', '64', '--json']
        if scale:
            self.job[2] = 'custom:json'
            self.job[4] = 'scale'
        self.writer = ['node', 'ingest', *self.job, '--workers', '1', '--batch-events', '16000',
                       '--lease-seconds', '30']

    def name(self, role):
        return self.prefix + '-' + role

    def owned(self, role):
        label = docker('inspect', '--type', 'container', '-f',
                       '{{index .Config.Labels "trailgrep.lab"}}', self.name(role), capture=True)
        require(label == self.prefix, 'Refusing to act on a container from another run')

    def start(self, role, options, *command):
        docker('run', '-d', '--init', '--restart=unless-stopped', '--name', self.name(role),
               *self.common, *options, self.image, *command)

    def tool(self, *command, source=False):
        require(self.vm == 'a', 'Run this step on A')
        paths = ['-v', str(self.out) + ':/evidence']
        if source:
            paths.extend(['-v', str(self.root / 'raw') + ':/source:ro'])
        docker('run', '--rm', *self.common, *paths, '--entrypoint', 'python', self.image,
               '-m', *command)

    def crash(self):
        require(self.vm in ('b', 'c'), 'Only B and C are crash targets')
        for role in ROLES:
            self.owned(role)

        def state(role):
            fields = docker('inspect', '-f',
                            '{{.Id}} {{.State.Running}} {{.RestartCount}} {{.State.StartedAt}}',
                            self.name(role), capture=True).split()
            require(len(fields) == 4 and fields[2].isdigit(), 'Invalid container state')
            return fields[0], fields[1] == 'true', int(fields[2]), fields[3]

        before = {role: state(role) for role in ROLES}
        require(all(info[1] for info in before.values()), 'A crash target is not running')

        def kill(role):
            try:
                pid = docker('exec', self.name(role), 'python', '-c', KILL, capture=True)
            except subprocess.CalledProcessError as err:
                if err.returncode not in (137, 143):
                    raise
                pid = (err.stdout or '').strip()
            require(pid.isdigit() and int(pid) > 1, 'Missing signal confirmation')
            return int(pid)

        with concurrent.futures.ThreadPoolExecutor(3) as pool:
            pids = dict(zip(ROLES, pool.map(kill, ROLES)))
        deadline = time.monotonic() + 90
        while True:
            after = {role: state(role) for role in ROLES}
            for role, (identity, _, restarts, _) in after.items():
                require(identity == before[role][0] and restarts <= before[role][2] + 1,
                        'Container replaced or restarted more than once')
            if all(running and restarts == before[role][2] + 1 and stamp != before[role][3]
                   for role, (_, running, restarts, stamp) in after.items()):
                print(json.dumps({role: dict(pid=pids[role], before=before[role][2],
                                             after=after[role][2], started=after[role][3])
                                  for role in ROLES}))
                return
            require(time.monotonic() < deadline, 'Automatic restart was not observed')
            time.sleep(0.5)

    def run(self, action):
        if self.scale:
            require(action in ('probe', 'start', 'inspect', 'crash', 'stop-writers',
                               'stop-reader', 'remove', 'status'), 'Invalid scale step')
        signing = ['--env-file', self.root / 'signing.env']
        evidence = ['-v', str(self.out) + ':/evidence']
        if action == 'probe':
            docker('run', '--rm', *self.common, '--entrypoint', 'python', self.image,
                   '-m', 'bench.harness.storage_probe', '--test-prefix', self.base + '/probes')
        elif action == 'prepare':
            self.tool('bench.harness.fleet_drills', 'prepare', '--raw', '/source',
                      '--oracle', '/evidence/oracle', source=True)
        elif action in ('stage', 'verify'):
            self.tool('bench.harness.cloud_data', action, '--raw', '/source', '--oracle',
                      '/evidence/oracle', '--url', self.base + '/raw', source=True)
        elif action == 'start':
            self.start('reader', [*self.ports, *signing, '-p', self.ip + ':8291:8291',
                       '--cpus', '4', '--memory', '6g', '-e', 'TRAILGREP_CHUNK_CACHE_BYTES=2GiB',
                       '-e', 'TRAILGREP_CHUNK_CACHE_DIR=/var/lib/trailgrep/cache'],
                       'node', 'search', '--listen', '0.0.0.0:8291', '--workers', '8')
            for n in (1, 2):
                self.start('writer%d' % n, [*self.ports, '-p', '%s:%d:8292' % (self.ip, 8291 + n),
                           '--cpus', '2', '--memory', '4g',
                           '-e', 'TRAILGREP_NODE_METRICS_LISTEN=0.0.0.0:8292'],
                           *self.writer, '--watch', '--interval', '10')
        elif action == 'clients':
            require(self.vm == 'a', 'Run clients on A')
            require(not any((self.out / (who + '.jsonl')).exists() for who in CLIENTS),
                    'Existing evidence, use a fresh run')
            for n, who in enumerate(CLIENTS, 1):
                self.start(who, [*signing, *evidence, '--cpus', '2', '--memory', '3g',
                           '--entrypoint', 'python'], '-m', 'bench.harness.fleet_drills',
                           'client', '--name', who, '--engine-url', self.index, '--index',
                           'flaws', '--nodes', self.nodes, '--log', '/evidence/' + who + '.jsonl',
                           '--pause', '0.7', '--offset', str(3 * n),
                           '--names', 'RunInstances,DescribeSnapshots')
        elif action == 'crash':
            self.crash()
        elif action == 'inspect':
            for role in ROLES:
                self.owned(role)
                docker('inspect', '-f', '{{.Name}} {{.State.Status}} restarts={{.RestartCount}} '
                       'started={{.State.StartedAt}}', self.name(role))
        elif action in ('stop-writers', 'stop-clients', 'stop-reader', 'remove'):
            if action == 'stop-clients':
                require(self.vm == 'a', 'Run this step on A')
            roles = {'stop-writers': ROLES[1:], 'stop-clients': CLIENTS, 'stop-reader': ('reader',),
                     'remove': ROLES + (CLIENTS if self.vm == 'a' and not self.scale else ())}[action]
            for role in roles:
                self.owned(role)
            for role in roles:
                if action == 'remove':
                    docker('rm', '-v', self.name(role))
                else:
                    docker('stop', '-t', '120', self.name(role))
        elif action == 'status':
            self.tool('trailgrep', 'node', 'status', *self.job)
        elif action == 'replay':
            self.tool('trailgrep', *self.writer)
        elif action == 'deep':
            self.tool('trailgrep', 'engine', 'verify', '--index', 'flaws', '--deep', '--json')
        elif action == 'audit':
            self.tool('bench.harness.fleet_drills', 'audit', '--data', self.index,
                      '--oracle', '/evidence/oracle', '--index', 'flaws')
        elif action == 'compact':
            self.tool('trailgrep', 'engine', 'compact', '--index', 'flaws', '--json')
        else:
            raise ValueError('Unknown action')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('probe', 'prepare', 'stage', 'verify', 'start',
                        'clients', 'crash', 'inspect', 'stop-writers', 'stop-clients',
                        'stop-reader', 'remove', 'status', 'replay', 'deep', 'audit', 'compact'))
    args = parser.parse_args()
    try:
        Lab(Path(os.environ.get('TG_LAB', '/srv/tg-lab'))).run(args.action)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as err:
        parser.exit(1, 'Lab step failed (%s). Check the action, files and container state.\n'
                    % type(err).__name__)
