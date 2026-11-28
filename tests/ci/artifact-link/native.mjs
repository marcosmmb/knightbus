// An opaque byte-stream proxy. TLS and USB/IP remain inside the real executables.
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import net from 'node:net';
import http from 'node:http';
import readline from 'node:readline';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {Mailbox, sleep} from './mailbox.mjs';

const PORTS = Object.freeze({data: 39473, control: 39474});
const HTTP_PORT = 39472;
const FLUSH_MS = 25;
const RUN_TIMEOUT_MS = 600_000;
const MAX_PENDING_BYTES = 512 * 1024;
const MAX_CONNECTIONS = 8;
const MAX_HTTP_BYTES = 64 * 1024;
const REQUIRED = [
  'hosted_windows_signed_controller_ready',
  'fresh_identities_paired_in_both_real_hosts',
  'real_windows_importer_attached_over_knightbus_tls',
  'windows_hid_vid_pid_enumerated',
  'windows_control_input_payload_exact',
  'windows_interrupt_input_payload_exact',
  'windows_control_output_echo_exact',
  'windows_interrupt_output_completed',
  'windows_interrupt_round_trip_payload_exact',
  'windows_hid_device_removed_after_detach',
  'native_windows_importer_budget_zero_after_detach',
];
const role = process.env.LINK_ROLE;
const peer = role === 'mac' ? 'windows' : 'mac';
const root = process.env.PROBE_DIR;
const stop = new AbortController();
const mail = new Mailbox(path.join(root, 'mail'), `native-${process.env.GITHUB_RUN_ATTEMPT}`, stop.signal);
const children = [];
const result = {role, passed: false, assertions: [], transport: 'github-actions-artifacts'};

class Wire {
  constructor() {
    this.sockets = new Map();
    this.seen = new Set();
    this.listeners = [];
    this.pending = [];
    this.pendingBytes = 0;
    this.connections = 0;
    this.failure = null;
  }
  queue(record) {
    this.pending.push(record);
    this.pendingBytes += record.data?.length || 0;
    if (this.pendingBytes >= MAX_PENDING_BYTES) {
      for (const socket of this.sockets.values()) socket.pause();
    }
  }
  track(id, socket) {
    this.seen.add(id);
    this.sockets.set(id, socket);
    socket.setNoDelay(true);
    socket.on('data', bytes => this.queue({kind: 'data', id, data: bytes.toString('base64')}));
    socket.on('end', () => this.queue({kind: 'end', id}));
    socket.on('error', error => {
      console.log(`Local stream ${id}: ${error.code}`);
      this.queue({kind: 'reset', id});
    });
    socket.on('close', () => this.sockets.delete(id));
  }
  async listen() {
    for (const [channel, port] of Object.entries(PORTS)) {
      const server = net.createServer({allowHalfOpen: true}, socket => {
        const id = ++this.connections;
        if (id > MAX_CONNECTIONS) { socket.destroy(); this.failure = new Error('Connection budget exceeded'); return; }
        this.track(id, socket);
        this.queue({kind: 'open', id, channel});
      });
      server.listen(port, '127.0.0.1');
      await once(server, 'listening');
      this.listeners.push(server);
    }
  }
  async sendLoop() {
    let sequence = 0;
    while (!stop.signal.aborted) {
      if (!this.pending.length) { await sleep(FLUSH_MS); continue; }
      const records = this.pending.splice(0);
      this.pendingBytes = 0;
      for (const socket of this.sockets.values()) socket.resume();
      await mail.send(`${role}-wire-${sequence++}`, records);
    }
  }
  async receiveLoop() {
    let sequence = 0;
    while (!stop.signal.aborted) {
      const records = await mail.receive(`${peer}-wire-${sequence++}`);
      for (const record of records) {
        if (!Number.isInteger(record.id) || record.id <= 0 || record.id > MAX_CONNECTIONS) throw new Error('Invalid stream identifier');
        if (record.kind === 'open') {
          if (role !== 'mac' || !Object.hasOwn(PORTS, record.channel) || this.seen.has(record.id)) throw new Error('Invalid stream open');
          this.track(record.id, net.createConnection({host: '127.0.0.1', port: PORTS[record.channel], allowHalfOpen: true}));
          continue;
        }
        if (!this.seen.has(record.id)) throw new Error('Data preceded stream creation');
        const socket = this.sockets.get(record.id);
        if (!socket || socket.destroyed) continue;
        if (record.kind === 'data') socket.write(Buffer.from(record.data, 'base64'));
        else if (record.kind === 'end') socket.end();
        else if (record.kind === 'reset') socket.destroy();
        else throw new Error('Invalid stream record');
      }
    }
  }
  start() {
    this.loops = [this.sendLoop(), this.receiveLoop()].map(loop => loop.catch(error => {
      if (!stop.signal.aborted) { this.failure = error; console.error(error); }
    }));
  }
  async close() {
    for (const server of this.listeners) server.close();
    for (const socket of this.sockets.values()) socket.destroy();
    await Promise.allSettled(this.loops || []);
  }
}

class NativeHost {
  constructor() {
    this.process = spawn('python3', ['tests/ci/native_host_rpc.py'], {stdio: ['pipe', 'pipe', 'pipe']});
    children.push(this.process);
    this.process.stderr.pipe(fs.createWriteStream(path.join(root, 'host-rpc.log')));
    this.reader = readline.createInterface({input: this.process.stdout})[Symbol.asyncIterator]();
    this.closed = false;
  }
  async call(operation, value) {
    this.process.stdin.write(JSON.stringify({operation, value}) + '\n');
    const response = await this.reader.next();
    if (response.done) throw new Error('Native host orchestration exited');
    const message = JSON.parse(response.value);
    if (message.error) throw new Error(message.error);
    return message.value;
  }
  async close() {
    if (this.closed) return [];
    const assertions = await this.call('close');
    this.closed = true;
    this.process.stdin.end();
    return assertions;
  }
}

const wire = new Wire();
let host;
let bootstrap;

async function runWindows() {
  const config = await mail.receive('exporter-config');
  await wire.listen();
  bootstrap = http.createServer(async (request, response) => {
    try {
      let answer;
      if (request.method === 'GET' && request.url === '/config') answer = config;
      else if (request.method === 'POST' && request.url === '/enroll') {
        let body = '';
        for await (const chunk of request) {
          body += chunk;
          if (Buffer.byteLength(body) > MAX_HTTP_BYTES) throw new Error('Enrollment body too large');
        }
        await mail.send('enrollment', JSON.parse(body));
        const ready = await mail.receive('exporter-ready');
        answer = {bus: ready.bus, data: `127.0.0.1:${PORTS.data}`, control: `127.0.0.1:${PORTS.control}`};
      } else { response.writeHead(404).end(); return; }
      response.writeHead(200, {'Content-Type': 'application/json'});
      response.end(JSON.stringify(answer));
    } catch (error) {
      response.writeHead(500).end(String(error));
    }
  });
  bootstrap.listen(HTTP_PORT, '127.0.0.1');
  await once(bootstrap, 'listening');
  const test = spawn('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File',
    path.join(root, 'hosted-windows-test.ps1'), '-HostUrl', `http://127.0.0.1:${HTTP_PORT}`]);
  children.push(test);
  test.stdout.pipe(fs.createWriteStream(path.join(root, 'windows-test.stdout.log')));
  test.stderr.pipe(fs.createWriteStream(path.join(root, 'windows-test.stderr.log')));
  const [exitCode] = await once(test, 'exit');
  const tested = JSON.parse((await fsp.readFile(path.join(root, 'windows-result.json'), 'utf8')).replace(/^\uFEFF/, ''));
  const missing = REQUIRED.filter(assertion => !tested.assertions.includes(assertion));
  tested.passed = tested.passed === true && exitCode === 0 && missing.length === 0;
  if (missing.length) tested.missing = missing;
  await mail.send('windows-result', tested);
  const remote = await mail.receive('mac-result');
  await mail.send('windows-ack', {});
  result.assertions = [...tested.assertions, ...remote.assertions];
  if (!tested.passed || !remote.passed) throw new Error(JSON.stringify({windows: tested, mac: remote}));
}

async function runMac() {
  host = new NativeHost();
  await mail.send('exporter-config', await host.call('start'));
  const enrollment = await mail.receive('enrollment');
  await mail.send('exporter-ready', await host.call('enroll', enrollment));
  const remote = await mail.receive('windows-result');
  const assertions = await host.close();
  const passed = remote.passed === true && REQUIRED.every(assertion => remote.assertions.includes(assertion));
  await mail.send('mac-result', {passed, assertions});
  await mail.receive('windows-ack');
  result.assertions = [...assertions, ...remote.assertions];
  if (!passed) throw new Error(JSON.stringify(remote));
}

let deadline;
try {
  wire.start();
  await Promise.race([
    role === 'mac' ? runMac() : runWindows(),
    new Promise((_, reject) => { deadline = setTimeout(() => reject(new Error('Native relay test deadline exceeded')), RUN_TIMEOUT_MS); }),
  ]);
  if (wire.failure) throw wire.failure;
  result.passed = true;
} catch (error) {
  result.error = String(error);
  process.exitCode = 1;
} finally {
  clearTimeout(deadline);
  stop.abort();
  if (host && !host.closed) {
    try { await host.close(); } catch (error) { result.cleanup_error = String(error); }
  }
  await wire.close();
  if (bootstrap) { bootstrap.closeAllConnections(); bootstrap.close(); }
  for (const child of children) if (child.exitCode === null) child.kill();
  await fsp.writeFile(path.join(root, 'native-result.json'), JSON.stringify(result, null, 2));
  await fsp.writeFile(path.join(root, 'relay-metrics.json'), JSON.stringify({sent: mail.sent, received: mail.received}, null, 2));
  console.log(JSON.stringify(result));
}
