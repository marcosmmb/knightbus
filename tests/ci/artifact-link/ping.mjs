import {DefaultArtifactClient, ArtifactNotFoundError} from '@actions/artifact';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

const POLL_MS = 250;
const PEER_TIMEOUT_MS = 120_000;
const CONTROL_TIMEOUT_MS = 5_000; // Current KnightBus control-frame deadline.
const PROBES = 3;
const NONCE_BYTES = 64;
const RETENTION_DAYS = 1;
const root = path.join(process.env.RUNNER_TEMP, 'artifact-link');
const role = process.env.LINK_ROLE;
const peer = role === 'mac' ? 'windows' : 'mac';
const prefix = `link-${process.env.GITHUB_RUN_ATTEMPT}`;
const [repositoryOwner, repositoryName] = process.env.GITHUB_REPOSITORY.split('/');
const findBy = {token: process.env.GITHUB_TOKEN, repositoryOwner, repositoryName,
  workflowRunId: Number(process.env.GITHUB_RUN_ID)};
const client = new DefaultArtifactClient();
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const digest = value => crypto.createHash('sha256').update(value).digest('hex');

async function send(key, value) {
  const name = `${prefix}-${key}`;
  const directory = path.join(root, 'sent', name);
  await fs.mkdir(directory, {recursive: true});
  const file = path.join(directory, 'value.json');
  await fs.writeFile(file, JSON.stringify(value));
  await client.uploadArtifact(name, [file], directory,
    {retentionDays: RETENTION_DAYS, compressionLevel: 0});
}

async function receive(key) {
  const name = `${prefix}-${key}`;
  const deadline = Date.now() + PEER_TIMEOUT_MS;
  while (Date.now() < deadline) {
    try {
      const {artifact} = await client.getArtifact(name, {findBy});
      const directory = path.join(root, 'received', name);
      const downloaded = await client.downloadArtifact(artifact.id, {findBy, path: directory});
      if (downloaded.digestMismatch) throw new Error('Artifact digest mismatch');
      return JSON.parse(await fs.readFile(path.join(directory, 'value.json'), 'utf8'));
    } catch (error) {
      if (!(error instanceof ArtifactNotFoundError)) throw error;
      await sleep(POLL_MS);
    }
  }
  throw new Error(`Peer did not publish ${key} before deadline`);
}

await fs.mkdir(root, {recursive: true});
const result = {role, round_trips: [], native_usb_tested: false};
try {
  await send(`${role}-ready`, {role});
  await receive(`${peer}-ready`);
  for (let sequence = 0; sequence < PROBES; ++sequence) {
    if (role === 'mac') {
      const nonce = crypto.randomBytes(NONCE_BYTES).toString('hex');
      const started = Date.now();
      await send(`ping-${sequence}`, {sequence, nonce});
      const uploaded = Date.now();
      const answer = await receive(`pong-${sequence}`);
      if (answer.sequence !== sequence || answer.digest !== digest(nonce)) {
        throw new Error('Cross-runner data was not preserved');
      }
      result.round_trips.push({sequence, upload_ms: uploaded - started, total_ms: Date.now() - started});
    } else {
      const request = await receive(`ping-${sequence}`);
      if (request.sequence !== sequence) throw new Error('Request ordering changed');
      await send(`pong-${sequence}`, {sequence, digest: digest(request.nonce)});
    }
  }
  result.bytes_preserved = true;
  if (role === 'mac') {
    result.within_control_deadline = result.round_trips.every(probe => probe.total_ms < CONTROL_TIMEOUT_MS);
    if (!result.within_control_deadline) process.exitCode = 1;
  }
} catch (error) {
  result.error = String(error);
  process.exitCode = 1;
} finally {
  await fs.writeFile(path.join(root, 'result.json'), JSON.stringify(result, null, 2));
  console.log(JSON.stringify(result));
}
