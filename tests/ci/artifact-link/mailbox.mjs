import {DefaultArtifactClient, ArtifactNotFoundError} from '@actions/artifact';
import fs from 'node:fs/promises';
import path from 'node:path';

const POLL_MS = 150;
const PEER_TIMEOUT_MS = 300_000; // Allow staggered hosted-runner allocation/builds.
const RETENTION_DAYS = 1;
const MAX_ARTIFACTS = 300; // Below Actions' per-job limit, including reports.
export const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

export class Mailbox {
  constructor(root, prefix, signal) {
    this.root = root;
    this.prefix = prefix;
    this.signal = signal;
    this.client = new DefaultArtifactClient();
    this.sent = [];
    this.received = [];
  }

  async send(key, value) {
    if (this.sent.length >= MAX_ARTIFACTS) throw new Error('Artifact traffic budget exhausted');
    const name = `${this.prefix}-${key}`;
    const directory = path.join(this.root, 'sent', name);
    await fs.mkdir(directory, {recursive: true});
    const file = path.join(directory, 'value.json');
    const data = JSON.stringify(value);
    await fs.writeFile(file, data);
    const started = Date.now();
    await this.client.uploadArtifact(name, [file], directory,
      {retentionDays: RETENTION_DAYS, compressionLevel: 0});
    this.sent.push({name, bytes: Buffer.byteLength(data), milliseconds: Date.now() - started});
  }

  async receive(key) {
    const name = `${this.prefix}-${key}`;
    const deadline = Date.now() + PEER_TIMEOUT_MS;
    while (Date.now() < deadline && !this.signal.aborted) {
      try {
        const {artifact} = await this.client.getArtifact(name);
        const directory = path.join(this.root, 'received', name);
        const downloaded = await this.client.downloadArtifact(artifact.id, {path: directory});
        if (downloaded.digestMismatch) throw new Error('Artifact digest mismatch');
        const data = await fs.readFile(path.join(directory, 'value.json'), 'utf8');
        this.received.push({name, bytes: Buffer.byteLength(data)});
        return JSON.parse(data);
      } catch (error) {
        if (!(error instanceof ArtifactNotFoundError)) throw error;
        await sleep(POLL_MS);
      }
    }
    throw new Error(`Artifact wait ended for ${key}`);
  }
}
