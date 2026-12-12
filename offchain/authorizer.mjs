import { requirePqVouchers, verifyPqPayment } from './pq-voucher.mjs';
import { createServer } from 'node:net';
import { DatabaseSync } from 'node:sqlite';
import { address } from '@solana/kit';
import { checkChannel, exactFields, fetchPaidContext, readVoucher, units, unixNow, verifyVoucher } from './marketplace.mjs';

const MAX_FRAME = 16_384;

export function openVoucherStore(path) {
  const db = new DatabaseSync(path);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = FULL;
    PRAGMA busy_timeout = 5000;
    CREATE TABLE IF NOT EXISTS voucher (
      network TEXT NOT NULL, program TEXT NOT NULL, channel TEXT NOT NULL,
      cumulativeUnits TEXT NOT NULL, signature TEXT NOT NULL,
      PRIMARY KEY (network, program, channel)
    ) STRICT;
  `);
  const read = db.prepare('SELECT cumulativeUnits, signature FROM voucher WHERE network = ? AND program = ? AND channel = ?');
  const write = db.prepare(`
    INSERT INTO voucher VALUES (?, ?, ?, ?, ?)
    ON CONFLICT (network, program, channel)
    DO UPDATE SET cumulativeUnits = excluded.cumulativeUnits, signature = excluded.signature
  `);
  return {
    accept(network, program, channel, voucher, settled, price) {
      db.exec('BEGIN IMMEDIATE');
      try {
        const previous = read.get(network, program, channel);
        const recorded = previous ? units(previous.cumulativeUnits) : 0n;
        const paid = settled > recorded ? settled : recorded;
        if (units(voucher.cumulativeUnits) !== paid + price) {
          db.exec('ROLLBACK');
          return false;
        }
        write.run(network, program, channel, voucher.cumulativeUnits, voucher.signature);
        db.exec('COMMIT');
        return true;
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
    },
    latest(network, program, channel) {
      const value = read.get(network, program, channel);
      return value ? { ...value } : null;
    },
    close: () => db.close(),
  };
}

export async function authorize(program, network, manifest, store, value, required = requirePqVouchers()) {
  if (!exactFields(value, ['network', 'program', 'provider', 'channel', 'voucher']) ||
    value.network !== network || value.program !== program.address || value.provider !== manifest.provider) {
    return false;
  }
  const channel = address(value.channel);
  const { pqPublicKey, pqSalt, pqSignature, ...settlement } = value.voucher;
  const { cumulative, signature } = readVoucher(settlement);
  const [config, record, state] = await fetchPaidContext(program, channel, manifest, network);
  checkChannel(config, record, state, manifest, unixNow());
  if (cumulative > state.deposit || !await verifyVoucher(network, program.address, channel, state, cumulative, signature)) {
    return false;
  }
  verifyPqPayment(network, program.address, channel, state, value.voucher, required);
  return store.accept(network, program.address, channel, settlement, state.settled, units(manifest.priceUnits));
}

function response(authorized) {
  const body = Buffer.from(JSON.stringify({ authorized }));
  const header = Buffer.alloc(4);
  header.writeUInt32BE(body.length);
  return Buffer.concat([header, body]);
}

export function serveAuthorizer(accept) {
  const server = createServer((socket) => {
    let data = Buffer.alloc(0);
    socket.setTimeout(10_000, () => socket.destroy());
    socket.on('error', () => socket.destroy());
    socket.on('data', async (chunk) => {
      if (data.length + chunk.length > MAX_FRAME + 4) return socket.destroy();
      data = Buffer.concat([data, chunk]);
      if (data.length < 4) return;
      const length = data.readUInt32BE();
      if (length === 0 || length > MAX_FRAME || data.length > length + 4) return socket.destroy();
      if (data.length !== length + 4) return;
      socket.pause();
      let authorized = false;
      try {
        authorized = await accept(JSON.parse(data.subarray(4).toString('utf8')));
      } catch {
        // Do not write request material, connection details or upstream errors to logs.
      }
      socket.end(response(authorized));
    });
  });
  server.maxConnections = 64;
  return server;
}
