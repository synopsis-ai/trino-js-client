import http from 'node:http';
import type {AddressInfo} from 'node:net';
import {Trino} from '../../src';

const queryId = '20261208_101500_00001_abcde';

describe('iterator return', () => {
  let server: http.Server;
  let cancels: number;
  let releasePoll: () => void;
  let pollReceived: Promise<void>;

  beforeEach(async () => {
    cancels = 0;
    let markPollReceived: () => void = () => {};
    pollReceived = new Promise(resolve => (markPollReceived = resolve));
    const pollReleased = new Promise<void>(
      resolve => (releasePoll = resolve)
    );
    server = http.createServer((req, res) => {
      const baseUrl = `http://${req.headers.host}`;
      res.setHeader('content-type', 'application/json');
      if (req.method === 'POST') {
        res.end(
          JSON.stringify({
            id: queryId,
            nextUri: `${baseUrl}/v1/statement/executing/${queryId}/1`,
            data: [[1]],
          })
        );
        return;
      }
      if (req.method === 'DELETE') {
        cancels += 1;
        res.statusCode = 204;
        res.end();
        return;
      }
      markPollReceived();
      void pollReleased.then(() =>
        res.end(
          JSON.stringify({
            id: queryId,
            nextUri: `${baseUrl}/v1/statement/executing/${queryId}/2`,
            data: [[2]],
          })
        )
      );
    });
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  });

  afterEach(async () => {
    releasePoll();
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  });

  const connect = () => {
    const {port} = server.address() as AddressInfo;
    return Trino.create({server: `http://127.0.0.1:${port}`});
  };

  test('breaking out of a mapped iterator cancels the query', async () => {
    const iter = await connect().query('select 1');
    releasePoll();

    for await (const _ of iter.map(result => result.data)) break;

    expect(cancels).toBe(1);
  });

  test('a poll pending when return() runs does not yield its rows', async () => {
    const iter = await connect().query('select 1');

    const pending = iter.next();
    await pollReceived;
    await iter.return();
    releasePoll();

    await expect(pending).resolves.toEqual({value: undefined, done: true});
    expect((await iter.next()).value.data).toEqual([[1]]);
    expect(cancels).toBe(1);
  });
});
