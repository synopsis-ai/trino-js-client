import http from 'node:http';
import type {AddressInfo} from 'node:net';
import {Trino} from '../../src';

const queryId = '20261207_152745_54075_ujk67';

describe('pollTimeoutMs', () => {
  let server: http.Server;
  let polls = 0;

  beforeEach(async () => {
    polls = 0;
    server = http.createServer((req, res) => {
      const baseUrl = `http://${req.headers.host}`;
      res.setHeader('content-type', 'application/json');
      if (req.method === 'POST') {
        res.end(
          JSON.stringify({
            id: queryId,
            nextUri: `${baseUrl}/v1/statement/executing/${queryId}/1`,
          })
        );
        return;
      }
      polls += 1;
      // The first poll never gets a reply, like a connection that died without a reset.
      if (polls === 1) return;
      res.end(
        JSON.stringify({
          id: queryId,
          columns: [{name: 'x', type: 'integer'}],
          data: [[7]],
        })
      );
    });
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  });

  afterEach(async () => {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  });

  test('fails a silent poll with ECONNABORTED, and the same poll can be fetched again', async () => {
    const {port} = server.address() as AddressInfo;
    const trino = Trino.create({
      server: `http://127.0.0.1:${port}`,
      pollTimeoutMs: 200,
    });
    const iter = await trino.query('select 7');

    await expect(iter.next()).rejects.toMatchObject({code: 'ECONNABORTED'});
    const retried = await iter.next();

    expect(retried.value.data).toEqual([[7]]);
    expect(polls).toBe(2);
  });
});
