"""The rvnlight plugin's buyerd client against a stub daemon that replays RvnLight's recorded buyerd fixtures
(rvnlight test/fixtures/buyerd at 90b66dd8: each request with its status and response, events.sse)."""
import json
import os
from collections import defaultdict

from aiohttp import web

from electrum import constants
from electrum.plugins.rvnlight.rvnlight import (BuyerdClient, BuyerdError, TERMINAL_STATES, buyerd_config,
                                                chain_of_wallet, parse_sse, read_token, resolve_receive_address,
                                                toll_line)

from . import ElectrumTestCase

HERE = os.path.join(os.path.dirname(__file__), 'rvnlight_fixtures')
TOKEN = 'fixture-token'
RECV = 'mxRvnLightFixtureReceiveAddr0000'
OFFER = 'a' * 64
SWAP = '1' * 32


def _fixtures():
    out = {}
    for f in sorted(os.listdir(HERE)):
        if f.endswith('.json'):
            with open(os.path.join(HERE, f)) as fh:
                out[f[:-5]] = json.load(fh)
    return out


FIX = _fixtures()
with open(os.path.join(HERE, 'events.sse')) as _f:
    SSE = _f.read()
EVENTS = parse_sse(SSE.splitlines())


def _same(a, b):
    # a request matches a fixture whatever its label
    strip = lambda d: {k: v for k, v in (d or {}).items() if k != 'label'}
    return strip(a) == strip(b)


class StubBuyerd:
    """Answers a request with the fixture of the same method, path and body; 401 without the token,
    403 with an Origin header (as buyerd). GET /v1/swaps/{id} walks through that swap's recorded states."""

    def __init__(self, chain='ravencoin'):
        # chain='evrmore': the same recordings with the other chain's names (the API is the same)
        self.fix, events = FIX, EVENTS
        if chain != 'ravencoin':
            sub = lambda t: t.replace('ravencoin', chain).replace('Ravencoin', chain.capitalize()).replace('"RVN"', '"EVR"')
            self.fix = json.loads(sub(json.dumps(FIX)))
            events = parse_sse(sub(SSE).splitlines())
        self.sse = SSE if chain == 'ravencoin' else sub(SSE)
        self.seen = []
        self.states = defaultdict(list)
        for rec in events:
            self.states[rec['id']].append(rec)

    async def handle(self, request: web.Request):
        body = None
        if request.can_read_body:
            body = await request.json()
        self.seen.append((request.method, request.path_qs, body, dict(request.headers)))
        if 'Origin' in request.headers:
            return web.json_response({'error': 'origin refused'}, status=403)
        if request.headers.get('Authorization') != f'Bearer {TOKEN}':
            f = self.fix['unauthorized']
            return web.json_response(f['response'], status=f['status'])
        if request.path == '/v1/events':
            return web.Response(text=self.sse, content_type='text/event-stream')
        if request.method == 'GET' and request.path.startswith('/v1/swaps/') and request.path[10:] in self.states:
            seq = self.states[request.path[10:]]
            return web.json_response(seq.pop(0) if len(seq) > 1 else seq[0])
        for name, f in self.fix.items():
            r = f['request']
            if name == 'unauthorized':
                continue
            if r['method'] == request.method and r['path'] == request.path_qs and (r['body'] is None or _same(r['body'], body)):
                return web.json_response(f['response'], status=f['status'])
        return web.json_response({'error': f'no fixture for {request.method} {request.path_qs} {body}'}, status=500)


class TestRvnLightClient(ElectrumTestCase):
    TESTNET = True

    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.stub = StubBuyerd()
        app = web.Application()
        app.router.add_route('*', '/{tail:.*}', self.stub.handle)
        self.runner = web.AppRunner(app)
        await self.runner.setup()
        site = web.TCPSite(self.runner, '127.0.0.1', 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        self.url = f'http://127.0.0.1:{port}'
        self.c = BuyerdClient(self.url, TOKEN, timeout=10)

    async def asyncTearDown(self):
        await self.runner.cleanup()
        await super().asyncTearDown()

    async def test_info(self):
        j = await self.c.info()
        self.assertEqual(1, j['api'])
        self.assertEqual(FIX['info']['response'], j)
        method, path, body, headers = self.stub.seen[-1]
        self.assertNotIn('Origin', headers)  # buyerd refuses requests that carry one
        self.assertEqual(f'Bearer {TOKEN}', headers['Authorization'])

    async def test_token_required(self):
        with self.assertRaises(BuyerdError) as e:
            await BuyerdClient(self.url, 'wrong', timeout=10).info()
        self.assertEqual(401, e.exception.status)
        self.assertIn('.cookie', e.exception.message)

    async def test_offers(self):
        self.assertEqual(FIX['offers']['response']['offers'], await self.c.offers('ravencoin', 'regtest'))
        coin = await self.c.offers('ravencoin', 'regtest', '')
        self.assertEqual(FIX['offers-coin']['response']['offers'], coin)
        self.assertTrue(all(o['asset'] is None for o in coin))

    async def test_quote(self):
        q = await self.c.quote('ravencoin', 'regtest', OFFER, 10)
        self.assertEqual(2526, q['total_sats'])
        body = FIX['quote-unknown-offer']['request']['body']
        with self.assertRaises(BuyerdError) as e:
            await self.c.quote(body['chain'], body['network'], body['offer_id'], body['amount'])
        self.assertEqual(404, e.exception.status)

    async def test_create_swap(self):
        rec = await self.c.create_swap('ravencoin', 'regtest', OFFER, 10, RECV, 2526, label='fixture')
        self.assertEqual('invoice', rec['state'])
        self.assertTrue(rec['bolt11'])
        self.assertNotIn('preimage', rec)
        self.assertEqual(FIX['swap-created']['request']['body'], self.stub.seen[-1][2])

    async def test_price_moved(self):
        with self.assertRaises(BuyerdError) as e:
            await self.c.create_swap('ravencoin', 'regtest', OFFER, 10, RECV, 2000)
        self.assertEqual(409, e.exception.status)
        self.assertIn('max_total_sats', e.exception.message)

    async def test_max_total_required(self):
        for bad in (None, 0, 25.5):
            with self.assertRaises(BuyerdError):
                await self.c.create_swap('ravencoin', 'regtest', OFFER, 10, RECV, bad)
        self.assertEqual([], self.stub.seen)  # nothing was sent

    async def test_swaps(self):
        self.assertEqual(FIX['swaps']['response']['swaps'], await self.c.list_swaps())
        self.assertEqual(FIX['swaps-active']['response']['swaps'], await self.c.list_swaps(active=True))
        with self.assertRaises(BuyerdError) as e:
            await self.c.get_swap('9' * 32)
        self.assertEqual(404, e.exception.status)

    async def test_events(self):
        got = []
        async for rec in self.c.events():
            got.append(rec)
        self.assertEqual(EVENTS, got)
        self.assertEqual(['taking', 'invoice', 'funded', 'swept', 'completed'],
                         [r['state'] for r in got if r['id'] == SWAP])
        ends = {r['id']: r['state'] for r in got}
        self.assertTrue(all(s in TERMINAL_STATES for s in ends.values()), ends)
        self.assertEqual({'completed', 'expired', 'failed'}, set(ends.values()))

    async def test_wait_swap(self):
        changes = []
        rec = await self.c.wait_swap(SWAP, poll=0.01, timeout=10, on_change=lambda r: changes.append(r['state']))
        self.assertEqual('completed', rec['state'])
        self.assertTrue(rec.get('sweep_txid'))
        self.assertEqual(['taking', 'invoice', 'funded', 'swept', 'completed'], changes)

    async def test_unreachable(self):
        await self.runner.cleanup()
        with self.assertRaises(BuyerdError) as e:
            await self.c.info()
        self.assertEqual(0, e.exception.status)
        self.runner = web.AppRunner(web.Application())
        await self.runner.setup()


class TestRvnLightWallet(ElectrumTestCase):
    TESTNET = True

    def test_chain_of_wallet(self):
        chain = 'evrmore' if constants.net.__name__.startswith('Evrmore') else 'ravencoin'
        self.assertEqual({'chain': chain, 'network': 'testnet'}, chain_of_wallet())
        nets = {n.NET_NAME: n for n in constants.NETS_LIST}
        for name in ('mainnet', 'testnet', 'regtest', 'devnet'):
            if name in nets:
                self.assertEqual(name, chain_of_wallet(nets[name])['network'])

    def test_toll_line(self):
        q = {'total_sats': 2526, 'toll_sats': 100_000_000, 'toll_price_sats': 250, 'toll_per_unit': '0.1',
             'toll_address': 'mkSCKQDifXuFKYCK65a9JDXBryprHrVqCq'}
        self.assertEqual((None, False), toll_line({'total_sats': 1}, 'RVN'))
        text, blocked = toll_line(dict(q, toll_verified=True), 'RVN')
        self.assertFalse(blocked)
        self.assertIn('Toll: 1 RVN to mkSCKQDifXuFKYCK65a9JDXBryprHrVqCq (0.1 RVN per unit)', text)
        self.assertIn('250 sats', text)
        self.assertNotIn('unverified', text)
        text, blocked = toll_line(dict(q, toll_verified=None), 'RVN')
        self.assertFalse(blocked)
        self.assertIn('not verified by your server', text)
        text, blocked = toll_line(dict(q, toll_verified=False), 'RVN')
        self.assertTrue(blocked)

    async def test_receive_address_resolves_names(self):
        addr = 'mkSCKQDifXuFKYCK65a9JDXBryprHrVqCq'

        class Net:
            async def name_resolve(self, name):
                if name == 'alice@pay':
                    return {'address': addr}
                raise Exception('not found')
        self.assertEqual(addr, await resolve_receive_address(None, addr))
        self.assertEqual(addr, await resolve_receive_address(Net(), 'alice@pay'))
        with self.assertRaises(BuyerdError):
            await resolve_receive_address(Net(), 'nobody')
        with self.assertRaises(BuyerdError):
            await resolve_receive_address(None, 'alice@pay')

    def test_buyerd_config(self):
        from electrum.interface import ServerAddr
        nets = {n.NET_NAME: n for n in constants.NETS_LIST}
        cfg = buyerd_config(ServerAddr('127.0.0.1', 50002, protocol='s'), '/state', ['ws://127.0.0.1:7777'],
                            net=nets['regtest'])
        self.assertEqual('127.0.0.1:7857', cfg['listen'])
        self.assertEqual('/state', cfg['state_dir'])
        (c,) = cfg['chains']
        self.assertEqual('127.0.0.1:50002:s', c['electrum'])
        self.assertEqual('regtest', c['network'])
        self.assertNotIn('rpc_url', c)

    def test_read_token(self):
        d = self.electrum_path
        with open(os.path.join(d, '.cookie'), 'w') as f:
            f.write(TOKEN + '\n')
        self.assertEqual(TOKEN, read_token(d))

    def test_parse_sse(self):
        self.assertEqual(8, len(EVENTS))
        self.assertEqual([], parse_sse([': comment', '', 'event: other', 'data: {}', '']))
        self.assertEqual([{'a': 1}], parse_sse(['event: swap', 'data: {"a":', 'data: 1}']))
