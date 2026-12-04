"""Lightning swaps through rvnlight-buyerd (wallet contract v1, RvnLight docs/wallet-integration.md).

The daemon does the whole protocol (offers over Nostr, the HTLC, take, watch, sweep). The wallet gives it a
receive address of its own and shows the invoice. This module is the HTTP client of API v1 and the parts of
the plugin that do not depend on a GUI.
"""
import asyncio
import json
import os
from decimal import Decimal
from typing import Any, AsyncIterator, Dict, List, Optional, Tuple, TYPE_CHECKING

import aiohttp

from electrum import bitcoin, constants
from electrum.i18n import _
from electrum.plugin import BasePlugin
from electrum.util import log_exceptions

if TYPE_CHECKING:
    from electrum.network import Network
    from electrum.wallet import Abstract_Wallet

API_VERSION = 1
DEFAULT_URL = 'http://127.0.0.1:7857'
COIN = 100_000_000
TERMINAL_STATES = ('completed', 'expired', 'failed')
STATES = ('taking', 'invoice', 'funded', 'swept') + TERMINAL_STATES
# what the user sees for each state (contract v1, "States")
STATE_TEXT = {
    'taking': _('Contacting the swap service...'),
    'invoice': _('Waiting for the Lightning payment'),
    'funded': _('Received on chain, claiming...'),
    'swept': _('Claimed, waiting for a block'),
    'completed': _('Completed'),
    'expired': _('Not completed, payment returned'),
    'failed': _('Failed'),
}
# buyerd network names for this wallet's networks
NETWORKS = {'mainnet': 'mainnet', 'testnet': 'testnet', 'regtest': 'regtest', 'devnet': 'devnet'}


class BuyerdError(Exception):
    """An error answer of the daemon ({"error": ...} with an HTTP status), or no answer at all (status 0)."""

    def __init__(self, status: int, message: str):
        super().__init__(f'{status}: {message}' if status else message)
        self.status = status
        self.message = message


def chain_of_wallet(net=None) -> Dict[str, str]:
    """{"chain", "network"} as buyerd names them, for the network this wallet runs on."""
    net = net or constants.net
    chain = 'evrmore' if net.__name__.startswith('Evrmore') else 'ravencoin'
    network = NETWORKS.get(net.NET_NAME)
    if network is None:
        raise BuyerdError(0, _('Lightning swaps are not available on {}').format(net.NET_NAME))
    return {'chain': chain, 'network': network}


def toll_line(q: Dict, coin: str) -> Tuple[Optional[str], bool]:
    """(text, blocked) for a quote of a tolled asset: the seller pays the toll on chain and the price includes it.
    toll_verified false (the server's terms differ from the seller's) blocks the purchase; null (a server
    below 1.13) shows that the seller stated it and the server did not verify it. (None, False) when the quote has no toll."""
    sats = q.get('toll_sats')
    if not sats:
        return None, False
    text = _('Toll: {toll} {coin} to {addr} ({per} {coin} per unit), paid by the seller and included in the price '
             '({price} sats)').format(toll=format_coin(int(sats)), coin=coin, addr=q.get('toll_address') or '?',
                                      per=q.get('toll_per_unit'), price=q.get('toll_price_sats'))
    v = q.get('toll_verified')
    if v is False:
        return text + '. ' + _("The toll does not match the asset's toll on the chain: not buying."), True
    if v is None:
        return text + ' (' + _('toll stated by the seller, not verified by your server') + ')', False
    return text, False


def format_coin(sats: int) -> str:
    s = f'{Decimal(sats) / COIN:f}'
    return s.rstrip('0').rstrip('.') if '.' in s else s


async def resolve_receive_address(network, target: str) -> str:
    """buyerd takes only an address: a name is resolved through the server first."""
    if bitcoin.is_address(target):
        return target
    if network is None:
        raise BuyerdError(0, _('{} is not an address and there is no server to resolve it').format(target))
    try:
        res = await network.name_resolve(target)
    except Exception as e:
        raise BuyerdError(0, _('{} is not an address and does not resolve: {}').format(target, e)) from e
    addr = (res or {}).get('address')
    if not addr or not bitcoin.is_address(addr):
        raise BuyerdError(0, _('{} does not resolve to an address').format(target))
    return addr


def electrum_backend(server) -> str:
    """The "electrum" value of buyerd.json for the wallet's own server (a ServerAddr): host:port:s or host:port:t."""
    return f'{server.host}:{server.port}:{server.protocol}'


def buyerd_config(server, state_dir: str, relays: List[str], listen: str = '127.0.0.1:7857', net=None) -> Dict:
    """A buyerd.json for this wallet: its own ElectrumX server as the chain backend (Electrum has no node)."""
    c = dict(chain_of_wallet(net))
    c['electrum'] = electrum_backend(server)
    c['relays'] = list(relays)
    return {'listen': listen, 'state_dir': state_dir, 'chains': [c]}


def read_token(state_dir: str) -> str:
    """The bearer token buyerd writes to <state_dir>/.cookie on every start."""
    with open(os.path.join(state_dir, '.cookie'), 'r') as f:
        return f.read().strip()


def parse_sse(lines) -> List[Dict]:
    """Swap records from server-sent events text (an iterable of lines): one per "event: swap"."""
    out, event, data = [], None, []
    for line in list(lines) + ['']:
        line = line.rstrip('\r\n')
        if line == '':
            if event == 'swap' and data:
                out.append(json.loads('\n'.join(data)))
            event, data = None, []
        elif line.startswith(':'):
            continue
        elif line.startswith('event:'):
            event = line[6:].strip()
        elif line.startswith('data:'):
            data.append(line[5:].lstrip())
    return out


class BuyerdClient:
    """API v1 of rvnlight-buyerd. Every call is a coroutine; errors raise BuyerdError."""

    def __init__(self, url: str = DEFAULT_URL, token: Optional[str] = None, *, timeout: float = 90):
        self.url = url.rstrip('/')
        self.token = token
        self.timeout = timeout

    def _headers(self):
        h = {'Accept': 'application/json'}
        if self.token:
            h['Authorization'] = f'Bearer {self.token}'
        return h

    async def _call(self, method: str, path: str, body: Any = None) -> Any:
        # buyerd refuses requests with an Origin header and non-localhost Host headers; aiohttp sends neither
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=self.timeout)) as s:
                async with s.request(method, self.url + path, json=body, headers=self._headers()) as r:
                    text = await r.text()
                    try:
                        j = json.loads(text) if text else None
                    except ValueError:
                        j = None
                    if r.status >= 400:
                        msg = j.get('error') if isinstance(j, dict) and j.get('error') else (text or r.reason)
                        raise BuyerdError(r.status, str(msg))
                    return j
        except aiohttp.ClientError as e:
            raise BuyerdError(0, _('rvnlight-buyerd is not reachable at {}: {}').format(self.url, e)) from e

    async def info(self) -> Dict:
        j = await self._call('GET', '/v1/info')
        if not isinstance(j, dict) or j.get('api') != API_VERSION:
            raise BuyerdError(0, _('rvnlight-buyerd speaks API {}, this plugin API {}').format(
                (j or {}).get('api'), API_VERSION))
        return j

    async def offers(self, chain: str, network: str, asset: Optional[str] = None) -> List[Dict]:
        """asset=None: every offer; asset='': coin offers only; asset='NAME': offers of that asset."""
        q = f'/v1/offers?chain={chain}&network={network}'
        if asset is not None:
            q += f'&asset={asset}'
        return (await self._call('GET', q))['offers']

    async def quote(self, chain: str, network: str, offer_id: str, amount) -> Dict:
        return await self._call('POST', '/v1/quote',
                                {'chain': chain, 'network': network, 'offer_id': offer_id, 'amount': amount})

    async def create_swap(self, chain: str, network: str, offer_id: str, amount, receive_address: str,
                          max_total_sats: int, label: str = '', pay: str = 'external') -> Dict:
        """max_total_sats is required here (the contract says always send it): a moved price gives 409."""
        if not isinstance(max_total_sats, int) or max_total_sats <= 0:
            raise BuyerdError(0, 'max_total_sats must be the confirmed quote total')
        body = {'chain': chain, 'network': network, 'offer_id': offer_id, 'amount': amount,
                'receive_address': receive_address, 'max_total_sats': max_total_sats}
        if label:
            body['label'] = label
        if pay != 'external':
            body['pay'] = pay
        return await self._call('POST', '/v1/swaps', body)

    async def get_swap(self, swap_id: str) -> Dict:
        return await self._call('GET', f'/v1/swaps/{swap_id}')

    async def list_swaps(self, active: bool = False, state: Optional[str] = None) -> List[Dict]:
        q, sep = '/v1/swaps', '?'
        if active:
            q, sep = q + '?active=1', '&'
        if state:
            q += f'{sep}state={state}'
        j = await self._call('GET', q)
        return j['swaps'] if isinstance(j, dict) else j

    async def events(self) -> AsyncIterator[Dict]:
        """Swap records from GET /v1/events as they come (no total timeout; the daemon sends a comment every 15 s)."""
        timeout = aiohttp.ClientTimeout(total=None, sock_read=60)
        try:
            async with aiohttp.ClientSession(timeout=timeout) as s:
                async with s.get(self.url + '/v1/events', headers=self._headers()) as r:
                    if r.status >= 400:
                        raise BuyerdError(r.status, (await r.text()) or r.reason)
                    event, data = None, []
                    async for raw in r.content:
                        line = raw.decode('utf-8').rstrip('\r\n')
                        if line == '':
                            if event == 'swap' and data:
                                yield json.loads('\n'.join(data))
                            event, data = None, []
                        elif line.startswith('event:'):
                            event = line[6:].strip()
                        elif line.startswith('data:'):
                            data.append(line[5:].lstrip())
        except aiohttp.ClientError as e:
            raise BuyerdError(0, str(e)) from e

    async def wait_swap(self, swap_id: str, *, poll: float = 3.0, timeout: Optional[float] = None, on_change=None) -> Dict:
        """Poll a swap until a terminal state; on_change(record) on every state change."""
        loop = asyncio.get_event_loop()
        t0, last = loop.time(), None
        while True:
            rec = await self.get_swap(swap_id)
            if rec.get('state') != last:
                last = rec.get('state')
                if on_change:
                    on_change(rec)
            if last in TERMINAL_STATES:
                return rec
            if timeout is not None and loop.time() - t0 > timeout:
                raise BuyerdError(0, f'swap {swap_id} still {last} after {timeout} s')
            await asyncio.sleep(poll)


class RvnLightPlugin(BasePlugin):
    """Settings (config keys rvnlight_url, rvnlight_state_dir) and the steps every GUI shares."""

    def __init__(self, parent, config, name):
        BasePlugin.__init__(self, parent, config, name)

    def buyerd_url(self) -> str:
        return self.config.get('rvnlight_url', DEFAULT_URL)

    def state_dir(self) -> str:
        return self.config.get('rvnlight_state_dir', os.path.join(self.config.path, 'rvnlight-buyerd'))

    def client(self) -> BuyerdClient:
        token = None
        try:
            token = read_token(self.state_dir())
        except OSError:
            pass
        return BuyerdClient(self.buyerd_url(), token)

    def config_for(self, network: 'Network', relays: List[str]) -> Dict:
        """The buyerd.json to start the daemon with, using the server this wallet is connected to."""
        return buyerd_config(network.get_parameters().server, self.state_dir(), relays)

    @staticmethod
    def receive_address(wallet: 'Abstract_Wallet') -> str:
        addr = wallet.get_unused_address()
        if addr is None:
            addr = wallet.get_receiving_address()
        if not addr:
            raise BuyerdError(0, _('This wallet has no receiving address'))
        return addr

    @log_exceptions
    async def buy(self, wallet: 'Abstract_Wallet', offer_id: str, amount, confirmed_total_sats: int,
                  label: str = '', pay: str = 'external', receive_to: str = None, network=None) -> Dict:
        """Create a swap to a fresh address of this wallet (or receive_to, an address or a name resolved to
        one); refused by the daemon if the price moved above what the user confirmed."""
        c = chain_of_wallet()
        addr = await resolve_receive_address(network, receive_to) if receive_to else self.receive_address(wallet)
        rec = await self.client().create_swap(c['chain'], c['network'], offer_id, amount, addr,
                                              int(confirmed_total_sats), label=label or 'Lightning swap', pay=pay)
        wallet.set_label(addr, label or _('Lightning swap'))
        return rec
