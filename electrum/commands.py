#!/usr/bin/env python
#
# Electrum - lightweight Bitcoin client
# Copyright (C) 2011 thomasv@gitorious
#
# Permission is hereby granted, free of charge, to any person
# obtaining a copy of this software and associated documentation files
# (the "Software"), to deal in the Software without restriction,
# including without limitation the rights to use, copy, modify, merge,
# publish, distribute, sublicense, and/or sell copies of the Software,
# and to permit persons to whom the Software is furnished to do so,
# subject to the following conditions:
#
# The above copyright notice and this permission notice shall be
# included in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
# NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
# BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
# ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
# CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

import sys
import datetime
import copy
import argparse
import json
import ast
import base64
import operator
import asyncio
import inspect
from collections import defaultdict
from functools import wraps, partial
from itertools import repeat
from decimal import Decimal, InvalidOperation
from typing import Optional, TYPE_CHECKING, Dict, List
import os

from .import util, ecc
from .util import (bfh, format_satoshis, json_decode, json_normalize,
                   is_hash256_str, is_hex_str, to_bytes, parse_max_spend, to_decimal,
                   UserFacingException)
from . import bitcoin
from .bitcoin import is_address,  hash_160, COIN
from .bip32 import BIP32Node
from .i18n import _
from .transaction import (Transaction, multisig_script, TxOutput, PartialTransaction, PartialTxOutput,
                          tx_from_any, PartialTxInput, TxOutpoint)
from . import transaction
from .invoices import PR_PAID, PR_UNPAID, PR_UNKNOWN, PR_EXPIRED
from .synchronizer import Notifier
from .wallet import Abstract_Wallet, create_new_wallet, restore_wallet_from_text, Deterministic_Wallet
from .address_synchronizer import TX_HEIGHT_LOCAL
from .mnemonic import Mnemonic
from .lnutil import SENT, RECEIVED
from .lnutil import LnFeatures
from .lnutil import extract_nodeid
from .lnpeer import channel_id_from_funding_tx
from .plugin import run_hook, DeviceMgr, Plugins
from .version import ELECTRUM_VERSION
from .simple_config import SimpleConfig
from .invoices import Invoice
from . import submarine_swaps
from . import GuiImportError
from . import crypto
from . import constants
from . import descriptor

if TYPE_CHECKING:
    from .network import Network
    from .daemon import Daemon


known_commands = {}  # type: Dict[str, Command]


class NotSynchronizedException(Exception):
    pass


def satoshis_or_max(amount):
    return satoshis(amount) if not parse_max_spend(amount) else amount

def satoshis(amount):
    # satoshi conversion must not be performed by the parser
    return int(COIN*to_decimal(amount)) if amount is not None else None

def format_satoshis(x):
    return str(to_decimal(x)/COIN) if x is not None else None


class Command:
    def __init__(self, func, s):
        self.name = func.__name__
        self.requires_network = 'n' in s
        self.requires_wallet = 'w' in s
        self.requires_password = 'p' in s
        self.requires_lightning = 'l' in s
        self.description = func.__doc__
        self.help = self.description.split('.')[0] if self.description else None
        varnames = func.__code__.co_varnames[1:func.__code__.co_argcount]
        self.defaults = func.__defaults__
        if self.defaults:
            n = len(self.defaults)
            self.params = list(varnames[:-n])
            self.options = list(varnames[-n:])
        else:
            self.params = list(varnames)
            self.options = []
            self.defaults = []

        # sanity checks
        if self.requires_password:
            assert self.requires_wallet
        for varname in ('wallet_path', 'wallet'):
            if varname in varnames:
                assert varname in self.options
        assert not ('wallet_path' in varnames and 'wallet' in varnames)
        if self.requires_wallet:
            assert 'wallet' in varnames


def command(s):
    def decorator(func):
        global known_commands
        name = func.__name__
        known_commands[name] = Command(func, s)
        @wraps(func)
        async def func_wrapper(*args, **kwargs):
            cmd_runner = args[0]  # type: Commands
            cmd = known_commands[func.__name__]  # type: Command
            password = kwargs.get('password')
            daemon = cmd_runner.daemon
            if daemon:
                if 'wallet_path' in cmd.options and kwargs.get('wallet_path') is None:
                    kwargs['wallet_path'] = daemon.config.get_wallet_path()
                if cmd.requires_wallet and kwargs.get('wallet') is None:
                    kwargs['wallet'] = daemon.config.get_wallet_path()
                if 'wallet' in cmd.options:
                    wallet_path = kwargs.get('wallet', None)
                    if isinstance(wallet_path, str):
                        wallet = daemon.get_wallet(wallet_path)
                        if wallet is None:
                            raise Exception('wallet not loaded')
                        kwargs['wallet'] = wallet
                    if cmd.requires_password and password is None and wallet.has_password():
                        password = wallet.get_unlocked_password()
                        if password:
                            kwargs['password'] = password
                        else:
                            raise Exception('Password required. Unlock the wallet, or add a --password option to your command')
            wallet = kwargs.get('wallet')  # type: Optional[Abstract_Wallet]
            if cmd.requires_wallet and not wallet:
                raise Exception('wallet not loaded')
            if cmd.requires_password and password is None and wallet.has_password():
                raise Exception('Password required')
            if cmd.requires_lightning and (not wallet or not wallet.has_lightning()):
                raise Exception('Lightning not enabled in this wallet')
            return await func(*args, **kwargs)
        return func_wrapper
    return decorator



def _vote_choice(prop: dict, choice) -> int:
    from . import asset_voting as av
    if isinstance(choice, str) and choice.strip().lower() == 'abstain':
        return 0 if prop.get('method') == 'approval' else av.ABSTAIN
    if prop.get('method') == 'approval':
        if isinstance(choice, str):
            choice = json.loads(choice) if choice.strip().startswith('[') else [int(x) for x in choice.split(',') if x.strip()]
        if isinstance(choice, int):
            choice = [choice]
        bits = 0
        for o in choice:
            bits |= 1 << int(o)
        return bits
    return int(choice)

def _feesplit_coins(obj):
    '''A fee-split result with its base-unit amounts as coin strings.'''
    from .feesplit import AMOUNT_KEYS
    if isinstance(obj, list):
        return [_feesplit_coins(x) for x in obj]
    if not isinstance(obj, dict):
        return obj
    return {k: (str(to_decimal(v) / COIN) if k in AMOUNT_KEYS and k != 'shares' and isinstance(v, int)
                and not isinstance(v, bool) else (v if k == 'shares' else _feesplit_coins(v)))
            for k, v in obj.items()}


class Commands:

    def __init__(self, *, config: 'SimpleConfig',
                 network: 'Network' = None,
                 daemon: 'Daemon' = None, callback=None):
        self.config = config
        self.daemon = daemon
        self.network = network
        self._callback = callback

    def _run(self, method, args, password_getter=None, **kwargs):
        """This wrapper is called from unit tests and the Qt python console."""
        cmd = known_commands[method]
        password = kwargs.get('password', None)
        wallet = kwargs.get('wallet', None)
        if (cmd.requires_password and wallet and wallet.has_password()
                and password is None):
            password = password_getter()
            if password is None:
                return

        f = getattr(self, method)
        if cmd.requires_password:
            kwargs['password'] = password

        if 'wallet' in kwargs:
            sig = inspect.signature(f)
            if 'wallet' not in sig.parameters:
                kwargs.pop('wallet')

        coro = f(*args, **kwargs)
        fut = asyncio.run_coroutine_threadsafe(coro, util.get_asyncio_loop())
        result = fut.result()

        if self._callback:
            self._callback()
        return result

    @command('')
    async def commands(self):
        """List of commands"""
        return ' '.join(sorted(known_commands.keys()))

    @command('n')
    async def getinfo(self):
        """ network info """
        net_params = self.network.get_parameters()
        response = {
            'network': constants.net.NET_NAME,
            'path': self.network.config.path,
            'server': net_params.server.host,
            'blockchain_height': self.network.get_local_height(),
            'server_height': self.network.get_server_height(),
            'spv_nodes': len(self.network.get_interfaces()),
            'connected': self.network.is_connected(),
            'auto_connect': net_params.auto_connect,
            'version': ELECTRUM_VERSION,
            'default_wallet': self.config.get_wallet_path(),
            'fee_per_kb': self.config.fee_per_kb(),
            'chainlock': self.network.get_chainlock_info(),
        }
        return response

    @command('n')
    async def stop(self):
        """Stop daemon"""
        await self.daemon.stop()
        return "Daemon stopped"

    @command('n')
    async def list_wallets(self):
        """List wallets open in daemon"""
        return [{'path': path, 'synchronized': w.is_up_to_date()}
                for path, w in self.daemon.get_wallets().items()]

    @command('n')
    async def load_wallet(self, wallet_path=None, password=None):
        """Open wallet in daemon"""
        wallet = self.daemon.load_wallet(wallet_path, password, manual_upgrades=False)
        if wallet is not None:
            run_hook('load_wallet', wallet, None)
        response = wallet is not None
        return response

    @command('n')
    async def close_wallet(self, wallet_path=None):
        """Close wallet"""
        return await self.daemon._stop_wallet(wallet_path)

    @command('')
    async def create(self, passphrase=None, password=None, encrypt_file=True, seed_type=None, wallet_path=None):
        """Create a new wallet.
        If you want to be prompted for an argument, type '?' or ':' (concealed)
        """
        d = create_new_wallet(path=wallet_path,
                              passphrase=passphrase,
                              password=password,
                              encrypt_file=encrypt_file,
                              seed_type=seed_type,
                              config=self.config)
        return {
            'seed': d['seed'],
            'path': d['wallet'].storage.path,
            'msg': d['msg'],
        }

    @command('')
    async def restore(self, text, passphrase=None, password=None, encrypt_file=True, wallet_path=None):
        """Restore a wallet from text. Text can be a seed phrase, a master
        public key, a master private key, a list of bitcoin addresses
        or bitcoin private keys.
        If you want to be prompted for an argument, type '?' or ':' (concealed)
        """
        # TODO create a separate command that blocks until wallet is synced
        d = restore_wallet_from_text(text,
                                     path=wallet_path,
                                     passphrase=passphrase,
                                     password=password,
                                     encrypt_file=encrypt_file,
                                     config=self.config)
        return {
            'path': d['wallet'].storage.path,
            'msg': d['msg'],
        }

    @command('wp')
    async def password(self, password=None, new_password=None, encrypt_file=None, wallet: Abstract_Wallet = None):
        """Change wallet password. """
        if wallet.storage.is_encrypted_with_hw_device() and new_password:
            raise Exception("Can't change the password of a wallet encrypted with a hw device.")
        if encrypt_file is None:
            if not password and new_password:
                # currently no password, setting one now: we encrypt by default
                encrypt_file = True
            else:
                encrypt_file = wallet.storage.is_encrypted()
        wallet.update_password(password, new_password, encrypt_storage=encrypt_file)
        wallet.save_db()
        return {'password':wallet.has_password()}

    @command('w')
    async def get(self, key, wallet: Abstract_Wallet = None):
        """Return item from wallet storage"""
        return wallet.db.get(key)

    @command('')
    async def getconfig(self, key):
        """Return a configuration variable. """
        if Plugins.is_plugin_enabler_config_key(key):
            return self.config.get(key)
        else:
            cv = self.config.cv.from_key(key)
            return cv.get()

    @classmethod
    def _setconfig_normalize_value(cls, key, value):
        if key not in (SimpleConfig.RPC_USERNAME.key(), SimpleConfig.RPC_PASSWORD.key()):
            value = json_decode(value)
            # call literal_eval for backward compatibility (see #4225)
            try:
                value = ast.literal_eval(value)
            except Exception:
                pass
        return value

    @command('')
    async def setconfig(self, key, value):
        """Set a configuration variable. 'value' may be a string or a Python expression."""
        value = self._setconfig_normalize_value(key, value)
        if self.daemon and key == SimpleConfig.RPC_USERNAME.key():
            self.daemon.commands_server.rpc_user = value
        if self.daemon and key == SimpleConfig.RPC_PASSWORD.key():
            self.daemon.commands_server.rpc_password = value
        if Plugins.is_plugin_enabler_config_key(key):
            self.config.set_key(key, value)
        else:
            cv = self.config.cv.from_key(key)
            cv.set(value)
        return True

    @command('')
    async def make_seed(self, nbits=None, language=None, seed_type=None):
        """Create a seed"""
        from .mnemonic import Mnemonic
        s = Mnemonic(language).make_seed(seed_type=seed_type, num_bits=nbits)
        return s

    @command('n')
    async def getaddresshistory(self, address):
        """Return the transaction history of any address. Note: This is a
        walletless server query, results are not checked by SPV.
        """
        sh = bitcoin.address_to_scripthash(address)
        return await self.network.get_history_for_scripthash(sh)

    @command('w')
    async def listunspent(self, wallet: Abstract_Wallet = None):
        """List unspent outputs. Returns the list of unspent transaction
        outputs in your wallet."""
        coins = []
        for txin in wallet.get_utxos():
            d = txin.to_json()
            v = d.pop("value_sats")
            d["value"] = str(to_decimal(v)/COIN) if v is not None else None
            coins.append(d)
        return coins

    @command('n')
    async def getaddressunspent(self, address):
        """Returns the UTXO list of any address. Note: This
        is a walletless server query, results are not checked by SPV.
        """
        sh = bitcoin.address_to_scripthash(address)
        return await self.network.listunspent_for_scripthash(sh)

    @command('')
    async def serialize(self, jsontx):
        """Create a signed raw transaction from a json tx template.

        Example value for "jsontx" arg: {
            "inputs": [
                {"prevout_hash": "9d221a69ca3997cbeaf5624d723e7dc5f829b1023078c177d37bdae95f37c539", "prevout_n": 1,
                 "value_sats": 1000000, "privkey": "p2wpkh:cVDXzzQg6RoCTfiKpe8MBvmm5d5cJc6JLuFApsFDKwWa6F5TVHpD"}
            ],
            "outputs": [
                {"address": "tb1q4s8z6g5jqzllkgt8a4har94wl8tg0k9m8kv5zd", "value_sats": 990000}
            ]
        }
        """
        keypairs = {}
        inputs = []  # type: List[PartialTxInput]
        locktime = jsontx.get('locktime', 0)
        for txin_dict in jsontx.get('inputs'):
            if txin_dict.get('prevout_hash') is not None and txin_dict.get('prevout_n') is not None:
                prevout = TxOutpoint(txid=bfh(txin_dict['prevout_hash']), out_idx=int(txin_dict['prevout_n']))
            elif txin_dict.get('output'):
                prevout = TxOutpoint.from_str(txin_dict['output'])
            else:
                raise Exception("missing prevout for txin")
            txin = PartialTxInput(prevout=prevout)
            try:
                raise NotImplementedError()
                txin._trusted_value_sats = int(txin_dict.get('value') or txin_dict['value_sats'])
            except KeyError:
                raise Exception("missing 'value_sats' field for txin")
            nsequence = txin_dict.get('nsequence', None)
            if nsequence is not None:
                txin.nsequence = nsequence
            sec = txin_dict.get('privkey')
            if sec:
                txin_type, privkey, compressed = bitcoin.deserialize_privkey(sec)
                pubkey = ecc.ECPrivkey(privkey).get_public_key_hex(compressed=compressed)
                keypairs[pubkey] = privkey, compressed
                desc = descriptor.get_singlesig_descriptor_from_legacy_leaf(pubkey=pubkey, script_type=txin_type)
                txin.script_descriptor = desc
            inputs.append(txin)

        outputs = []  # type: List[PartialTxOutput]
        for txout_dict in jsontx.get('outputs'):
            try:
                txout_addr = txout_dict['address']
            except KeyError:
                raise Exception("missing 'address' field for txout")
            try:
                txout_val = int(txout_dict.get('value') or txout_dict['value_sats'])
            except KeyError:
                raise Exception("missing 'value_sats' field for txout")
            txout = PartialTxOutput.from_address_and_value(txout_addr, txout_val)
            outputs.append(txout)

        tx = PartialTransaction.from_io(inputs, outputs, locktime=locktime)
        raise NotImplementedError('wallet insert')
        tx.sign(keypairs)
        return tx.serialize()

    @command('')
    async def signtransaction_with_privkey(self, tx, privkey):
        """Sign a transaction. The provided list of private keys will be used to sign the transaction."""
        tx = tx_from_any(tx)

        txins_dict = defaultdict(list)
        for txin in tx.inputs():
            txins_dict[txin.address].append(txin)

        if not isinstance(privkey, list):
            privkey = [privkey]

        for priv in privkey:
            txin_type, priv2, compressed = bitcoin.deserialize_privkey(priv)
            pubkey = ecc.ECPrivkey(priv2).get_public_key_bytes(compressed=compressed)
            desc = descriptor.get_singlesig_descriptor_from_legacy_leaf(pubkey=pubkey.hex(), script_type=txin_type)
            address = desc.expand().address()
            if address in txins_dict.keys():
                for txin in txins_dict[address]:
                    txin.script_descriptor = desc
                raise NotImplementedError('wallet insert')
                tx.sign({pubkey.hex(): (priv2, compressed)})

        return tx.serialize()

    @command('wp')
    async def signtransaction(self, tx, password=None, allow_assetauth=False, wallet: Abstract_Wallet = None):
        """Sign a transaction. The wallet keys will be used to sign the transaction.
        If one of the wallet's owner tokens or unique assets in it controls a token-controlled
        address that the transaction spends from, signing authorises that spend: this is refused,
        with the list of what would be spent, unless allow_assetauth is true."""
        tx = tx_from_any(tx)
        wallet.sign_transaction(tx, password, allow_assetauth=bool(allow_assetauth))
        return tx.serialize()

    @command('')
    async def deserialize(self, tx):
        """Deserialize a serialized transaction"""
        tx = tx_from_any(tx)
        return tx.to_json()

    @command('n')
    async def broadcast(self, tx):
        """Broadcast a transaction to the network. """
        tx = Transaction(tx)
        await self.network.broadcast_transaction(tx)
        return tx.txid()

    @command('')
    async def createmultisig(self, num, pubkeys):
        """Create multisig address"""
        assert isinstance(pubkeys, list), (type(num), type(pubkeys))
        redeem_script = multisig_script(pubkeys, num)
        address = bitcoin.hash160_to_p2sh(hash_160(bfh(redeem_script)))
        return {'address':address, 'redeemScript':redeem_script}

    @command('w')
    async def freeze(self, address: str, wallet: Abstract_Wallet = None):
        """Freeze address. Freeze the funds at one of your wallet\'s addresses"""
        return wallet.set_frozen_state_of_addresses([address], True)

    @command('w')
    async def unfreeze(self, address: str, wallet: Abstract_Wallet = None):
        """Unfreeze address. Unfreeze the funds at one of your wallet\'s address"""
        return wallet.set_frozen_state_of_addresses([address], False)

    @command('w')
    async def freeze_utxo(self, coin: str, wallet: Abstract_Wallet = None):
        """Freeze a UTXO so that the wallet will not spend it."""
        wallet.set_frozen_state_of_coins([coin], True)
        return True

    @command('w')
    async def unfreeze_utxo(self, coin: str, wallet: Abstract_Wallet = None):
        """Unfreeze a UTXO so that the wallet might spend it."""
        wallet.set_frozen_state_of_coins([coin], False)
        return True

    @command('wp')
    async def getprivatekeys(self, address, password=None, wallet: Abstract_Wallet = None):
        """Get private keys of addresses. You may pass a single wallet address, or a list of wallet addresses."""
        if isinstance(address, str):
            address = address.strip()
        if is_address(address):
            return wallet.export_private_key(address, password)
        domain = address
        return [wallet.export_private_key(address, password) for address in domain]

    @command('wp')
    async def getprivatekeyforpath(self, path, password=None, wallet: Abstract_Wallet = None):
        """Get private key corresponding to derivation path (address index).
        'path' can be either a str such as "m/0/50", or a list of ints such as [0, 50].
        """
        return wallet.export_private_key_for_path(path, password)

    @command('w')
    async def ismine(self, address, wallet: Abstract_Wallet = None):
        """Check if address is in wallet. Return true if and only address is in wallet"""
        return wallet.is_mine(address)

    @command('')
    async def dumpprivkeys(self):
        """Deprecated."""
        return "This command is deprecated. Use a pipe instead: 'electrum listaddresses | electrum getprivatekeys - '"

    @command('')
    async def validateaddress(self, address, verbose=False):
        """Check that an address is valid. With --verbose, the node's validateaddress fields
        (isvalid, address, scriptPubKey, isscript, iswitness, and for a post-quantum address
        witness_version and witness_program)."""
        ok = is_address(address)
        if not verbose:
            return ok
        if not ok:
            return {'isvalid': False}
        from . import pq
        out = {'isvalid': True, 'address': address, 'scriptPubKey': bitcoin.address_to_script(address)}
        program = pq.decode_address(address)
        if program is not None:
            out.update({'isscript': False, 'iswitness': True, 'witness_version': 2,
                        'witness_program': program.hex()})
        else:
            out['isscript'] = bitcoin.is_b58_address(address) and \
                bitcoin.b58_address_to_hash160(address)[0] == constants.net.ADDRTYPE_P2SH
        return out

    @command('w')
    async def getpqaddressinfo(self, address, wallet: Abstract_Wallet = None):
        """Post-quantum address details, as the node's getpqaddressinfo: program, native and
        P2SH-wrapped forms, and for an address of this wallet its index, leaves and key paths."""
        return wallet.get_pq_address_info(address)

    @command('w')
    async def getpubkeys(self, address, wallet: Abstract_Wallet = None):
        """Return the public keys for a wallet address. """
        return wallet.get_public_keys(address)

    @command('w')
    async def getbalance(self, wallet: Abstract_Wallet = None):
        """Return the balance of your wallet. """
        c, u, x = wallet.get_balance()
        l = wallet.lnworker.get_balance() if wallet.lnworker else None
        out = {"confirmed": str(to_decimal(c)/COIN)}
        if u:
            out["unconfirmed"] = str(to_decimal(u)/COIN)
        if x:
            out["unmatured"] = str(to_decimal(x)/COIN)
        if l:
            out["lightning"] = str(to_decimal(l)/COIN)
        return out

    @command('w')
    async def getassetbalance(self, wallet: Abstract_Wallet = None):
        """Balance of every asset in the wallet (confirmed, unconfirmed, unmatured), in units."""
        out = {}
        for asset, (c, u, x) in wallet.get_balance(asset_aware=True).items():
            if not asset:
                continue
            out[asset] = {'confirmed': str(to_decimal(c) / COIN)}
            if u:
                out[asset]['unconfirmed'] = str(to_decimal(u) / COIN)
            if x:
                out[asset]['unmatured'] = str(to_decimal(x) / COIN)
        return out

    @command('n')
    async def getassetmeta(self, asset):
        """Asset record as the server serves it; with a protocol 1.13 server it carries a
        "v2" object (flags, hashes, burn counters, toll, mineable / vote / vault terms).
        Note: this is a walletless server query, not verified.
        """
        return await self.network.get_asset_metadata(asset)

    @command('n')
    async def gettagsforaddress(self, address):
        """Qualifier tags and freezes of a key-hash, P2SH or token-controlled address
        (protocol 1.13 server). Note: this is a walletless server query, not verified.
        """
        return await self.network.get_tags_for_address(address)

    @command('n')
    async def getmineableinfo(self, asset):
        """Payout schedule of a mineable asset (&NAME), protocol 1.13 server."""
        return await self.network.get_mineable_info(asset)

    @command('n')
    async def getassetauthaddress(self, num, assets):
        """Token-controlled address that num of the owner tokens in assets (comma separated)
        control, computed by a protocol 1.13 server."""
        return await self.network.get_assetauth_address(int(num), assets.split(','))

    @command('n')
    async def getvoteinfo(self, asset):
        """Record of a vote token BASE^PART (source, snapshot and end heights, ratio, options and
        tally addresses, pruning), protocol 1.13 server."""
        return await self.network.get_vote_info(asset)

    @command('n')
    async def getvotetally(self, asset):
        """Tally of a vote token: per option the amount sent to its tally address and its share,
        cast and not cast, and the window (open, closed, final)."""
        from .vote_vault import fetch_vote, fetch_vote_tally, vote_window_state
        info, units, minted = await fetch_vote(self.network, asset)
        res = await fetch_vote_tally(self.network, asset, info, minted)
        res['state'] = vote_window_state(info, self.network.get_local_height() + 1)
        for o in res['options']:
            o['amount'] = str(to_decimal(o['amount']) / COIN)
        for k in ('cast', 'minted', 'not_cast'):
            res[k] = str(to_decimal(res[k]) / COIN)
        return res

    @command('wn')
    async def getvoterights(self, asset, wallet: Abstract_Wallet = None):
        """This wallet's rights in a vote token, per holder address: credited, claimed, available
        now, snapshot coins still unspent and what a claim spending them mints (claimable)."""
        from .vote_vault import fetch_vote, compute_vote_rights
        info, units, _minted = await fetch_vote(self.network, asset)
        out = {}
        for a, r in compute_vote_rights(wallet, asset, info, units).items():
            out[a] = {k: str(to_decimal(r[k]) / COIN) for k in ('credited', 'claimed', 'available_now', 'unspent_amount', 'claimable')}
            out[a]['pending_claim'] = r['pending_claim']
        return out

    @command('wpn')
    async def claimvotetokens(self, asset, to_address=None, amount=None, option=None, password=None, wallet: Abstract_Wallet = None):
        """Claim the vote tokens this wallet's addresses have rights to (spending their snapshot
        coins back to them). With --option, the claimed tokens are cast for that option in the
        same transaction. Returns txid and minted."""
        from .vote_vault import fetch_vote, make_vote_claim_tx
        info, units, _minted = await fetch_vote(self.network, asset)
        tx, minted = make_vote_claim_tx(wallet, asset, info, units, to_address=self._resolver(to_address, wallet),
                                        amount=satoshis(amount) if amount is not None else None,
                                        cast_option=int(option) if option is not None else None)
        wallet.sign_transaction(tx, password)
        await self.network.broadcast_transaction(tx)
        return {'txid': tx.txid(), 'minted': str(to_decimal(minted) / COIN)}

    @command('wpn')
    async def castvotetoken(self, asset, option, amount, password=None, wallet: Abstract_Wallet = None):
        """Cast held vote tokens for an option: a transfer to that option's tally address,
        final once mined."""
        from .vote_vault import fetch_vote, make_vote_cast_tx, vote_tally_address
        info, units, _minted = await fetch_vote(self.network, asset)
        tx = make_vote_cast_tx(wallet, asset, info, int(option), satoshis(amount))
        wallet.sign_transaction(tx, password)
        await self.network.broadcast_transaction(tx)
        return {'txid': tx.txid(), 'tally_address': vote_tally_address(asset, int(option))}

    @command('n')
    async def feesplit_info(self):
        """fee_split state: shares, pool (balance, next payout), fund (balance, cap, spent), totals, amounts in coins."""
        return _feesplit_coins(await self.network.feesplit_request('blockchain.feesplit.info', []))

    @command('n')
    async def feesplit_amounts(self, amount):
        """How an asset fee of this size is split between burn, the miner pool and the community fund."""
        return _feesplit_coins(await self.network.feesplit_request('blockchain.feesplit.amounts', [satoshis(amount)]))

    @command('n')
    async def fund_info(self):
        """Community fund rules and state: balance, cap, open proposals, deposit, windows, quorum and thresholds."""
        return _feesplit_coins(await self.network.feesplit_request('blockchain.fund.info', []))

    @command('n')
    async def fund_proposals(self, status=None):
        """Community fund proposals, newest first (status: voting, rejected, objection, vetoed, payable,
        executed, expired or open)."""
        return _feesplit_coins(await self.network.feesplit_request('blockchain.fund.proposals', [status] if status else []))

    @command('n')
    async def fund_proposal(self, txid):
        """One community fund proposal with its tallies and timeline."""
        return _feesplit_coins(await self.network.feesplit_request('blockchain.fund.proposal', [txid]))

    @command('wpn')
    async def fund_propose(self, amount, payee, title, document_hash, deposit=None, password=None,
                           wallet: Abstract_Wallet = None):
        """Propose a community fund payment of amount to payee (P2PKH or P2SH address), with a title and the
        SHA256 of a published document. The deposit (default: the minimum) goes to the fund and is never refunded."""
        from .feesplit import make_propose_tx
        if deposit is None:
            deposit_sats = int((await self.network.feesplit_request('blockchain.fund.info', []))['deposit'])
        else:
            deposit_sats = satoshis(deposit)
        tx = make_propose_tx(wallet, satoshis(amount), self._resolver(payee, wallet), title, document_hash, deposit_sats)
        wallet.sign_transaction(tx, password)
        await self.network.broadcast_transaction(tx)
        return {'txid': tx.txid(), 'deposit': str(to_decimal(deposit_sats) / COIN)}

    @command('wpn')
    async def fund_vote(self, txid, choice, password=None, wallet: Abstract_Wallet = None):
        """Vote yes, no or abstain on a community fund proposal: every coin of this wallet created before the
        proposal is spent back to the wallet with a ballot (its value is the weight)."""
        from .feesplit import make_ballot_txs
        prop = await self.network.feesplit_request('blockchain.fund.proposal', [txid])
        txs = make_ballot_txs(wallet, prop, str(choice))
        out = []
        for tx in txs:
            wallet.sign_transaction(tx, password)
            await self.network.broadcast_transaction(tx)
            out.append(tx.txid())
        weight = sum(i.value_sats() for tx in txs for i in tx.inputs())
        return {'txids': out, 'weight': str(to_decimal(weight) / COIN)}

    @command('wpn')
    async def fund_execute(self, txid, password=None, wallet: Abstract_Wallet = None):
        """Execute a payable community fund proposal: the fund pays the payee, this wallet pays the fee."""
        from .feesplit import make_execute_tx
        prop = await self.network.feesplit_request('blockchain.fund.proposal', [txid])
        tx = make_execute_tx(wallet, prop)
        wallet.sign_transaction(tx, password)
        await self.network.broadcast_transaction(tx)
        return {'txid': tx.txid()}

    @command('wpn')
    async def fund_donate(self, target, amount, password=None, wallet: Abstract_Wallet = None):
        """Donate coin to the miner pool (target pool) or the community fund (target fund)."""
        from .feesplit import make_donate_tx
        tx = make_donate_tx(wallet, str(target), satoshis(amount))
        wallet.sign_transaction(tx, password)
        await self.network.broadcast_transaction(tx)
        return {'txid': tx.txid()}

    @command('n')
    async def getvaultinfo(self, asset):
        """Escrow state of a vault asset ^NAME (fund, reserve, circulating, face value, terms) and
        its binding proposal, protocol 1.13 server."""
        return await self.network.get_vault_info(asset)

    @command('wpn')
    async def topupvault(self, asset, amount, password=None, wallet: Abstract_Wallet = None):
        """Add coin to a vault's fund (anyone may): raises the face value of every unit."""
        from .vote_vault import make_vault_topup_tx
        tx = make_vault_topup_tx(wallet, asset, satoshis(amount))
        wallet.sign_transaction(tx, password)
        await self.network.broadcast_transaction(tx)
        return {'txid': tx.txid()}

    @command('wpn')
    async def meltvault(self, asset, num, to_address=None, password=None, wallet: Abstract_Wallet = None):
        """Melt num units of a vault asset: they leave circulation and their share of the fund
        (face value at the next block) is paid to to_address, the fee taken from it."""
        from .vote_vault import make_vault_melt_tx
        info = await self.network.get_vault_info(asset)
        if not info:
            raise UserFacingException(f'{asset} is not a vault the server knows')
        tx, payout = make_vault_melt_tx(wallet, asset, satoshis(num), info, to_address=self._resolver(to_address, wallet))
        wallet.sign_transaction(tx, password)
        await self.network.broadcast_transaction(tx)
        return {'txid': tx.txid(), 'payout': str(to_decimal(payout) / COIN)}

    @command('wpn')
    async def votevault(self, asset, option, password=None, wallet: Abstract_Wallet = None):
        """Vote on a vault's open binding proposal with every address of this wallet that held
        units after its snapshot block: option is yes, no or abstain."""
        from .vote_vault import make_vault_ballot_tx, vault_proposal, BALLOT_YES, BALLOT_NO, BALLOT_ABSTAIN
        choice = {'yes': BALLOT_YES, 'no': BALLOT_NO, 'abstain': BALLOT_ABSTAIN}.get(str(option))
        if choice is None:
            raise UserFacingException('option: yes, no or abstain')
        info = await self.network.get_vault_info(asset)
        prop = vault_proposal(info)
        if not prop:
            raise UserFacingException(f'{asset} has no binding proposal')
        snap_hash = self.network.blockchain().get_hash(int(prop['snapshot_height']))
        tx = make_vault_ballot_tx(wallet, asset, prop, snap_hash, choice)
        wallet.sign_transaction(tx, password)
        await self.network.broadcast_transaction(tx)
        return {'txid': tx.txid()}

    # ---- asset trade offers and HTLC swaps (offers-spec.md; same names and arguments as the node)

    @staticmethod
    def _opts(options, allowed=None) -> dict:
        '''A JSON object of options (numbers with a decimal point kept exact); with `allowed`, other
        keys are refused.'''
        if options is None:
            return {}
        if isinstance(options, str):
            options = json.loads(options, parse_float=lambda x: str(to_decimal(x)))
        if not isinstance(options, dict):
            raise UserFacingException('options must be a JSON object')
        if allowed is not None:
            bad = set(options) - set(allowed)
            if bad:
                raise UserFacingException(f'unknown options: {", ".join(sorted(bad))}')
        return options

    @staticmethod
    def _fee_opt(o: dict):
        if o.get('feeRate') is not None:
            rate = to_decimal(o['feeRate'])       # coins per kB, as the node's feeRate
            return lambda size: int(rate * COIN * size / 1000)
        if o.get('fee') is not None:
            return int(satoshis(o['fee']))
        return None

    @command('wpn')
    async def createoffer(self, give, want, options=None, password=None, wallet: Abstract_Wallet = None):
        """Make an asset trade offer (envelope v1): give and want are {"asset":"NAME","quantity":n}
        or {"coins":x}. Options: expiry_blocks (1440) or expiry_height (0 = none), address, parts
        (ladder), utxo {"txid","vout"}, setup (true), allow_owner_token, feeRate. The offered output
        is frozen until taken or cancelled. Returns offers (texts), outpoints, setup_txid, warnings."""
        from .offers import create_offer, leg_from_dict
        o = self._opts(options)
        utxo = o.get('utxo')
        if isinstance(utxo, dict):
            utxo = f"{utxo['txid']}:{int(utxo['vout'])}"
        return await create_offer(wallet, self.network, leg_from_dict(give), leg_from_dict(want), password=password,
                                  expiry_blocks=o.get('expiry_blocks'), expiry_height=o.get('expiry_height'),
                                  address=o.get('address'), parts=int(o.get('parts', 1)), utxo=utxo,
                                  setup=bool(o.get('setup', True)), allow_owner_token=bool(o.get('allow_owner_token')),
                                  fee=self._fee_opt(o))

    @command('n')
    async def decodeoffer(self, offer, wallet: Abstract_Wallet = None):
        """Check an offer (or a legacy RIP-15 signed partial in hex) against the chain as the
        server reports it: valid, errors, kind, give, want (the maker's view), price, expiry,
        state, confirmations, warnings."""
        from .offers import decode_offer
        info = await decode_offer(self.network, offer, wallet=wallet)
        return info.to_dict()

    @command('wpn')
    async def takeoffer(self, offer, options=None, password=None, wallet: Abstract_Wallet = None):
        """Take an offer: adds this wallet's inputs and outputs, signs them ALL and broadcasts.
        Options: address, minconf (1), feeRate, allow_owner_token, dry_run. Returns txid, fee,
        you_give, you_receive, warnings."""
        from .offers import take_offer
        o = self._opts(options)
        return await take_offer(wallet, self.network, offer, password=password, address=o.get('address'),
                                minconf=int(o.get('minconf', 1)), allow_owner_token=bool(o.get('allow_owner_token')),
                                fee=self._fee_opt(o), dry_run=bool(o.get('dry_run')))

    @command('wpn')
    async def canceloffer(self, offer, options=None, password=None, wallet: Abstract_Wallet = None):
        """Cancel an offer of this wallet by spending its input back to a new address; "expired"
        cancels every expired one. Returns txid and cancelled."""
        from .offers import cancel_offer
        o = self._opts(options)
        return await cancel_offer(wallet, self.network, offer, password=password, fee=self._fee_opt(o))

    @command('wn')
    async def listoffers(self, include_closed=False, wallet: Abstract_Wallet = None):
        """This wallet's offers: outpoint, state (open, expired, taken, cancelled), give, want,
        expiry_height, offer, spent_by."""
        from .offers import offer_states
        return await offer_states(wallet, self.network, include_closed=bool(include_closed))

    @command('wpn')
    async def createhtlc(self, options, password=None, wallet: Abstract_Wallet = None):
        """Create (and fund) an HTLC: options recipient_pubkey, refund_pubkey (default: a key of this
        wallet), hash (default: a new secret, returned once and kept in the wallet), locktime or
        blocks (2880), template (evrlight or sisyphus), fund {"coins":x} or
        {"asset":"NAME","quantity":n,"coins":x}. Returns script, address, hash, secret, locktime, txid."""
        from .offers import create_htlc
        o = self._opts(options)
        if not o.get('recipient_pubkey'):
            raise UserFacingException('options need recipient_pubkey')
        return await create_htlc(wallet, self.network, recipient_pubkey=o['recipient_pubkey'],
                                 refund_pubkey=o.get('refund_pubkey'), hash_hex=o.get('hash'),
                                 locktime=o.get('locktime'), blocks=o.get('blocks'),
                                 template=o.get('template', 'evrlight'), fund=o.get('fund'), password=password,
                                 fee=self._fee_opt(o))

    @command('wpn')
    async def claimhtlc(self, contract, secret=None, outputs=None, options=None, password=None, wallet: Abstract_Wallet = None):
        """Claim the outputs of an HTLC with the secret (from the argument, the wallet, or the claim
        of a counter-HTLC with the same hash). contract: script hex or a stored HTLC address;
        outputs: [{"txid","vout"}] or a txid (default: all). Options: address, feeRate."""
        from .offers import claim_htlc
        o = self._opts(options)
        return await claim_htlc(wallet, self.network, contract, secret, outputs, address=o.get('address'),
                                fee=self._fee_opt(o), password=password)

    @command('wpn')
    async def refundhtlc(self, contract, outputs=None, options=None, password=None, wallet: Abstract_Wallet = None):
        """Refund the outputs of an HTLC to this wallet after its locktime."""
        from .offers import refund_htlc
        o = self._opts(options)
        return await refund_htlc(wallet, self.network, contract, outputs, address=o.get('address'),
                                 fee=self._fee_opt(o), password=password)

    @command('n')
    async def decodehtlc(self, contract, txid=None, wallet: Abstract_Wallet = None):
        """Decode an HTLC (script hex, a stored HTLC address, or the txid of its claim or refund):
        template, hash, keys, locktime, address, the outputs found (txid: the funding transaction
        only), state, and the secret once a claim revealed it."""
        from .offers import decode_htlc
        return await decode_htlc(wallet, self.network, contract, txid)

    @command('w')
    async def listhtlcs(self, wallet: Abstract_Wallet = None):
        """The HTLC contracts stored in this wallet (secrets not shown)."""
        from .offers import list_htlcs
        return list_htlcs(wallet)

    @command('n')
    async def listvaultproposals(self, asset):
        """Every binding proposal of a vault ^NAME, oldest first, with "current" (protocol 1.15)."""
        return await self.network.vault_list_proposals(asset)

    @command('wn')
    async def getvaultholder(self, asset, address=None, wallet: Abstract_Wallet = None):
        """A holder's entry in a vault (balance, weight, snapshot, ballot): one address, or every
        address of this wallet with units (protocol 1.15)."""
        addrs = [address] if address else sorted({c.address for c in wallet.get_utxos() if c.asset == asset})
        out = {}
        for a in addrs:
            out[a] = await self.network.vault_get_holder(asset, bitcoin.address_to_scripthash(a))
        return out

    # ------------------------------------------------ asset holder votes (phase 1)

    @command('n')
    async def listvoteproposals(self, asset_name='', from_height=0, to_height=None):
        """Asset holder vote proposals from the server's index, in chain order (protocol 1.15)."""
        return await self.network.voting_list_proposals(asset_name, int(from_height),
                                                        int(to_height) if to_height is not None else None)

    @command('n')
    async def getvoteproposal(self, proposal):
        """One proposal: asset, options, heights, quorum, threshold, document hash, official, status."""
        return await self.network.voting_get_proposal(proposal)

    @command('wn')
    async def listvoteballots(self, proposal, wallet: Abstract_Wallet = None):
        """The ballot transactions of a proposal, with "mine" for those signed by this wallet."""
        res = await self.network.voting_get_ballots(proposal)
        for b in res or []:
            b['mine'] = any(wallet.is_mine(a) for a in b.get('holders') or [])
        return res

    async def _deployments(self) -> dict:
        try:
            return await self.network.get_deployments() or {}
        except Exception:
            return {}

    @command('n')
    async def tallyvote(self, proposal, ballots=None):
        """The count of a proposal (the node's auditvote, through the server): every vote with its
        weight and status, the result and tally_hash. ballots: signed ballots, JSON list. When the
        reply carries the tally text, the wallet checks its hash and that its first line names the
        proposal's payload version ("assetvote-tally 2" for version 2): "checked"."""
        from . import asset_vote_count as avc
        if isinstance(ballots, str):
            ballots = json.loads(ballots)
        res = await self.network.voting_get_tally(proposal, ballots or [])
        text = res.get('text') if isinstance(res, dict) else None
        if text:
            prop = await self.network.voting_get_proposal(proposal)
            ok = (not res.get('tally_hash') or avc.tally_hash(text) == res['tally_hash']) and \
                avc.tally_version(text) == int(prop.get('version', 1))
            if not ok:
                raise UserFacingException('the server\'s tally text does not match its hash or the proposal\'s version')
            res['checked'] = True
        return res

    @command('wpn')
    async def castvote(self, proposal, choice, addresses=None, password=None, wallet: Abstract_Wallet = None):
        """Vote on a proposal with ballots on the chain: one transaction signed (ALL) by every
        key-hash and script-hash address of this wallet that held the asset after the snapshot block
        (or the given ones). In a version 2 proposal each token-controlled address the wallet can move
        (it holds enough of its tokens) votes too, with a transaction of its own that spends a coin of
        the address back to it; the token holders cast the same ballot in it. The ballot has the
        proposal's version. choice: the option number from 0, "abstain", or for approval votes a list
        of options. Returns txid (key holders), holders, choice, version and token_controlled
        [{"address", "txid"}]."""
        from . import asset_voting as av
        prop = await self.network.voting_get_proposal(proposal)
        if prop.get('status') not in ('pending', 'open'):
            raise UserFacingException(f'the proposal is {prop.get("status")}')
        c = _vote_choice(prop, choice)
        version = int(prop.get('version', 1))
        snap = self.network.blockchain().get_hash(int(prop['snapshot_height']))
        addrs = addresses.split(',') if isinstance(addresses, str) else addresses
        v2h = (await self._deployments()).get('assets_v2') if version >= 2 else None
        if addrs:
            holders = list(addrs)
        else:
            holders = av.holders_at_snapshot(wallet, prop['asset_name'], int(prop['snapshot_height']), version=version,
                                             assets_v2_height=v2h)
        auth = [a for a in holders if av.is_token_controlled(a)]
        keys = [a for a in holders if a not in auth]
        if auth and version < 2:
            raise UserFacingException('token-controlled addresses vote only in version 2 proposals')
        if not holders:
            raise UserFacingException(f'none of this wallet\'s addresses held {prop["asset_name"]} after block '
                                      f'{prop["snapshot_height"]}')
        res = {'holders': holders, 'choice': c, 'version': version}
        if keys:
            tx, _h = av.make_cast_tx(wallet, prop, snap, c, addresses=keys)
            wallet.sign_transaction(tx, password)
            await self.network.broadcast_transaction(tx)
            wallet.adb.add_transaction(tx)  # its coins are spent: the next ballot must not pick them
            res['txid'] = tx.txid()
        res['token_controlled'] = []
        for a in auth:
            tx = av.make_auth_ballot_tx(wallet, prop, snap, c, a)
            wallet.sign_transaction(tx, password, allow_assetauth=True)
            if not tx.is_complete():
                raise UserFacingException(f'{a}: this wallet can\'t sign for enough of its tokens (co-holders sign '
                                          'with createassetauthtx and the ballot data)')
            await self.network.broadcast_transaction(tx)
            wallet.adb.add_transaction(tx)
            res['token_controlled'].append({'address': a, 'txid': tx.txid()})
        return res

    @command('wp')
    async def signvoteballot(self, proposal, choice, address, sequence=0, snapshot_hash=None, password=None, wallet: Abstract_Wallet = None):
        """A signed (off-chain) ballot of one address, for proposals that take signed ballots."""
        from . import asset_voting as av
        if snapshot_hash is None:
            prop = await self.network.voting_get_proposal(proposal)
            choice = _vote_choice(prop, choice)
            snapshot_hash = self.network.blockchain().get_hash(int(prop['snapshot_height']))
        return av.sign_ballot(wallet, proposal, snapshot_hash, address, int(choice), int(sequence), password)

    @command('wpn')
    async def createvoteproposal(self, asset_name, document_hash, options, end_height=None, snapshot_height=None,
                                 quorum=1000, threshold=5000, approval=False, signed_ballots=False, payload_version=None,
                                 password=None, wallet: Abstract_Wallet = None):
        """Make a proposal (official when this wallet holds the owner token, which goes back to its
        address). Defaults as the node: snapshot at the tip, 43200 blocks of voting, quorum 10%%,
        threshold 50%% (in 1/10000), payload version 2 once assets_v2 is active for the next block
        (token-controlled addresses vote too), else 1 (payload_version sets it; 2 is refused before
        assets_v2)."""
        from . import asset_voting as av
        tip = self.network.get_local_height()
        deps = await self._deployments()
        version = av.default_version(deps, tip + 1) if payload_version is None else int(payload_version)
        if version == 2 and av.default_version(deps, tip + 1) != 2:
            raise UserFacingException('payload version 2 needs assets_v2 active for the next block')
        s = int(snapshot_height) if snapshot_height is not None else tip
        e = int(end_height) if end_height is not None else max(tip + 1, s) + av.VOTE_DELAY + 43200
        tx, official = av.make_proposal_tx(wallet, asset_name, document_hash, int(options), s, e, quorum=int(quorum),
                                           threshold=int(threshold), approval=bool(approval), signed=bool(signed_ballots),
                                           version=version)
        wallet.sign_transaction(tx, password)
        await self.network.broadcast_transaction(tx)
        res = {'proposal': tx.txid(), 'official': official, 'snapshot_height': s, 'end_height': e, 'version': version}
        if version == 2 and signed_ballots:
            res['warnings'] = ['token-controlled holders are in the eligible supply but can\'t sign ballots: with signed '
                               'ballots they can\'t vote']
        return res

    @command('')
    async def decodevotedata(self, hex):
        """A vote proposal or ballot payload (or its OP_RETURN script), decoded."""
        from . import asset_voting as av
        return av.decode_vote_data(bytes.fromhex(hex))

    # ------------------------------------------------ names (phase 1)

    @command('n')
    async def resolvename(self, name):
        """Where a name (ALICE.RVN) points: its record's address if the record counts, else the
        holder of its owner token, with warnings and look-alikes (protocol 1.15 server). The wallet
        checks the owner-token output (SPV) and the record rule itself; "checked" says so."""
        from . import names
        return await names.resolve(self.network, name)

    @command('n')
    async def getnamerecord(self, name):
        """The record of a name and whether it counts (protocol 1.15 server)."""
        from . import names
        return await self.network.name_get_record(names.parse_name(name))

    @command('')
    async def encodenamerecord(self, record):
        """Record object {"address", "xaddr": {CHAIN: address}, "ipfs_hash" or "txid"} to its
        OP_RETURN script and bytes."""
        from . import names
        rec = json.loads(record) if isinstance(record, str) else record
        return {'script': names.record_script(rec).hex(), 'bytes': names.encode_record(rec).hex()}

    @command('')
    async def decodenamerecord(self, data):
        """Record bytes or OP_RETURN script (hex) to the record object."""
        from . import names
        b = bytes.fromhex(data)
        return names.decode_record(names.record_from_script(b) or b)

    @command('wn')
    async def listnames(self, wallet: Abstract_Wallet = None):
        """The names whose owner token this wallet holds, resolved."""
        from . import names
        out = []
        for name in sorted(names.held_names(wallet)):
            try:
                out.append(await names.resolve(self.network, name))
            except Exception as e:
                out.append({'name': name, 'error': str(e)})
        return out

    @command('wpn')
    async def setnamerecord(self, name, record, password=None, wallet: Abstract_Wallet = None):
        """Set a name's record: its owner token goes back to the same address with the record in
        an OP_RETURN (the record counts only that way). record {} clears it."""
        from . import names
        rec = json.loads(record) if isinstance(record, str) else record
        tx = names.make_record_tx(wallet, name, rec or {})
        wallet.sign_transaction(tx, password)
        await self.network.broadcast_transaction(tx)
        return tx.txid()

    @command('wpn')
    async def registername(self, name, to_address=None, password=None, wallet: Abstract_Wallet = None):
        """Register a name: LABEL.RVN with 1 unit, 0 decimals, not reissuable (burn as for any
        root asset), or a sub-name of a name this wallet holds (its owner token goes back to
        where it was, which clears the parent's record: set it again)."""
        from . import names
        tx = names.make_register_tx(wallet, name, to_address=self._resolver(to_address, wallet))
        wallet.sign_transaction(tx, password)
        await self.network.broadcast_transaction(tx)
        return tx.txid()

    # ------------------------------------------------ issuing and updating assets (assets_v2)

    _ISSUE_OPTS = {'units', 'reissuable', 'ipfs_hash', 'permanent_ipfs_hash', 'metadata_mutable', 'remintable',
                   'version', 'change_address', 'to_address', 'broadcast'}

    async def _send_or_return(self, tx, password, wallet, options, extra=None):
        wallet.sign_transaction(tx, password)
        res = dict(extra or {})
        if (options or {}).get('broadcast', True):
            await self.network.broadcast_transaction(tx)
            res['txid'] = tx.txid()
        else:
            res['hex'] = tx.serialize()
            res['txid'] = tx.txid()
        return res if extra else (res['txid'] if 'hex' not in res else res)

    async def _asset_meta(self, asset):
        meta = await self.network.get_asset_metadata(asset)
        if not meta:
            raise UserFacingException(f'{asset} is not an asset the server knows')
        return meta

    @command('wpn')
    async def issue(self, asset, amount, options=None, password=None, wallet: Abstract_Wallet = None):
        """Issue a root or sub-asset (for a sub-asset the parent's owner token goes back where it
        was). options: units (0), reissuable (true), ipfs_hash, permanent_ipfs_hash,
        metadata_mutable, remintable, version (1 or 2; 2 when a v2 feature is used), to_address,
        change_address, broadcast (true). Burns 500 coins (100 for a sub-asset)."""
        from .asset_issue import make_issue_tx
        o = self._opts(options, self._ISSUE_OPTS)
        tx = make_issue_tx(wallet, asset, satoshis(amount), units=int(o.get('units', 0)),
                           reissuable=bool(o.get('reissuable', True)), ipfs=o.get('ipfs_hash', ''),
                           permanent_ipfs=o.get('permanent_ipfs_hash', ''), metadata_mutable=o.get('metadata_mutable'),
                           remintable=o.get('remintable'), version=o.get('version'),
                           to_address=self._resolver(o.get('to_address'), wallet),
                           change_address=self._resolver(o.get('change_address'), wallet))
        return await self._send_or_return(tx, password, wallet, o)

    @command('wpn')
    async def issueunique(self, asset, tags, options=None, password=None, wallet: Abstract_Wallet = None):
        """Issue unique assets ROOT#TAG (tags: a list or comma separated) with the root's owner
        token. options: ipfs_hashes, permanent_ipfs_hashes (lists in the order of the tags),
        metadata_mutable, version, to_address, change_address, broadcast. Burns 5 coins each."""
        from .asset_issue import make_issue_unique_tx
        o = self._opts(options, {'ipfs_hashes', 'permanent_ipfs_hashes', 'metadata_mutable', 'version',
                                 'to_address', 'change_address', 'broadcast'})
        tags = tags if isinstance(tags, list) else [t.strip() for t in str(tags).split(',') if t.strip()]
        tx = make_issue_unique_tx(wallet, asset, tags, ipfs=o.get('ipfs_hashes', ()),
                                  permanent_ipfs=o.get('permanent_ipfs_hashes', ()),
                                  metadata_mutable=bool(o.get('metadata_mutable', False)), version=o.get('version'),
                                  to_address=self._resolver(o.get('to_address'), wallet),
                                  change_address=self._resolver(o.get('change_address'), wallet))
        return await self._send_or_return(tx, password, wallet, o)

    @command('wpn')
    async def reissue(self, asset, amount, options=None, password=None, wallet: Abstract_Wallet = None):
        """Create more of an asset whose owner token this wallet holds (operation 1, or the legacy
        reissue on a version 1 record). options: reissuable, new_units, ipfs_hash,
        permanent_ipfs_hash, metadata_mutable, remintable, version, to_address, change_address,
        broadcast. Burns 100 coins."""
        from .asset_issue import make_reissue_tx
        o = self._opts(options, {'reissuable', 'new_units', 'ipfs_hash', 'permanent_ipfs_hash', 'metadata_mutable',
                                 'remintable', 'version', 'to_address', 'change_address', 'broadcast'})
        meta = await self._asset_meta(asset)
        tx = make_reissue_tx(wallet, asset, satoshis(amount), meta, reissuable=o.get('reissuable'),
                             new_units=o.get('new_units'), ipfs=o.get('ipfs_hash', ''),
                             permanent_ipfs=o.get('permanent_ipfs_hash', ''), metadata_mutable=o.get('metadata_mutable'),
                             remintable=o.get('remintable'), version=o.get('version'),
                             to_address=self._resolver(o.get('to_address'), wallet),
                             change_address=self._resolver(o.get('change_address'), wallet))
        return await self._send_or_return(tx, password, wallet, o)

    @command('wpn')
    async def updatemetadata(self, asset, options=None, password=None, wallet: Abstract_Wallet = None):
        """Set a new metadata hash, the permanent hash (once, never changed afterwards) or clear
        flags of an asset whose owner token this wallet holds (operation 2). options: ipfs_hash,
        permanent_ipfs_hash, metadata_mutable, remintable, reissuable (false clears them),
        change_address, broadcast. Burns 1 coin."""
        from .asset_issue import make_updatemetadata_tx
        o = self._opts(options, {'ipfs_hash', 'permanent_ipfs_hash', 'metadata_mutable', 'remintable', 'reissuable',
                                 'change_address', 'broadcast'})
        meta = await self._asset_meta(asset)
        tx = make_updatemetadata_tx(wallet, asset, meta, ipfs=o.get('ipfs_hash', ''),
                                    permanent_ipfs=o.get('permanent_ipfs_hash', ''),
                                    metadata_mutable=o.get('metadata_mutable'), remintable=o.get('remintable'),
                                    reissuable=o.get('reissuable'),
                                    change_address=self._resolver(o.get('change_address'), wallet))
        return await self._send_or_return(tx, password, wallet, o)

    @command('wpn')
    async def remint(self, asset, amount, options=None, password=None, wallet: Abstract_Wallet = None):
        """Re-create units that holders sent to the burn-mint address (operation 3), up to the
        asset's currently burned amount. options: to_address, change_address, remintable (true;
        false clears it), broadcast. Burns 0.1 coin."""
        from .asset_issue import make_remint_tx
        o = self._opts(options, {'to_address', 'change_address', 'remintable', 'broadcast'})
        meta = await self._asset_meta(asset)
        tx = make_remint_tx(wallet, asset, satoshis(amount), meta, remintable=bool(o.get('remintable', True)),
                            to_address=self._resolver(o.get('to_address'), wallet),
                            change_address=self._resolver(o.get('change_address'), wallet))
        return await self._send_or_return(tx, password, wallet, o)

    @command('wpn')
    async def issuemineable(self, asset, amount, per_block, options=None, password=None, wallet: Abstract_Wallet = None):
        """Register a mineable asset &NAME: amount in all, per_block per payout, every nth_block
        blocks, claimed by miners in coinbases. The owner token of NAME (and of its root for a
        sub-asset) is spent and sent back. options: nth_block (10), units (0), fund_amount (0,
        per payout to the holder of the owner token), ipfs_hash, change_address, broadcast.
        Burns max(500, amount / per_block) coins."""
        from .asset_issue import make_mineable_tx, mineable_cost
        o = self._opts(options, {'nth_block', 'units', 'fund_amount', 'ipfs_hash', 'change_address', 'broadcast'})
        total, pb = satoshis(amount), satoshis(per_block)
        tx = make_mineable_tx(wallet, asset, total, pb, nth_block=int(o.get('nth_block', 10)),
                              units=int(o.get('units', 0)), fund_amount=satoshis(o.get('fund_amount', 0)),
                              ipfs=o.get('ipfs_hash', ''),
                              change_address=self._resolver(o.get('change_address'), wallet))
        return await self._send_or_return(tx, password, wallet, o,
                                          {'cost': format_satoshis(mineable_cost(total, pb))})

    @command('wpn')
    async def issuevotetoken(self, source, part, options_count, end_height, options=None, password=None,
                             wallet: Abstract_Wallet = None):
        """Register a vote token BASE^PART on a source (base, $base, base# or &base) with
        options_count options, open until end_height; the owner token base! is spent and sent
        back. options: snapshot_height (0: the block of the registration), document_hash,
        ratio ("1:1"), units, quorum (1000), threshold (5000), proposal_txid, change_address,
        broadcast. Burns 100 coins. Returns txid, name and the tally addresses."""
        from .asset_issue import make_vote_token_tx
        from .vote_vault import vote_tally_address
        o = self._opts(options, {'snapshot_height', 'document_hash', 'ratio', 'units', 'quorum', 'threshold',
                                 'proposal_txid', 'change_address', 'broadcast'})
        units = o.get('units')
        if units is None:
            base = source.lstrip('$&').rstrip('#')
            units = 0 if source.endswith('#') else int((await self._asset_meta(base)).get('divisions', 0))
        n = int(options_count)
        tx = make_vote_token_tx(wallet, source, part, n, int(end_height), snapshot_height=int(o.get('snapshot_height', 0)),
                                units=int(units), ratio=o.get('ratio', '1:1'), quorum=int(o.get('quorum', 1000)),
                                threshold=int(o.get('threshold', 5000)), document=o.get('document_hash', ''),
                                proposal_txid=o.get('proposal_txid', ''),
                                change_address=self._resolver(o.get('change_address'), wallet))
        name = f"{source.lstrip('$&').rstrip('#')}^{part}"
        return await self._send_or_return(tx, password, wallet, o, {
            'name': name, 'tally_addresses': [vote_tally_address(name, i) for i in range(n)]})

    @command('wpn')
    async def issuevault(self, asset, amount, fund, options=None, password=None, wallet: Abstract_Wallet = None):
        """Issue a vault asset ^NAME with the owner token NAME!: amount units backed by fund coins
        in escrow. options: units (0), reserve (0), to_address, change_address, remintable (true),
        unmelt_by_vote, zero_remint_by_vote, terms_by_vote, metadata_mutable (false), ipfs_hash,
        period (1440), rate (parts per 10^9 per period) or rate_percent, fixed (coin per period),
        interest_address, quorum_min (5000), threshold_min (5001), broadcast. Burns 500 coins
        (100 for a sub-asset base)."""
        from .asset_issue import make_vault_issue_tx
        o = self._opts(options, {'units', 'reserve', 'to_address', 'change_address', 'remintable', 'unmelt_by_vote',
                                 'zero_remint_by_vote', 'terms_by_vote', 'metadata_mutable', 'ipfs_hash', 'period',
                                 'rate', 'rate_percent', 'fixed', 'interest_address', 'quorum_min', 'threshold_min',
                                 'broadcast'})
        rate = int(o.get('rate', 0))
        if 'rate_percent' in o:
            rate = int(to_decimal(o['rate_percent']) * 10_000_000)
        fixed = satoshis(o.get('fixed', 0))
        tx = make_vault_issue_tx(wallet, asset, satoshis(amount), satoshis(fund), units=int(o.get('units', 0)),
                                 reserve=satoshis(o.get('reserve', 0)),
                                 to_address=self._resolver(o.get('to_address'), wallet),
                                 change_address=self._resolver(o.get('change_address'), wallet),
                                 remintable=bool(o.get('remintable', True)),
                                 unmelt_by_vote=bool(o.get('unmelt_by_vote', False)),
                                 zero_remint_by_vote=bool(o.get('zero_remint_by_vote', False)),
                                 terms_by_vote=bool(o.get('terms_by_vote', False)),
                                 metadata_mutable=bool(o.get('metadata_mutable', False)), ipfs=o.get('ipfs_hash', ''),
                                 period=int(o.get('period', 1440)), rate=rate, fixed=fixed,
                                 interest_address=o.get('interest_address'),
                                 quorum_min=int(o.get('quorum_min', 5000)),
                                 threshold_min=int(o.get('threshold_min', 5001)))
        return await self._send_or_return(tx, password, wallet, o)

    @command('')
    async def getburnaddresses(self):
        """The burn addresses of this chain (assets_v2 13.1)."""
        from .asset_issue import burn_addresses
        return burn_addresses()

    # ------------------------------------------------ token-controlled addresses (P2AH)

    @command('w')
    async def addassetauthaddress(self, nrequired, owner_assets, wallet: Abstract_Wallet = None):
        """Watch the token-controlled address that nrequired of owner_assets (owner tokens NAME!
        or unique assets ROOT#TAG, a list or comma separated) control. The preimage is not in the
        seed: back it up (it is in the result). The 1-of-1 address of every token the wallet holds
        is watched without this."""
        from . import assetauth
        names = owner_assets if isinstance(owner_assets, list) else [n.strip() for n in str(owner_assets).split(',') if n.strip()]
        return assetauth.add_address(wallet, int(nrequired), names)

    @command('w')
    async def listassetauthaddresses(self, wallet: Abstract_Wallet = None):
        """Token-controlled addresses this wallet knows: threshold, names, which of them the
        wallet holds, balance."""
        from . import assetauth
        known = assetauth.watch(wallet)
        res = []
        for a, pre in known.items():
            d = assetauth.describe(wallet, a, pre)
            d['balance'] = {k: str(to_decimal(v) / COIN) for k, v in d['balance'].items()}
            res.append(d)
        return res

    @command('w')
    async def listassetauthutxos(self, address, wallet: Abstract_Wallet = None):
        """Coins and assets at a token-controlled address this wallet knows."""
        from . import assetauth
        assetauth.watch(wallet)
        return [{'txid': c.prevout.txid.hex(), 'vout': c.prevout.out_idx, 'asset': c.asset,
                 'amount': str(to_decimal(c.value_sats(asset_aware=True)) / COIN), 'height': c.block_height}
                for c in assetauth.utxos(wallet, address)]

    @command('w')
    async def getassetauthinfo(self, address_or_preimage, wallet: Abstract_Wallet = None):
        """Threshold, names, hash and address of a token-controlled address given by its preimage
        (hex), or of a known one of this wallet given by its address."""
        from . import assetauth
        x = str(address_or_preimage)
        try:
            pre = bytes.fromhex(x)
        except ValueError:
            pre = None
        if pre is None:
            pre = assetauth.preimage_of(wallet, x)
        info = assetauth.preimage_info(pre)
        return {'address': info['address'], 'required': info['m'], 'names': info['names'],
                'hash': info['hash160'].hex(), 'preimage': pre.hex(),
                'scriptPubKey': bitcoin.address_to_script(info['address'])}

    def _assetauth_outputs(self, outputs, wallet):
        from .transaction import PartialTxOutput
        if isinstance(outputs, str):
            outputs = json.loads(outputs, parse_float=lambda x: str(to_decimal(x)))
        if isinstance(outputs, dict):
            outputs = list(outputs.items())
        res = []
        for address, amount in outputs:
            address = self._resolver(address, wallet)
            if isinstance(amount, dict):
                for asset, n in (amount.get('transfer') or {}).items():
                    res.append(PartialTxOutput.from_address_and_value(address, satoshis(n), asset=asset))
                if set(amount) - {'transfer'}:
                    raise UserFacingException('an output is an amount or {"transfer": {ASSET: amount}}')
            else:
                res.append(PartialTxOutput.from_address_and_value(address, satoshis(amount)))
        return res

    async def _assetauth_build(self, from_address, outputs, options, wallet):
        from . import assetauth
        options = dict(options or {})
        assetauth.watch(wallet)
        roots = {}
        for name, op in (options.get('roots') or {}).items():
            if isinstance(op, str):
                txid, vout = op.split(':')
            else:
                txid, vout = op['txid'], op['vout']
            roots[name] = await assetauth.fetch_root(self.network, txid, int(vout))
        fee_from = options.get('fee_from', 'address')
        fee_from = 'wallet' if fee_from == 'wallet' else 'address'
        tx = assetauth.build_spend(wallet, from_address, self._assetauth_outputs(outputs, wallet), roots=roots,
                                   fee_from=fee_from, fee=options.get('fee'),
                                   root_change=options.get('root_change', 'fresh'),
                                   token_outputs=options.get('token_outputs'))
        tx._assetauth_consented = True  # the wallet built it at the user's request
        return tx

    @command('wpn')
    async def spendassetauth(self, from_address, outputs, options=None, password=None, wallet: Abstract_Wallet = None):
        """Spend from a token-controlled address with the tokens this wallet holds. outputs:
        {address: amount or {"transfer": {ASSET: amount}}}. options: fee_from ("token-controlled
        address", default, or "wallet"), root_change ("fresh" or "same"), token_outputs {name:
        address}, fee, broadcast (default true), roots {name: "txid:vout"} for tokens of other
        holders (then the result is a PSBT for them to sign, as createassetauthtx)."""
        tx = await self._assetauth_build(from_address, outputs, options, wallet)
        wallet.sign_transaction(tx, password, allow_assetauth=True)
        if not tx.is_complete():
            return {'complete': False, 'psbt': tx.serialize()}
        tx.finalize_psbt()
        if (options or {}).get('broadcast', True):
            await self.network.broadcast_transaction(tx)
        return {'complete': True, 'txid': tx.txid(), 'hex': tx.serialize()}

    @command('wpn')
    async def createassetauthtx(self, from_address, outputs, options=None, password=None, wallet: Abstract_Wallet = None):
        """A PSBT spending from a token-controlled address, with the preimage and every authorising
        token as an input: the wallet's own tokens (signed unless options sign is false) and the
        others' given in options roots {name: "txid:vout"}, which their holders sign
        (signtransaction with allow_assetauth, or the node's walletprocesspsbt). Other options as
        spendassetauth."""
        tx = await self._assetauth_build(from_address, outputs, options, wallet)
        if (options or {}).get('sign', True):
            wallet.sign_transaction(tx, password, allow_assetauth=True)
        from . import assetauth
        return {'psbt': tx.serialize(), 'complete': tx.is_complete(),
                'token_controlled_inputs': assetauth.token_controlled_inputs(tx)}

    @command('w')
    async def decodeassetauthtx(self, tx, wallet: Abstract_Wallet = None):
        """The token-controlled inputs of a transaction or PSBT, with names, threshold and whether
        they are authorised, and what signing it with this wallet would authorise."""
        from . import assetauth
        tx = tx_from_any(tx)
        tx.add_info_from_wallet(wallet)
        return {'token_controlled_inputs': assetauth.token_controlled_inputs(tx),
                'consent_needed': assetauth.consent_lines(wallet, tx)}

    @command('n')
    async def getaddressbalance(self, address):
        """Return the balance of any address. Note: This is a walletless
        server query, results are not checked by SPV.
        """
        sh = bitcoin.address_to_scripthash(address)
        out = await self.network.get_balance_for_scripthash(sh)
        out["confirmed"] =  str(to_decimal(out["confirmed"])/COIN)
        out["unconfirmed"] =  str(to_decimal(out["unconfirmed"])/COIN)
        return out

    @command('n')
    async def getmerkle(self, txid, height):
        """Get Merkle branch of a transaction included in a block. Electrum
        uses this to verify transactions (Simple Payment Verification)."""
        return await self.network.get_merkle_for_transaction(txid, int(height))

    @command('n')
    async def getservers(self):
        """Return the list of known servers (candidates for connecting)."""
        return self.network.get_servers()

    @command('')
    async def version(self):
        """Return the version of Electrum."""
        return ELECTRUM_VERSION

    @command('')
    async def version_info(self):
        """Return information about dependencies, such as their version and path."""
        ret = {
            "electrum.version": ELECTRUM_VERSION,
            "electrum.path": os.path.dirname(os.path.realpath(__file__)),
            "python.version": sys.version,
            "python.path": sys.executable,
        }
        # add currently running GUI
        if self.daemon and self.daemon.gui_object:
            ret.update(self.daemon.gui_object.version_info())
        # always add Qt GUI, so we get info even when running this from CLI
        try:
            from .gui.qt import ElectrumGui as QtElectrumGui
            ret.update(QtElectrumGui.version_info())
        except GuiImportError:
            pass
        # Add shared libs (.so/.dll), and non-pure-python dependencies.
        # Such deps can be installed in various ways - often via the Linux distro's pkg manager,
        # instead of using pip, hence it is useful to list them for debugging.
        from . import ecc_fast
        ret.update(ecc_fast.version_info())
        from . import qrscanner
        ret.update(qrscanner.version_info())
        ret.update(DeviceMgr.version_info())
        ret.update(crypto.version_info())
        # add some special cases
        import aiohttp
        ret["aiohttp.version"] = aiohttp.__version__
        import aiorpcx
        ret["aiorpcx.version"] = aiorpcx._version_str
        import certifi
        ret["certifi.version"] = certifi.__version__
        import dns
        ret["dnspython.version"] = dns.__version__

        return ret

    @command('w')
    async def unlock(self, password=None, wallet: Abstract_Wallet = None):
        """Unlock the wallet. The wallet password will be stored in memory"""
        wallet.unlock(password)
        return "wallet unlocked" if password else "wallet locked"

    @command('w')
    async def getmpk(self, wallet: Abstract_Wallet = None):
        """Get master public key. Return your wallet\'s master public key"""
        return wallet.get_master_public_key()

    @command('wp')
    async def getmasterprivate(self, password=None, wallet: Abstract_Wallet = None):
        """Get master private key. Return your wallet\'s master private key"""
        return str(wallet.keystore.get_master_private_key(password))

    @command('')
    async def convert_xkey(self, xkey, xtype):
        """Convert xtype of a master key. e.g. xpub -> ypub"""
        try:
            node = BIP32Node.from_xkey(xkey)
        except Exception:
            raise Exception('xkey should be a master public/private key')
        return node._replace(xtype=xtype).to_xkey()

    @command('wp')
    async def getseed(self, password=None, wallet: Abstract_Wallet = None):
        """Get seed phrase. Print the generation seed of your wallet."""
        s = wallet.get_seed(password)
        return s

    @command('wp')
    async def importprivkey(self, privkey, password=None, wallet: Abstract_Wallet = None):
        """Import a private key."""
        if not wallet.can_import_privkey():
            return "Error: This type of wallet cannot import private keys. Try to create a new wallet with that key."
        try:
            addr = wallet.import_private_key(privkey, password)
            out = "Keypair imported: " + addr
        except Exception as e:
            out = "Error: " + repr(e)
        return out

    def _resolver(self, x, wallet):
        if x is None:
            return None
        out = wallet.contacts.resolve(x)
        if out.get('type') == 'openalias' and self.nocheck is False and out.get('validated') is False:
            raise Exception('cannot verify alias', x)
        return out['address']

    @command('n')
    async def sweep(self, privkey, destination, fee=None, nocheck=False, imax=100):
        """Sweep private keys. Returns a transaction that spends UTXOs from
        privkey to a destination address. The transaction is not
        broadcasted."""
        from .wallet import sweep
        tx_fee = satoshis(fee)
        privkeys = privkey.split()
        self.nocheck = nocheck
        #dest = self._resolver(destination)
        tx = await sweep(
            privkeys,
            network=self.network,
            config=self.config,
            to_address=destination,
            fee=tx_fee,
            imax=imax,
        )
        return tx.serialize() if tx else None

    @command('wp')
    async def signmessage(self, address, message, password=None, wallet: Abstract_Wallet = None):
        """Sign a message with a key. Use quotes if your message contains
        whitespaces"""
        sig = wallet.sign_message(address, message, password)
        return base64.b64encode(sig).decode('ascii')

    @command('')
    async def verifymessage(self, address, signature, message):
        """Verify a signature."""
        sig = base64.b64decode(signature)
        message = util.to_bytes(message)
        return ecc.verify_message_with_address(address, sig, message)

    @command('wp')
    async def payto(self, destination, amount, fee=None, feerate=None, from_addr=None, from_coins=None, change_addr=None,
                    nocheck=False, unsigned=False, rbf=True, password=None, locktime=None, addtransaction=False,
                    asset=None, expected_address=None, wallet: Abstract_Wallet = None):
        """Create a transaction. With --asset, amount is in units of that asset (a toll the
        asset carries is added as coin outputs to its holder). The destination may be a name
        (ALICE.RVN): it is resolved, checked, and used only if it resolves to expected_address."""
        self.nocheck = nocheck
        from . import names as _names
        sent_name = None
        if destination and _names.looks_like_name(destination):
            res = await _names.resolve_for_send(self.network, wallet, destination, expected_address)
            sent_name, destination = res['name'], res['address']
        tx_fee = satoshis(fee)
        domain_addr = from_addr.split(',') if from_addr else None
        domain_coins = from_coins.split(',') if from_coins else None
        change_addr = self._resolver(change_addr, wallet)
        domain_addr = None if domain_addr is None else map(self._resolver, domain_addr, repeat(wallet))
        amount_sat = satoshis_or_max(amount)
        if asset:
            if parse_max_spend(amount_sat):
                raise UserFacingException('use an amount, not max, for an asset')
            outputs = [PartialTxOutput.from_address_and_value(destination, amount_sat, asset=asset)]
        else:
            outputs = [PartialTxOutput.from_address_and_value(destination, amount_sat)]
        tx = wallet.create_transaction(
            outputs,
            fee=tx_fee,
            feerate=feerate,
            change_addr=change_addr,
            domain_addr=domain_addr,
            domain_coins=domain_coins,
            unsigned=unsigned,
            rbf=rbf,
            password=password,
            locktime=locktime)
        result = tx.serialize()
        if sent_name:
            _names.remember_send(wallet, tx.txid(), sent_name, destination)
        if addtransaction:
            await self.addtransaction(result, wallet=wallet)
        return result

    @command('wp')
    async def paytomany(self, outputs, fee=None, feerate=None, from_addr=None, from_coins=None, change_addr=None,
                        nocheck=False, unsigned=False, rbf=True, password=None, locktime=None, addtransaction=False, wallet: Abstract_Wallet = None):
        """Create a multi-output transaction. """
        self.nocheck = nocheck
        tx_fee = satoshis(fee)
        domain_addr = from_addr.split(',') if from_addr else None
        domain_coins = from_coins.split(',') if from_coins else None
        change_addr = self._resolver(change_addr, wallet)
        domain_addr = None if domain_addr is None else map(self._resolver, domain_addr, repeat(wallet))
        final_outputs = []
        for address, amount in outputs:
            address = self._resolver(address, wallet)
            amount_sat = satoshis_or_max(amount)
            final_outputs.append(PartialTxOutput.from_address_and_value(address, amount_sat))
        tx = wallet.create_transaction(
            final_outputs,
            fee=tx_fee,
            feerate=feerate,
            change_addr=change_addr,
            domain_addr=domain_addr,
            domain_coins=domain_coins,
            unsigned=unsigned,
            rbf=rbf,
            password=password,
            locktime=locktime)
        result = tx.serialize()
        if addtransaction:
            await self.addtransaction(result, wallet=wallet)
        return result

    @command('w')
    async def onchain_history(self, year=None, show_addresses=False, show_fiat=False, wallet: Abstract_Wallet = None,
                              from_height=None, to_height=None):
        """Wallet onchain history. Returns the transaction history of your wallet."""
        kwargs = {
            'show_addresses': show_addresses,
            'from_height': from_height,
            'to_height': to_height,
        }
        if year:
            import time
            start_date = datetime.datetime(year, 1, 1)
            end_date = datetime.datetime(year+1, 1, 1)
            kwargs['from_timestamp'] = time.mktime(start_date.timetuple())
            kwargs['to_timestamp'] = time.mktime(end_date.timetuple())
        if show_fiat:
            from .exchange_rate import FxThread
            kwargs['fx'] = self.daemon.fx if self.daemon else FxThread(config=self.config)

        return json_normalize(wallet.get_detailed_history(**kwargs))

    @command('wp')
    async def bumpfee(self, tx, new_fee_rate, from_coins=None, decrease_payment=False, password=None, unsigned=False, wallet: Abstract_Wallet = None):
        """Bump the fee for an unconfirmed transaction.
        'tx' can be either a raw hex tx or a txid. If txid, the corresponding tx must already be part of the wallet history.
        """
        if is_hash256_str(tx):  # txid
            tx = wallet.db.get_transaction(tx)
            if tx is None:
                raise Exception("Transaction not in wallet.")
        else:  # raw tx
            try:
                tx = Transaction(tx)
                tx.deserialize()
            except transaction.SerializationError as e:
                raise Exception(f"Failed to deserialize transaction: {e}") from e
        domain_coins = from_coins.split(',') if from_coins else None
        coins = wallet.get_spendable_coins(None)
        if domain_coins is not None:
            coins = [coin for coin in coins if (coin.prevout.to_str() in domain_coins)]
        tx.add_info_from_wallet(wallet)
        await tx.add_info_from_network(self.network)
        new_tx = wallet.bump_fee(
            tx=tx,
            txid=tx.txid(),
            coins=coins,
            decrease_payment=decrease_payment,
            new_fee_rate=new_fee_rate)
        if not unsigned:
            wallet.sign_transaction(new_tx, password)
        return new_tx.serialize()

    @command('wl')
    async def lightning_history(self, show_fiat=False, wallet: Abstract_Wallet = None):
        """ lightning history """
        lightning_history = wallet.lnworker.get_history() if wallet.lnworker else []
        return json_normalize(lightning_history)

    @command('w')
    async def setlabel(self, key, label, wallet: Abstract_Wallet = None):
        """Assign a label to an item. Item may be a bitcoin address or a
        transaction ID"""
        wallet.set_label(key, label)

    @command('w')
    async def listcontacts(self, wallet: Abstract_Wallet = None):
        """Show your list of contacts"""
        return wallet.contacts

    @command('w')
    async def getalias(self, key, wallet: Abstract_Wallet = None):
        """Retrieve alias. Lookup in your list of contacts, and for an OpenAlias DNS record."""
        return wallet.contacts.resolve(key)

    @command('w')
    async def searchcontacts(self, query, wallet: Abstract_Wallet = None):
        """Search through contacts, return matching entries. """
        results = {}
        for key, value in wallet.contacts.items():
            if query.lower() in key.lower():
                results[key] = value
        return results

    @command('w')
    async def listaddresses(self, receiving=False, change=False, labels=False, frozen=False, unused=False, funded=False, balance=False, wallet: Abstract_Wallet = None):
        """List wallet addresses. Returns the list of all addresses in your wallet. Use optional arguments to filter the results."""
        out = []
        for addr in wallet.get_addresses():
            if frozen and not wallet.is_frozen_address(addr):
                continue
            if receiving and wallet.is_change(addr):
                continue
            if change and not wallet.is_change(addr):
                continue
            if unused and wallet.adb.is_used(addr):
                continue
            if funded and wallet.adb.is_empty(addr):
                continue
            item = addr
            if labels or balance:
                item = (item,)
            if balance:
                item += (format_satoshis(sum(wallet.get_addr_balance(addr))),)
            if labels:
                item += (repr(wallet.get_label_for_address(addr)),)
            out.append(item)
        return out

    @command('n')
    async def gettransaction(self, txid, wallet: Abstract_Wallet = None):
        """Retrieve a transaction. """
        tx = None
        if wallet:
            tx = wallet.db.get_transaction(txid)
        if tx is None:
            raw = await self.network.get_transaction(txid)
            if raw:
                tx = Transaction(raw)
            else:
                raise Exception("Unknown transaction")
        if tx.txid() != txid:
            raise Exception("Mismatching txid")
        return tx.serialize()

    @command('')
    async def encrypt(self, pubkey, message) -> str:
        """Encrypt a message with a public key. Use quotes if the message contains whitespaces."""
        if not is_hex_str(pubkey):
            raise Exception(f"pubkey must be a hex string instead of {repr(pubkey)}")
        try:
            message = to_bytes(message)
        except TypeError:
            raise Exception(f"message must be a string-like object instead of {repr(message)}")
        public_key = ecc.ECPubkey(bfh(pubkey))
        encrypted = public_key.encrypt_message(message)
        return encrypted.decode('utf-8')

    @command('wp')
    async def decrypt(self, pubkey, encrypted, password=None, wallet: Abstract_Wallet = None) -> str:
        """Decrypt a message encrypted with a public key."""
        if not is_hex_str(pubkey):
            raise Exception(f"pubkey must be a hex string instead of {repr(pubkey)}")
        if not isinstance(encrypted, (str, bytes, bytearray)):
            raise Exception(f"encrypted must be a string-like object instead of {repr(encrypted)}")
        decrypted = wallet.decrypt_message(pubkey, encrypted, password)
        return decrypted.decode('utf-8')

    @command('w')
    async def get_request(self, request_id, wallet: Abstract_Wallet = None):
        """Returns a payment request"""
        r = wallet.get_request(request_id)
        if not r:
            raise Exception("Request not found")
        return wallet.export_request(r)

    @command('w')
    async def get_invoice(self, invoice_id, wallet: Abstract_Wallet = None):
        """Returns an invoice (request for outgoing payment)"""
        r = wallet.get_invoice(invoice_id)
        if not r:
            raise Exception("Request not found")
        return wallet.export_invoice(r)

    #@command('w')
    #async def ackrequest(self, serialized):
    #    """<Not implemented>"""
    #    pass

    def _filter_invoices(self, _list, wallet, pending, expired, paid):
        if pending:
            f = PR_UNPAID
        elif expired:
            f = PR_EXPIRED
        elif paid:
            f = PR_PAID
        else:
            f = None
        if f is not None:
            _list = [x for x in _list if f == wallet.get_invoice_status(x)]
        return _list

    @command('w')
    async def list_requests(self, pending=False, expired=False, paid=False, wallet: Abstract_Wallet = None):
        """Returns the list of incoming payment requests saved in the wallet."""
        l = wallet.get_sorted_requests()
        l = self._filter_invoices(l, wallet, pending, expired, paid)
        return [wallet.export_request(x) for x in l]

    @command('w')
    async def list_invoices(self, pending=False, expired=False, paid=False, wallet: Abstract_Wallet = None):
        """Returns the list of invoices (requests for outgoing payments) saved in the wallet."""
        l = wallet.get_invoices()
        l = self._filter_invoices(l, wallet, pending, expired, paid)
        return [wallet.export_invoice(x) for x in l]

    @command('w')
    async def createnewaddress(self, wallet: Abstract_Wallet = None):
        """Create a new receiving address, beyond the gap limit of the wallet"""
        return wallet.create_new_address(False)

    @command('wp')
    async def getnewaddress(self, address_type='legacy', password=None, wallet: Abstract_Wallet = None):
        """A receiving address not handed out before. address_type: legacy (the wallet's own
        kind), pq (post-quantum, bech32m, witness v2) or pq-p2sh (a PQ program wrapped in P2SH,
        which can also hold assets). PQ addresses need a wallet with seed words and pq_v2 active."""
        if address_type in ('pq', 'pq-p2sh'):
            return wallet.create_new_pq_address(password, wrapped=(address_type == 'pq-p2sh'))
        if address_type != 'legacy':
            raise UserFacingException(f'unknown address_type {address_type!r} (legacy, pq or pq-p2sh)')
        addr = wallet.get_unused_address()
        return addr if addr is not None else wallet.create_new_address(False)

    @command('w')
    async def changegaplimit(self, new_limit, iknowwhatimdoing=False, wallet: Abstract_Wallet = None):
        """Change the gap limit of the wallet."""
        if not iknowwhatimdoing:
            raise Exception("WARNING: Are you SURE you want to change the gap limit?\n"
                            "It makes recovering your wallet from seed difficult!\n"
                            "Please do your research and make sure you understand the implications.\n"
                            "Typically only merchants and power users might want to do this.\n"
                            "To proceed, try again, with the --iknowwhatimdoing option.")
        if not isinstance(wallet, Deterministic_Wallet):
            raise Exception("This wallet is not deterministic.")
        return wallet.change_gap_limit(new_limit)

    @command('wn')
    async def getminacceptablegap(self, wallet: Abstract_Wallet = None):
        """Returns the minimum value for gap limit that would be sufficient to discover all
        known addresses in the wallet.
        """
        if not isinstance(wallet, Deterministic_Wallet):
            raise Exception("This wallet is not deterministic.")
        if not wallet.is_up_to_date():
            raise NotSynchronizedException("Wallet not fully synchronized.")
        return wallet.min_acceptable_gap()

    @command('w')
    async def getunusedaddress(self, wallet: Abstract_Wallet = None):
        """Returns the first unused address of the wallet, or None if all addresses are used.
        An address is considered as used if it has received a transaction, or if it is used in a payment request."""
        return wallet.get_unused_address()

    @command('w')
    async def add_request(self, amount, asset: str = None, memo='', expiry=3600, force=False, wallet: Abstract_Wallet = None):
        """Create a payment request, using the first unused address of the wallet.
        The address will be considered as used after this operation.
        If no payment is received, the address will be considered as unused if the payment request is deleted from the wallet."""
        addr = wallet.get_unused_address()
        if addr is None:
            if force:
                addr = wallet.create_new_address(False)
            else:
                return False
        amount = satoshis(amount)
        expiry = int(expiry) if expiry else None
        key = wallet.create_request(amount, asset, memo, expiry, addr)
        req = wallet.get_request(key)
        return wallet.export_request(req)

    @command('w')
    async def addtransaction(self, tx, wallet: Abstract_Wallet = None):
        """ Add a transaction to the wallet history """
        tx = Transaction(tx)
        if not wallet.adb.add_transaction(tx):
            return False
        wallet.save_db()
        return tx.txid()

    @command('w')
    async def delete_request(self, request_id, wallet: Abstract_Wallet = None):
        """Remove an incoming payment request"""
        return wallet.delete_request(request_id)

    @command('w')
    async def delete_invoice(self, invoice_id, wallet: Abstract_Wallet = None):
        """Remove an outgoing payment invoice"""
        return wallet.delete_invoice(invoice_id)

    @command('w')
    async def clear_requests(self, wallet: Abstract_Wallet = None):
        """Remove all payment requests"""
        wallet.clear_requests()
        return True

    @command('w')
    async def clear_invoices(self, wallet: Abstract_Wallet = None):
        """Remove all invoices"""
        wallet.clear_invoices()
        return True

    @command('n')
    async def notify(self, address: str, URL: Optional[str]):
        """Watch an address. Every time the address changes, a http POST is sent to the URL.
        Call with an empty URL to stop watching an address.
        """
        if not hasattr(self, "_notifier"):
            self._notifier = Notifier(self.network)
        if URL:
            await self._notifier.start_watching_addr(address, URL)
        else:
            await self._notifier.stop_watching_addr(address)
        return True

    @command('wn')
    async def is_synchronized(self, wallet: Abstract_Wallet = None):
        """ return wallet synchronization status """
        return wallet.is_up_to_date()

    @command('n')
    async def getfeerate(self, fee_method=None, fee_level=None):
        """Return current suggested fee rate (in sat/kvByte), according to config
        settings or supplied parameters.
        """
        if fee_method is None:
            dyn, mempool = None, None
        elif fee_method.lower() == 'static':
            dyn, mempool = False, False
        elif fee_method.lower() == 'eta':
            dyn, mempool = True, False
        elif fee_method.lower() == 'mempool':
            dyn, mempool = True, True
        else:
            raise Exception('Invalid fee estimation method: {}'.format(fee_method))
        if fee_level is not None:
            fee_level = to_decimal(fee_level)
        return self.config.fee_per_kb(dyn=dyn, mempool=mempool, fee_level=fee_level)

    @command('w')
    async def removelocaltx(self, txid, wallet: Abstract_Wallet = None):
        """Remove a 'local' transaction from the wallet, and its dependent
        transactions.
        """
        if not is_hash256_str(txid):
            raise Exception(f"{repr(txid)} is not a txid")
        height = wallet.adb.get_tx_height(txid).height
        if height != TX_HEIGHT_LOCAL:
            raise Exception(f'Only local transactions can be removed. '
                            f'This tx has height: {height} != {TX_HEIGHT_LOCAL}')
        wallet.adb.remove_transaction(txid)
        wallet.save_db()

    @command('wn')
    async def get_tx_status(self, txid, wallet: Abstract_Wallet = None):
        """Returns some information regarding the tx. For now, only confirmations.
        The transaction must be related to the wallet.
        """
        if not is_hash256_str(txid):
            raise Exception(f"{repr(txid)} is not a txid")
        if not wallet.db.get_transaction(txid):
            raise Exception("Transaction not in wallet.")
        info = wallet.adb.get_tx_height(txid)
        return {
            "confirmations": info.conf,
            "chainlocked": info.chainlocked,
        }

    @command('')
    async def help(self):
        # for the python console
        return sorted(known_commands.keys())

    # lightning network commands
    @command('wnl')
    async def add_peer(self, connection_string, timeout=20, gossip=False, wallet: Abstract_Wallet = None):
        lnworker = self.network.lngossip if gossip else wallet.lnworker
        await lnworker.add_peer(connection_string)
        return True

    @command('wnl')
    async def list_peers(self, gossip=False, wallet: Abstract_Wallet = None):
        lnworker = self.network.lngossip if gossip else wallet.lnworker
        return [{
            'node_id':p.pubkey.hex(),
            'address':p.transport.name(),
            'initialized':p.is_initialized(),
            'features': str(LnFeatures(p.features)),
            'channels': [c.funding_outpoint.to_str() for c in p.channels.values()],
        } for p in lnworker.peers.values()]

    @command('wpnl')
    async def open_channel(self, connection_string, amount, push_amount=0, password=None, wallet: Abstract_Wallet = None):
        funding_sat = satoshis(amount)
        push_sat = satoshis(push_amount)
        coins = wallet.get_spendable_coins(None)
        node_id, rest = extract_nodeid(connection_string)
        funding_tx = wallet.lnworker.mktx_for_open_channel(
            coins=coins,
            funding_sat=funding_sat,
            node_id=node_id,
            fee_est=None)
        chan, funding_tx = await wallet.lnworker._open_channel_coroutine(
            connect_str=connection_string,
            funding_tx=funding_tx,
            funding_sat=funding_sat,
            push_sat=push_sat,
            password=password)
        return chan.funding_outpoint.to_str()

    @command('')
    async def decode_invoice(self, invoice: str):
        invoice = Invoice.from_bech32(invoice)
        return invoice.to_debug_json()

    @command('wnl')
    async def lnpay(self, invoice, timeout=120, wallet: Abstract_Wallet = None):
        lnworker = wallet.lnworker
        lnaddr = lnworker._check_invoice(invoice)
        payment_hash = lnaddr.paymenthash
        wallet.save_invoice(Invoice.from_bech32(invoice))
        success, log = await lnworker.pay_invoice(invoice)
        return {
            'payment_hash': payment_hash.hex(),
            'success': success,
            'preimage': lnworker.get_preimage(payment_hash).hex() if success else None,
            'log': [x.formatted_tuple() for x in log]
        }

    @command('wl')
    async def nodeid(self, wallet: Abstract_Wallet = None):
        listen_addr = self.config.LIGHTNING_LISTEN
        return wallet.lnworker.node_keypair.pubkey.hex() + (('@' + listen_addr) if listen_addr else '')

    @command('wl')
    async def list_channels(self, wallet: Abstract_Wallet = None):
        # FIXME: we need to be online to display capacity of backups
        from .lnutil import LOCAL, REMOTE, format_short_channel_id
        channels = list(wallet.lnworker.channels.items())
        backups = list(wallet.lnworker.channel_backups.items())
        return [
            {
                'type': 'CHANNEL',
                'short_channel_id': format_short_channel_id(chan.short_channel_id) if chan.short_channel_id else None,
                'channel_id': chan.channel_id.hex(),
                'channel_point': chan.funding_outpoint.to_str(),
                'state': chan.get_state().name,
                'peer_state': chan.peer_state.name,
                'remote_pubkey': chan.node_id.hex(),
                'local_balance': chan.balance(LOCAL)//1000,
                'remote_balance': chan.balance(REMOTE)//1000,
                'local_ctn': chan.get_latest_ctn(LOCAL),
                'remote_ctn': chan.get_latest_ctn(REMOTE),
                'local_reserve': chan.config[REMOTE].reserve_sat, # their config has our reserve
                'remote_reserve': chan.config[LOCAL].reserve_sat,
                'local_unsettled_sent': chan.balance_tied_up_in_htlcs_by_direction(LOCAL, direction=SENT) // 1000,
                'remote_unsettled_sent': chan.balance_tied_up_in_htlcs_by_direction(REMOTE, direction=SENT) // 1000,
            } for channel_id, chan in channels
        ] + [
            {
                'type': 'BACKUP',
                'short_channel_id': format_short_channel_id(chan.short_channel_id) if chan.short_channel_id else None,
                'channel_id': chan.channel_id.hex(),
                'channel_point': chan.funding_outpoint.to_str(),
                'state': chan.get_state().name,
            } for channel_id, chan in backups
        ]

    @command('wnl')
    async def enable_htlc_settle(self, b: bool, wallet: Abstract_Wallet = None):
        wallet.lnworker.enable_htlc_settle = b

    @command('n')
    async def clear_ln_blacklist(self):
        if self.network.path_finder:
            self.network.path_finder.clear_blacklist()

    @command('n')
    async def reset_liquidity_hints(self):
        if self.network.path_finder:
            self.network.path_finder.liquidity_hints.reset_liquidity_hints()
            self.network.path_finder.clear_blacklist()

    @command('wnl')
    async def close_channel(self, channel_point, force=False, wallet: Abstract_Wallet = None):
        txid, index = channel_point.split(':')
        chan_id, _ = channel_id_from_funding_tx(txid, int(index))
        coro = wallet.lnworker.force_close_channel(chan_id) if force else wallet.lnworker.close_channel(chan_id)
        return await coro

    @command('wnl')
    async def request_force_close(self, channel_point, connection_string=None, wallet: Abstract_Wallet = None):
        """
        Requests the remote to force close a channel.
        If a connection string is passed, can be used without having state or any backup for the channel.
        Assumes that channel was originally opened with the same local peer (node_keypair).
        """
        txid, index = channel_point.split(':')
        chan_id, _ = channel_id_from_funding_tx(txid, int(index))
        await wallet.lnworker.request_force_close(chan_id, connect_str=connection_string)

    @command('wl')
    async def export_channel_backup(self, channel_point, wallet: Abstract_Wallet = None):
        txid, index = channel_point.split(':')
        chan_id, _ = channel_id_from_funding_tx(txid, int(index))
        return wallet.lnworker.export_channel_backup(chan_id)

    @command('wl')
    async def import_channel_backup(self, encrypted, wallet: Abstract_Wallet = None):
        return wallet.lnworker.import_channel_backup(encrypted)

    @command('wnl')
    async def get_channel_ctx(self, channel_point, iknowwhatimdoing=False, wallet: Abstract_Wallet = None):
        """ return the current commitment transaction of a channel """
        if not iknowwhatimdoing:
            raise Exception("WARNING: this command is potentially unsafe.\n"
                            "To proceed, try again, with the --iknowwhatimdoing option.")
        txid, index = channel_point.split(':')
        chan_id, _ = channel_id_from_funding_tx(txid, int(index))
        chan = wallet.lnworker.channels[chan_id]
        tx = chan.force_close_tx()
        return tx.serialize()

    @command('wnl')
    async def get_watchtower_ctn(self, channel_point, wallet: Abstract_Wallet = None):
        """ return the local watchtower's ctn of channel. used in regtests """
        return await self.network.local_watchtower.sweepstore.get_ctn(channel_point, None)

    @command('wnl')
    async def rebalance_channels(self, from_scid, dest_scid, amount, wallet: Abstract_Wallet = None):
        """
        Rebalance channels.
        If trampoline is used, channels must be with different trampolines.
        """
        from .lnutil import ShortChannelID
        from_scid = ShortChannelID.from_str(from_scid)
        dest_scid = ShortChannelID.from_str(dest_scid)
        from_channel = wallet.lnworker.get_channel_by_short_id(from_scid)
        dest_channel = wallet.lnworker.get_channel_by_short_id(dest_scid)
        amount_sat = satoshis(amount)
        success, log = await wallet.lnworker.rebalance_channels(
            from_channel,
            dest_channel,
            amount_msat=amount_sat * 1000,
        )
        return {
            'success': success,
            'log': [x.formatted_tuple() for x in log]
        }

    @command('wnpl')
    async def normal_swap(self, onchain_amount, lightning_amount, password=None, wallet: Abstract_Wallet = None):
        """
        Normal submarine swap: send on-chain BTC, receive on Lightning
        Note that your funds will be locked for 24h if you do not have enough incoming capacity.
        """
        sm = wallet.lnworker.swap_manager
        if lightning_amount == 'dryrun':
            await sm.get_pairs()
            onchain_amount_sat = satoshis(onchain_amount)
            lightning_amount_sat = sm.get_recv_amount(onchain_amount_sat, is_reverse=False)
            txid = None
        elif onchain_amount == 'dryrun':
            await sm.get_pairs()
            lightning_amount_sat = satoshis(lightning_amount)
            onchain_amount_sat = sm.get_send_amount(lightning_amount_sat, is_reverse=False)
            txid = None
        else:
            lightning_amount_sat = satoshis(lightning_amount)
            onchain_amount_sat = satoshis(onchain_amount)
            txid = await wallet.lnworker.swap_manager.normal_swap(
                lightning_amount_sat=lightning_amount_sat,
                expected_onchain_amount_sat=onchain_amount_sat,
                password=password,
            )
        return {
            'txid': txid,
            'lightning_amount': format_satoshis(lightning_amount_sat),
            'onchain_amount': format_satoshis(onchain_amount_sat),
        }

    @command('wnl')
    async def reverse_swap(self, lightning_amount, onchain_amount, wallet: Abstract_Wallet = None):
        """Reverse submarine swap: send on Lightning, receive on-chain
        """
        sm = wallet.lnworker.swap_manager
        if onchain_amount == 'dryrun':
            await sm.get_pairs()
            lightning_amount_sat = satoshis(lightning_amount)
            onchain_amount_sat = sm.get_recv_amount(lightning_amount_sat, is_reverse=True)
            funding_txid = None
        elif lightning_amount == 'dryrun':
            await sm.get_pairs()
            onchain_amount_sat = satoshis(onchain_amount)
            lightning_amount_sat = sm.get_send_amount(onchain_amount_sat, is_reverse=True)
            funding_txid = None
        else:
            lightning_amount_sat = satoshis(lightning_amount)
            claim_fee = sm.get_claim_fee()
            onchain_amount_sat = satoshis(onchain_amount) + claim_fee
            funding_txid = await wallet.lnworker.swap_manager.reverse_swap(
                lightning_amount_sat=lightning_amount_sat,
                expected_onchain_amount_sat=onchain_amount_sat,
            )
        return {
            'funding_txid': funding_txid,
            'lightning_amount': format_satoshis(lightning_amount_sat),
            'onchain_amount': format_satoshis(onchain_amount_sat),
        }

    @command('n')
    async def convert_currency(self, from_amount=1, from_ccy = '', to_ccy = ''):
        """Converts the given amount of currency to another using the
        configured exchange rate source.
        """
        if not self.daemon.fx.is_enabled():
            raise Exception("FX is disabled. To enable, run: 'electrum setconfig use_exchange_rate true'")
        # Currency codes are uppercase
        from_ccy = from_ccy.upper()
        to_ccy = to_ccy.upper()
        # Default currencies
        if from_ccy == '':
            from_ccy = "BTC" if to_ccy != "BTC" else self.daemon.fx.ccy
        if to_ccy == '':
            to_ccy = "BTC" if from_ccy != "BTC" else self.daemon.fx.ccy
        # Get current rates
        rate_from = self.daemon.fx.exchange.get_cached_spot_quote(from_ccy)
        rate_to = self.daemon.fx.exchange.get_cached_spot_quote(to_ccy)
        # Test if currencies exist
        if rate_from.is_nan():
            raise Exception(f'Currency to convert from ({from_ccy}) is unknown or rate is unavailable')
        if rate_to.is_nan():
            raise Exception(f'Currency to convert to ({to_ccy}) is unknown or rate is unavailable')
        # Conversion
        try:
            from_amount = to_decimal(from_amount)
            to_amount = from_amount / rate_from * rate_to
        except InvalidOperation:
            raise Exception("from_amount is not a number")
        return {
            "from_amount": self.daemon.fx.ccy_amount_str(from_amount, add_thousands_sep=False, ccy=from_ccy),
            "to_amount": self.daemon.fx.ccy_amount_str(to_amount, add_thousands_sep=False, ccy=to_ccy),
            "from_ccy": from_ccy,
            "to_ccy": to_ccy,
            "source": self.daemon.fx.exchange.name(),
        }


def eval_bool(x: str) -> bool:
    if x == 'false': return False
    if x == 'true': return True
    try:
        return bool(ast.literal_eval(x))
    except Exception:
        return bool(x)

param_descriptions = {
    'privkey': 'Private key. Type \'?\' to get a prompt.',
    'destination': 'Bitcoin address, contact or alias',
    'address': 'Bitcoin address',
    'seed': 'Seed phrase',
    'txid': 'Transaction ID',
    'pos': 'Position',
    'height': 'Block height',
    'tx': 'Serialized transaction (hexadecimal)',
    'key': 'Variable name',
    'pubkey': 'Public key',
    'message': 'Clear text message. Use quotes if it contains spaces.',
    'encrypted': 'Encrypted message',
    'amount': 'Amount to be sent (in BTC). Type \'!\' to send the maximum available.',
    'outputs': 'list of ["address", amount]',
    'redeem_script': 'redeem script (hexadecimal)',
    'lightning_amount': "Amount sent or received in a submarine swap. Set it to 'dryrun' to receive a value",
    'onchain_amount': "Amount sent or received in a submarine swap. Set it to 'dryrun' to receive a value",
    'asset': 'Asset name',
    'num': 'Number of signatures (owner tokens) required',
    'assets': 'Comma separated owner token names',
}

command_options = {
    'password':    ("-W", "Password"),
    'address':     (None, "Address"),
    'asset_name':  (None, "Asset name"),
    'addresses':   (None, "Addresses, comma separated"),
    'sequence':    (None, "Sequence of a signed ballot (the highest counts)"),
    'snapshot_hash': (None, "Hash of the snapshot block"),
    'approval':    (None, "Approval vote: a ballot approves any set of options"),
    'signed_ballots': (None, "Signed (off-chain) ballots instead of ballots on the chain"),
    'payload_version': (None, "Payload version of a vote proposal: 2 (token-controlled addresses vote too; the default once assets_v2 is active) or 1"),
    'end_height':  (None, "Last block of the voting window"),
    'snapshot_height': (None, "Snapshot block"),
    'quorum':      (None, "Quorum in 1/10000 of the eligible supply"),
    'threshold':   (None, "Threshold in 1/10000 of the votes that did not abstain"),
    'ballots':     (None, "Signed ballots, JSON list"),
    'new_password':(None, "New Password"),
    'encrypt_file':(None, "Whether the file on disk should be encrypted with the provided password"),
    'receiving':   (None, "Show only receiving addresses"),
    'change':      (None, "Show only change addresses"),
    'frozen':      (None, "Show only frozen addresses"),
    'unused':      (None, "Show only unused addresses"),
    'funded':      (None, "Show only funded addresses"),
    'balance':     ("-b", "Show the balances of listed addresses"),
    'labels':      ("-l", "Show the labels of listed addresses"),
    'nocheck':     (None, "Do not verify aliases"),
    'imax':        (None, "Maximum number of inputs"),
    'fee':         ("-f", "Transaction fee (absolute, in BTC)"),
    'feerate':     (None, "Transaction fee rate (in sat/byte)"),
    'from_addr':   ("-F", "Source address (must be a wallet address; use sweep to spend from non-wallet address)."),
    'from_coins':  (None, "Source coins (must be in wallet; use sweep to spend from non-wallet address)."),
    'change_addr': ("-c", "Change address. Default is a spare address, or the source address if it's not in the wallet"),
    'nbits':       (None, "Number of bits of entropy"),
    'seed_type':   (None, "The type of seed to create, e.g. 'standard' or 'segwit'"),
    'language':    ("-L", "Default language for wordlist"),
    'passphrase':  (None, "Seed extension"),
    'privkey':     (None, "Private key. Set to '?' to get a prompt."),
    'unsigned':    ("-u", "Do not sign transaction"),
    'rbf':         (None, "Whether to signal opt-in Replace-By-Fee in the transaction (true/false)"),
    'decrease_payment': (None, "Whether payment amount will be decreased (true/false)"),
    'locktime':    (None, "Set locktime block number"),
    'addtransaction': (None,'Whether transaction is to be used for broadcasting afterwards. Adds transaction to the wallet'),
    'domain':      ("-D", "List of addresses"),
    'memo':        ("-m", "Description of the request"),
    'expiry':      (None, "Time in seconds"),
    'timeout':     (None, "Timeout in seconds"),
    'force':       (None, "Create new address beyond gap limit, if no more addresses are available."),
    'pending':     (None, "Show only pending requests."),
    'push_amount': (None, 'Push initial amount (in BTC)'),
    'expired':     (None, "Show only expired requests."),
    'paid':        (None, "Show only paid requests."),
    'show_addresses': (None, "Show input and output addresses"),
    'show_fiat':   (None, "Show fiat value of transactions"),
    'show_fees':   (None, "Show miner fees paid by transactions"),
    'year':        (None, "Show history for a given year"),
    'fee_method':  (None, "Fee estimation method to use"),
    'fee_level':   (None, "Float between 0.0 and 1.0, representing fee slider position"),
    'from_height': (None, "Only show transactions that confirmed after given block height"),
    'to_height':   (None, "Only show transactions that confirmed before given block height"),
    'verbose': (None, "Return the details as an object"),
    'address_type': (None, "legacy, pq or pq-p2sh"),
    'iknowwhatimdoing': (None, "Acknowledge that I understand the full implications of what I am about to do"),
    'gossip':      (None, "Apply command to gossip node instead of wallet"),
    'connection_string':      (None, "Lightning network node ID or network address"),
    'new_fee_rate': (None, "The Updated/Increased Transaction fee rate (in sat/byte)"),
    'from_amount': (None, "Amount to convert (default: 1)"),
    'from_ccy':    (None, "Currency to convert from"),
    'to_ccy':      (None, "Currency to convert to"),
    'asset':       (None, "The asset for the transaction"),
    'to_address':  (None, "Address that receives the claimed tokens or the payout"),
    'amount':      (None, "Amount (default: all available)"),
    'option':      (None, "Option number to cast for (vote tokens), or yes/no/abstain (vaults)"),
    'allow_assetauth': (None, "Allow signing when the wallet's tokens authorise spends from token-controlled addresses"),
    'options':     (None, "JSON object of options (token-controlled spends, offers and HTLCs, issuing, as the node's)"),
    'expected_address': (None, "The address a name must resolve to before anything is sent to it"),
    'include_closed': (None, "Also list taken and cancelled offers"),
    'secret':      (None, "The 32-byte HTLC secret in hex"),
    'outputs':     (None, "HTLC outputs to spend: JSON [{\"txid\",\"vout\"}] or [\"txid\"] (default: all)"),
    'txid':        (None, "Transaction ID"),
}


# don't use floats because of rounding errors
from .transaction import convert_raw_tx_to_hex
json_loads = lambda x: json.loads(x, parse_float=lambda x: str(to_decimal(x)))
arg_types = {
    'num': int,
    'nbits': int,
    'imax': int,
    'year': int,
    'from_height': int,
    'to_height': int,
    'tx': convert_raw_tx_to_hex,
    'pubkeys': json_loads,
    'jsontx': json_loads,
    'inputs': json_loads,
    'outputs': json_loads,
    'options': json_loads,
    'owner_assets': lambda x: json.loads(x) if x.strip().startswith('[') else x,
    'allow_assetauth': eval_bool,
    'nrequired': int,
    'sequence': int,
    'end_height': int,
    'snapshot_height': int,
    'quorum': int,
    'threshold': int,
    'approval': eval_bool,
    'signed_ballots': eval_bool,
    'payload_version': int,
    'include_closed': eval_bool,
    'fee': lambda x: str(to_decimal(x)) if x is not None else None,
    'amount': lambda x: str(to_decimal(x)) if not parse_max_spend(x) else x,
    'locktime': int,
    'addtransaction': eval_bool,
    'fee_method': str,
    'fee_level': json_loads,
    'encrypt_file': eval_bool,
    'rbf': eval_bool,
    'timeout': float,
}

config_variables = {

    'addrequest': {
        'ssl_privkey': 'Path to your SSL private key, needed to sign the request.',
        'ssl_chain': 'Chain of SSL certificates, needed for signed requests. Put your certificate at the top and the root CA at the end',
        'url_rewrite': 'Parameters passed to str.replace(), in order to create the r= part of bitcoin: URIs. Example: \"(\'file:///var/www/\',\'https://electrum.org/\')\"',
    },
    'listrequests':{
        'url_rewrite': 'Parameters passed to str.replace(), in order to create the r= part of bitcoin: URIs. Example: \"(\'file:///var/www/\',\'https://electrum.org/\')\"',
    }
}

def set_default_subparser(self, name, args=None):
    """see http://stackoverflow.com/questions/5176691/argparse-how-to-specify-a-default-subcommand"""
    subparser_found = False
    for arg in sys.argv[1:]:
        if arg in ['-h', '--help', '--version']:  # global help/version if no subparser
            break
    else:
        for x in self._subparsers._actions:
            if not isinstance(x, argparse._SubParsersAction):
                continue
            for sp_name in x._name_parser_map.keys():
                if sp_name in sys.argv[1:]:
                    subparser_found = True
        if not subparser_found:
            # insert default in first position, this implies no
            # global options without a sub_parsers specified
            if args is None:
                sys.argv.insert(1, name)
            else:
                args.insert(0, name)

argparse.ArgumentParser.set_default_subparser = set_default_subparser


# workaround https://bugs.python.org/issue23058
# see https://github.com/nickstenning/honcho/pull/121

def subparser_call(self, parser, namespace, values, option_string=None):
    from argparse import ArgumentError, SUPPRESS, _UNRECOGNIZED_ARGS_ATTR
    parser_name = values[0]
    arg_strings = values[1:]
    # set the parser name if requested
    if self.dest is not SUPPRESS:
        setattr(namespace, self.dest, parser_name)
    # select the parser
    try:
        parser = self._name_parser_map[parser_name]
    except KeyError:
        tup = parser_name, ', '.join(self._name_parser_map)
        msg = _('unknown parser {!r} (choices: {})').format(*tup)
        raise ArgumentError(self, msg)
    # parse all the remaining options into the namespace
    # store any unrecognized options on the object, so that the top
    # level parser can decide what to do with them
    namespace, arg_strings = parser.parse_known_args(arg_strings, namespace)
    if arg_strings:
        vars(namespace).setdefault(_UNRECOGNIZED_ARGS_ATTR, [])
        getattr(namespace, _UNRECOGNIZED_ARGS_ATTR).extend(arg_strings)

argparse._SubParsersAction.__call__ = subparser_call


def add_network_options(parser):
    parser.add_argument("-f", "--serverfingerprint", dest=SimpleConfig.NETWORK_SERVERFINGERPRINT.key(), default=None,
                        help="only allow connecting to servers with a matching SSL certificate SHA256 fingerprint. " +
                             "To calculate this yourself: '$ openssl x509 -noout -fingerprint -sha256 -inform pem -in mycertfile.crt'. Enter as 64 hex chars.")
    parser.add_argument("-1", "--oneserver", action="store_true", dest=SimpleConfig.NETWORK_ONESERVER.key(), default=None, help="connect to one server only")
    parser.add_argument("-s", "--server", dest=SimpleConfig.NETWORK_SERVER.key(), default=None, help="set server host:port:protocol, where protocol is either t (tcp) or s (ssl)")
    parser.add_argument("-p", "--proxy", dest=SimpleConfig.NETWORK_PROXY.key(), default=None, help="set proxy [type:]host[:port] (or 'none' to disable proxy), where type is socks4,socks5 or http")
    parser.add_argument("--noonion", action="store_true", dest=SimpleConfig.NETWORK_NOONION.key(), default=None, help="do not try to connect to onion servers")
    parser.add_argument("--skipmerklecheck", action="store_true", dest=SimpleConfig.NETWORK_SKIPMERKLECHECK.key(), default=None, help="Tolerate invalid merkle proofs from server")

def add_global_options(parser):
    group = parser.add_argument_group('global options')
    group.add_argument("-v", dest="verbosity", help="Set verbosity (log levels)", default='')
    group.add_argument("-V", dest="verbosity_shortcuts", help="Set verbosity (shortcut-filter list)", default='')
    group.add_argument("-D", "--dir", dest="electrum_path", help="electrum directory")
    group.add_argument("-P", "--portable", action="store_true", dest="portable", default=False, help="Use local 'electrum_data' directory")
    group.add_argument("--testnet", action="store_true", dest="testnet", default=False, help="Use Testnet")
    group.add_argument("--regtest", action="store_true", dest="regtest", default=False, help="Use Regtest")
    group.add_argument("--devnet", action="store_true", dest="devnet", default=False, help="Use the development chain (devnet)")
    group.add_argument("--simnet", action="store_true", dest="simnet", default=False, help="Use Simnet")
    group.add_argument("--signet", action="store_true", dest="signet", default=False, help="Use Signet")
    group.add_argument("-o", "--offline", action="store_true", dest=SimpleConfig.NETWORK_OFFLINE.key(), default=None, help="Run offline")
    group.add_argument("--rpcuser", dest=SimpleConfig.RPC_USERNAME.key(), default=argparse.SUPPRESS, help="RPC user")
    group.add_argument("--rpcpassword", dest=SimpleConfig.RPC_PASSWORD.key(), default=argparse.SUPPRESS, help="RPC password")

def add_wallet_option(parser):
    parser.add_argument("-w", "--wallet", dest="wallet_path", help="wallet path")
    parser.add_argument("--forgetconfig", action="store_true", dest=SimpleConfig.CONFIG_FORGET_CHANGES.key(), default=False, help="Forget config on exit")

def get_parser():
    # create main parser
    parser = argparse.ArgumentParser(
        epilog="Run 'electrum help <command>' to see the help for a command")
    parser.add_argument("--version", dest="cmd", action='store_const', const='version', help="Return the version of Electrum.")
    add_global_options(parser)
    add_wallet_option(parser)
    subparsers = parser.add_subparsers(dest='cmd', metavar='<command>')
    # gui
    parser_gui = subparsers.add_parser('gui', description="Run Electrum's Graphical User Interface.", help="Run GUI (default)")
    parser_gui.add_argument("url", nargs='?', default=None, help="bitcoin URI (or bip70 file)")
    parser_gui.add_argument("-g", "--gui", dest=SimpleConfig.GUI_NAME.key(), help="select graphical user interface", choices=['qt', 'text', 'stdio', 'qml'])
    parser_gui.add_argument("-m", action="store_true", dest=SimpleConfig.GUI_QT_HIDE_ON_STARTUP.key(), default=False, help="hide GUI on startup")
    parser_gui.add_argument("-L", "--lang", dest=SimpleConfig.LOCALIZATION_LANGUAGE.key(), default=None, help="default language used in GUI")
    parser_gui.add_argument("--daemon", action="store_true", dest="daemon", default=False, help="keep daemon running after GUI is closed")
    parser_gui.add_argument("--nosegwit", action="store_true", dest=SimpleConfig.WIZARD_DONT_CREATE_SEGWIT.key(), default=True, help="Do not create segwit wallets")
    add_wallet_option(parser_gui)
    add_network_options(parser_gui)
    add_global_options(parser_gui)
    # daemon
    parser_daemon = subparsers.add_parser('daemon', help="Run Daemon")
    parser_daemon.add_argument("-d", "--detached", action="store_true", dest="detach", default=False, help="run daemon in detached mode")
    # FIXME: all these options are rpc-server-side. The CLI client-side cannot use e.g. --rpcport,
    #        instead it reads it from the daemon lockfile.
    parser_daemon.add_argument("--rpchost", dest=SimpleConfig.RPC_HOST.key(), default=argparse.SUPPRESS, help="RPC host")
    parser_daemon.add_argument("--rpcport", dest=SimpleConfig.RPC_PORT.key(), type=int, default=argparse.SUPPRESS, help="RPC port")
    parser_daemon.add_argument("--rpcsock", dest=SimpleConfig.RPC_SOCKET_TYPE.key(), default=None, help="what socket type to which to bind RPC daemon", choices=['unix', 'tcp', 'auto'])
    parser_daemon.add_argument("--rpcsockpath", dest=SimpleConfig.RPC_SOCKET_FILEPATH.key(), help="where to place RPC file socket")
    add_network_options(parser_daemon)
    add_global_options(parser_daemon)
    # commands
    for cmdname in sorted(known_commands.keys()):
        cmd = known_commands[cmdname]
        p = subparsers.add_parser(cmdname, help=cmd.help, description=cmd.description)
        for optname, default in zip(cmd.options, cmd.defaults):
            if optname in ['wallet_path', 'wallet']:
                add_wallet_option(p)
                continue
            a, help = command_options[optname]
            b = '--' + optname
            action = "store_true" if default is False else 'store'
            args = (a, b) if a else (b,)
            if action == 'store':
                _type = arg_types.get(optname, str)
                p.add_argument(*args, dest=optname, action=action, default=default, help=help, type=_type)
            else:
                p.add_argument(*args, dest=optname, action=action, default=default, help=help)
        add_global_options(p)

        for param in cmd.params:
            if param in ['wallet_path', 'wallet']:
                continue
            h = param_descriptions.get(param, '')
            _type = arg_types.get(param, str)
            p.add_argument(param, help=h, type=_type)

        cvh = config_variables.get(cmdname)
        if cvh:
            group = p.add_argument_group('configuration variables', '(set with setconfig/getconfig)')
            for k, v in cvh.items():
                group.add_argument(k, nargs='?', help=v)

    # 'gui' is the default command
    parser.set_default_subparser('gui')
    return parser
