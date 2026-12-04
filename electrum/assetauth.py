'''Token-controlled addresses (assets_v2 P2AH): watching, spending and co-signing.

A token-controlled address is the hash of a preimage m || n || n x (len || name), naming owner
tokens (NAME!) or unique assets (ROOT#TAG). An input from it carries no signature: its scriptSig is
one minimal push of the preimage, and the consensus authorises it when the same transaction spends
at least m of the named tokens (inputs that are not token-controlled, or token-controlled inputs
authorised in turn). Every signature in such a transaction must be SIGHASH_ALL, which Electrum
always uses.

Co-signing (docs/proposals/psbt.md of feat/psbt-p2ah): the preimage of a token-controlled input
travels in PSBT_IN_HASH160 (key: its HASH160); a token-controlled output's preimage in the output
field fc "ASSETS" 00. Signing a token that a token-controlled input names is the authority to spend
that input, so the wallet refuses to sign until told allow_assetauth, and lists what would be spent.
'''
from collections import defaultdict
from typing import TYPE_CHECKING, Dict, List, Optional, Sequence, Tuple

from . import bitcoin, constants
from .assets_v2 import AssetV2Error, assetauth_preimage, parse_assetauth_preimage
from .bitcoin import COIN, construct_script
from .transaction import (PartialTransaction, PartialTxInput, PartialTxOutput, TxOutpoint,
                          PSBT_ASSETS_P2AH_PREIMAGE_KEY, Transaction)
from .util import NotEnoughFunds, UserFacingException

if TYPE_CHECKING:
    from .wallet import Abstract_Wallet


class AssetAuthError(UserFacingException):
    pass


class AssetAuthConsentRequired(AssetAuthError):
    '''Signing would authorise spends from token-controlled addresses.'''
    def __init__(self, lines: Sequence[str]):
        self.lines = list(lines)
        super().__init__('\n'.join(self.lines) + '\nSign again with allow_assetauth to authorise this.')


def is_authority_name(name: Optional[str]) -> bool:
    '''Owner tokens and unique assets can control an address (P-2).'''
    return bool(name) and (name.endswith('!') or '#' in name) and name[0] not in '$#&^' and '&' not in name


def preimage_info(preimage: bytes) -> dict:
    p = parse_assetauth_preimage(preimage)
    return {'m': p['m'], 'names': [n.decode() for n in p['names']], 'hash160': p['hash160'],
            'address': bitcoin.hash160_to_p2ah(p['hash160']), 'preimage': preimage}


def address_for(m: int, names: Sequence[str]) -> Tuple[str, bytes]:
    names = sorted(set(names), key=lambda n: n.encode())
    if not names:
        raise AssetAuthError('no names')
    for n in names:
        if not is_authority_name(n):
            raise AssetAuthError(f'{n}: only owner tokens (NAME!) and unique assets (ROOT#TAG) can control an address')
    if not (1 <= int(m) <= len(names) <= 15):
        raise AssetAuthError('need 1 <= nrequired <= number of names <= 15')
    pre = assetauth_preimage(int(m), names)
    try:
        info = preimage_info(pre)
    except AssetV2Error as e:
        raise AssetAuthError(f'invalid names: {e}')
    return info['address'], pre


def scriptsig_for(preimage: bytes) -> bytes:
    '''Exactly one minimal push of the preimage (3.3).'''
    return bytes.fromhex(construct_script([preimage]))


# ---------------------------------------------------------------- the wallet's token-controlled addresses

def _db(wallet: 'Abstract_Wallet') -> dict:
    return wallet.db.get_dict('assetauth_preimages')


def held_authority_tokens(wallet: 'Abstract_Wallet') -> Dict[str, List[PartialTxInput]]:
    '''Owner tokens and uniques the wallet holds: name -> its coins (confirmed or not).'''
    out = defaultdict(list)
    for c in wallet.get_utxos():
        if is_authority_name(c.asset):
            out[c.asset].append(c)
    return dict(out)


def known_addresses(wallet: 'Abstract_Wallet') -> Dict[str, bytes]:
    '''address -> preimage: the ones added, and the 1-of-1 address of every token the wallet holds
    (so a seed restore finds them).'''
    res = {a: bytes.fromhex(p) for a, p in _db(wallet).items()}
    for name in held_authority_tokens(wallet):
        try:
            a, pre = address_for(1, [name])
        except AssetAuthError:
            continue
        res.setdefault(a, pre)
    return res


def watch(wallet: 'Abstract_Wallet') -> Dict[str, bytes]:
    '''Subscribe to every known token-controlled address (its coins are not the wallet's own).'''
    known = known_addresses(wallet)
    for a in known:
        if a not in wallet.adb.db.history:
            wallet.adb.add_address(a)
    return known


def add_address(wallet: 'Abstract_Wallet', m: int, names: Sequence[str]) -> dict:
    a, pre = address_for(m, names)
    _db(wallet)[a] = pre.hex()
    wallet.adb.add_address(a)
    wallet.save_db()
    return describe(wallet, a, pre)


def preimage_of(wallet: 'Abstract_Wallet', address: str) -> bytes:
    pre = known_addresses(wallet).get(address)
    if pre is None:
        raise AssetAuthError(f'{address} is not a token-controlled address this wallet knows: add it first')
    return pre


def utxos(wallet: 'Abstract_Wallet', address: str) -> List[PartialTxInput]:
    pre = preimage_of(wallet, address)
    res = []
    for c in wallet.adb.get_addr_utxo(address).values():
        c.assetauth_preimage = pre
        res.append(c)
    res.sort(key=lambda c: (c.block_height if c.block_height and c.block_height > 0 else 1 << 30, c.prevout.to_str()))
    return res


def balance_of(coins: Sequence[PartialTxInput]) -> Dict[Optional[str], int]:
    bal = defaultdict(int)
    for c in coins:
        bal[c.asset] += c.value_sats(asset_aware=True)
    return dict(bal)


def describe(wallet: 'Abstract_Wallet', address: str, preimage: bytes = None) -> dict:
    info = preimage_info(preimage or preimage_of(wallet, address))
    held = held_authority_tokens(wallet)
    bal = balance_of(utxos(wallet, address)) if address in wallet.adb.db.history else {}
    return {'address': address, 'required': info['m'], 'names': info['names'],
            'held': [n for n in info['names'] if n in held],
            'preimage': info['preimage'].hex(), 'hash': info['hash160'].hex(),
            'balance': {(a or 'coin'): v for a, v in bal.items()}}


# ---------------------------------------------------------------- spending

def _fee_rate(wallet: 'Abstract_Wallet', fee):
    from .vote_vault import _fee_rate_estimator
    return _fee_rate_estimator(wallet, fee)


def _token_out(address: str, name: str, coin: PartialTxInput) -> PartialTxOutput:
    return PartialTxOutput.from_address_and_value(address, coin.value_sats(asset_aware=True), asset=name)


def build_spend(wallet: 'Abstract_Wallet', from_address: str, outputs: Sequence[PartialTxOutput], *,
                roots: Dict[str, PartialTxInput] = None, fee_from: str = 'address', fee=None,
                root_change: str = 'fresh', token_outputs: Dict[str, str] = None,
                spend_all: bool = False) -> PartialTransaction:
    '''Spend from a token-controlled address. Its coins and assets pay `outputs`; asset and coin
    change go back to it. The authorising tokens: the wallet's own first (each sent back to a fresh
    address of the wallet, root_change "fresh", or to where it was, "same"), then `roots`, tokens
    of others given by outpoint, each sent back to where it is (their holders sign them).
    fee_from "address" (default) takes the fee from the address's coin, "wallet" from the wallet.'''
    pre = preimage_of(wallet, from_address)
    info = preimage_info(pre)
    roots = dict(roots or {})
    token_outputs = dict(token_outputs or {})
    held = held_authority_tokens(wallet)
    chosen = {}  # name -> coin
    for name in info['names']:
        if name in held and len(chosen) < info['m']:
            chosen[name] = held[name][0]
    for name, coin in roots.items():
        if name not in info['names']:
            raise AssetAuthError(f'{name} does not control {from_address}')
        if len(chosen) < info['m'] and name not in chosen:
            chosen[name] = coin
    if len(chosen) < info['m']:
        raise AssetAuthError(f'{from_address} needs {info["m"]} of {", ".join(info["names"])}; '
                             f'this wallet holds {", ".join(n for n in info["names"] if n in held) or "none"}: '
                             'give the outpoints of the others (roots) and have their holders co-sign')
    if from_address in {o.address for o in outputs}:
        raise AssetAuthError('sending to the same token-controlled address')
    for o in list(outputs) + [PartialTxOutput.from_address_and_value(a, 1, asset=n) for n, a in token_outputs.items()]:
        if o.asset in info['names'] and o.address == from_address:
            raise AssetAuthError(f'{o.asset} would go into the address it controls, which locks it for good')

    src = utxos(wallet, from_address)
    want = defaultdict(int)
    for o in outputs:
        want[o.asset] += o.asset_aware_value() if o.asset else o.value
    tok_ins, tok_outs = [], []
    for name, coin in chosen.items():
        if coin.prevout.to_str() in {c.prevout.to_str() for c in src}:
            continue  # a token held by the address itself is never authority for it
        wallet.add_input_info(coin)
        tok_ins.append(coin)
        dest = token_outputs.get(name)
        if dest is None:
            own = wallet.is_mine(coin.address)
            if own and root_change == 'fresh':
                addrs = wallet.get_change_addresses_for_new_transaction() or [wallet.get_receiving_address()]
                dest = addrs[0]
            else:
                dest = coin.address
        tok_outs.append(_token_out(dest, name, coin))

    # assets from the address
    asset_ins, asset_change = [], []
    for asset, amount in want.items():
        if asset is None:
            continue
        have = [c for c in src if c.asset == asset]
        got = 0
        for c in have:
            if got >= amount and not spend_all:
                break
            asset_ins.append(c)
            got += c.value_sats(asset_aware=True)
        if got < amount:
            raise NotEnoughFunds()
        if got > amount:
            asset_change.append(PartialTxOutput.from_address_and_value(from_address, got - amount, asset=asset))
    if spend_all:
        for c in src:
            if c.asset and c.asset not in want:
                asset_ins.append(c)
                asset_change.append(PartialTxOutput.from_address_and_value(from_address, c.value_sats(asset_aware=True), asset=c.asset))
    src_coins = [c for c in src if not c.asset]
    wallet_coins = [c for c in wallet.get_spendable_coins(None) if not c.asset] if fee_from == 'wallet' else []
    coin_out = want.get(None, 0)
    estimator = _fee_rate(wallet, fee)
    dust = wallet.dust_threshold()
    fee_needed = 0
    for _ in range(20):
        ins = list(tok_ins) + list(asset_ins)
        outs = list(outputs) + list(asset_change) + list(tok_outs)
        need_addr = coin_out + (fee_needed if fee_from == 'address' else 0)
        got = 0
        for c in src_coins:
            if got >= need_addr and not (spend_all and fee_from == 'address'):
                break
            ins.append(c)
            got += c.value_sats()
        if got < need_addr:
            raise NotEnoughFunds()
        if fee_from == 'address':
            if got - need_addr > dust:
                outs.append(PartialTxOutput.from_address_and_value(from_address, got - need_addr))
        else:
            wneed, wgot = fee_needed, 0
            for c in wallet_coins:
                if wgot >= wneed:
                    break
                wallet.add_input_info(c)
                ins.append(c)
                wgot += c.value_sats()
            if wgot < wneed:
                raise NotEnoughFunds()
            if got - coin_out > dust:
                outs.append(PartialTxOutput.from_address_and_value(from_address, got - coin_out))
            change = wgot - wneed
            if change > dust:
                addrs = wallet.get_change_addresses_for_new_transaction() or [wallet.get_receiving_address()]
                outs.append(PartialTxOutput.from_address_and_value(addrs[0], change))
        for i in ins:
            if i.address == from_address:
                i.assetauth_preimage = pre
        tx = PartialTransaction.from_io(ins, outs, locktime=wallet.adb.get_local_height(), BIP69_sort=False)
        tx.set_rbf(True)
        size = tx.estimated_size()
        paid = sum(i.value_sats() for i in ins) - sum(o.value for o in outs)
        if paid >= estimator(size):
            for o in tx.outputs():
                if o.address == from_address:
                    o._unknown[PSBT_ASSETS_P2AH_PREIMAGE_KEY] = pre
            tx.add_info_from_wallet(wallet)
            return tx
        fee_needed = estimator(size)
    raise AssetAuthError('could not settle the fee')


async def fetch_root(network, txid: str, vout: int) -> PartialTxInput:
    raw = await network.get_transaction(txid)
    tx = Transaction(raw)
    txin = PartialTxInput(prevout=TxOutpoint(txid=bytes.fromhex(txid), out_idx=int(vout)))
    txin.utxo = tx
    if not is_authority_name(txin.asset):
        raise AssetAuthError(f'{txid}:{vout} holds no owner token or unique asset')
    return txin


# ---------------------------------------------------------------- consent

def token_controlled_inputs(tx: PartialTransaction) -> List[dict]:
    '''Each token-controlled input with its names and threshold, and whether the tokens in the
    transaction authorise it (3.4, from the inputs whose transactions are known).'''
    res = []
    held = set()
    p2ah = []
    for i, txin in enumerate(tx.inputs()):
        pre = getattr(txin, 'assetauth_preimage', None)
        addr = txin.address
        if pre is not None or (addr and bitcoin.is_p2ah_address(addr)):
            p2ah.append((i, txin, pre))
        elif is_authority_name(txin.asset):
            held.add(txin.asset)
    infos = {}
    for i, txin, pre in p2ah:
        infos[i] = preimage_info(pre) if pre is not None else None
    changed = True
    authorised = set()
    while changed:
        changed = False
        for i, txin, pre in p2ah:
            if i in authorised or infos[i] is None:
                continue
            if sum(1 for n in infos[i]['names'] if n in held) >= infos[i]['m']:
                authorised.add(i)
                if is_authority_name(txin.asset):
                    held.add(txin.asset)
                changed = True
    for i, txin, pre in p2ah:
        v = txin.value_sats(asset_aware=True)
        res.append({'input': i, 'address': txin.address,
                    'spends': (f'{v / COIN} {txin.asset}' if txin.asset else f'{v / COIN}') if v is not None else 'unknown',
                    'required': infos[i]['m'] if infos[i] else None,
                    'names': infos[i]['names'] if infos[i] else None,
                    'tokens': sorted(n for n in (infos[i]['names'] if infos[i] else []) if n in held),
                    'authorised': i in authorised})
    return res


def consent_lines(wallet: 'Abstract_Wallet', tx: PartialTransaction) -> List[str]:
    '''What signing this transaction with this wallet would authorise; empty if nothing.'''
    mine = set()
    unknown_inputs = False
    for txin in tx.inputs():
        if txin.address is None:
            unknown_inputs = True
            continue
        if is_authority_name(txin.asset) and wallet.is_mine(txin.address) and not txin.is_complete():
            mine.add(txin.asset)
    if not mine:
        return []
    lines = []
    for t in token_controlled_inputs(tx):
        names = t['names']
        if names is None:
            lines.append(f'{", ".join(sorted(mine))} may authorise this transaction to spend {t["spends"]} '
                         f'from {t["address"]} (its preimage is not in the transaction)')
        elif any(n in mine for n in names):
            for n in sorted(mine & set(names)):
                lines.append(f'{n} authorises this transaction to spend: {t["spends"]} from {t["address"]}')
    if unknown_inputs:
        lines.append(f'{", ".join(sorted(mine))} may authorise inputs whose transactions are not in the PSBT')
    return lines


def check_consent(wallet: 'Abstract_Wallet', tx: PartialTransaction, allow_assetauth: bool) -> None:
    if allow_assetauth or not isinstance(tx, PartialTransaction):
        return
    lines = consent_lines(wallet, tx)
    if lines:
        raise AssetAuthConsentRequired(lines)
