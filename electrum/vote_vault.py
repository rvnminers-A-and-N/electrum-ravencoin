# Vote tokens (BASE^PART) and vault assets (^NAME) on the wallet side.
#
# Vote tokens (vote-tokens spec): the holder of BASE! registers a vote on a source asset. Every
# coin of the source that existed after the snapshot block S is a claim right of its holder,
# credited when the coin is spent in (S, E]. A claim is a transaction with an input of the holder
# that creates more BASE^PART than it spends; casting is a transfer to tally(V, option).
# The server keeps no per-holder amounts, so the wallet works out its own rights from its
# history: the same rule as the node (VC-1, VC-4, VC-5), replayed over its own coins and claims.
#
# Vault assets (vault-assets spec): units of ^NAME are backed by an escrowed fund. Melting
# units pays out their share of the fund (released by consensus, so the transaction's outputs
# exceed its coin inputs); anybody can top up the fund; holders vote on the vault's binding
# proposal with an asset voting ballot spending one coin of each holder.

from collections import defaultdict
from typing import TYPE_CHECKING, Dict, List, Optional, Sequence, Tuple
import struct

from . import bitcoin
from .bitcoin import construct_script, opcodes
from .assets_v2 import vote_tally_hash160
from .transaction import PartialTransaction, PartialTxInput, PartialTxOutput
from .util import NotEnoughFunds, UserFacingException

if TYPE_CHECKING:
    from .wallet import Abstract_Wallet

COIN = 10 ** 8
MAX_MONEY = 21_000_000_000 * COIN   # both chains (assets-v2 conventions)
INT64_MAX = 2 ** 63 - 1
VOTE_FINAL_DELAY = 60      # the tally is final from E + 60 (getvotetokentally)
VAULT_VOTE_DELAY = 60      # ballots from S + 60 (VV-5)

VAULT_MAGIC = b'VLT'
VAULT_TOPUP, VAULT_MELT = 2, 3
BALLOT_YES, BALLOT_NO, BALLOT_ABSTAIN = 0, 1, 0xffff


class VoteVaultError(UserFacingException):
    pass


# ---------------------------------------------------------------- scripts and payloads

def _str(b: bytes) -> bytes:
    assert len(b) < 256
    return bytes([len(b)]) + b


def op_return_script(payload: bytes) -> bytes:
    return bytes.fromhex(construct_script([opcodes.OP_RETURN, payload]))


def vault_payload(op: int, name: str, *, amount: int = None, payout: int = None, deposit: int = None) -> bytes:
    '''VLT version 1 payload of a TOPUP or MELT (vault spec section 4).'''
    d = VAULT_MAGIC + b'\x01' + bytes([op]) + _str(name.encode('ascii'))
    if op == VAULT_TOPUP:
        assert deposit is not None and deposit >= 1
        d += struct.pack('<q', deposit)
    elif op == VAULT_MELT:
        assert amount is not None and amount >= 1 and payout is not None and payout >= 0
        d += struct.pack('<qq', amount, payout)
    else:
        raise ValueError(f'operation {op} is not built by the wallet')
    return d


def ballot_payload(proposal_txid: str, snapshot_block_hash: str, choice: int) -> bytes:
    '''Asset voting ballot (AV version 01, type 02) as the node's VaultBallotScript: the proposal
    txid and the first 8 bytes of the snapshot block hash, both in internal byte order, then
    the choice (0 yes, 1 no, ffff abstain) little-endian.'''
    if choice not in (BALLOT_YES, BALLOT_NO, BALLOT_ABSTAIN):
        raise ValueError('choice')
    return (b'AV\x01\x02' + bytes.fromhex(proposal_txid)[::-1]
            + bytes.fromhex(snapshot_block_hash)[::-1][:8] + struct.pack('<H', choice))


def vote_tally_address(vote_name: str, option: int, *, net=None) -> str:
    return bitcoin.hash160_to_p2pkh(vote_tally_hash160(vote_name.encode('ascii'), option), net=net)


# ---------------------------------------------------------------- vault arithmetic (spec 6)

def vault_face_down(units: int, fund: int, circulating: int) -> int:
    '''What a melt of `units` may pay out at most; the last melt takes the whole fund.'''
    if circulating <= 0:
        return 0
    if units >= circulating:
        return fund
    return units * fund // circulating


def vault_face_up(units: int, fund: int, circulating: int) -> int:
    if circulating <= 0:
        return 0
    up = -(-units * fund // circulating)
    return up if up <= INT64_MAX else -1     # as the node: -1 when it does not fit 64 bits


# ---------------------------------------------------------------- vote token rights

def vote_source_matches(source: str, asset: str) -> bool:
    if source.endswith('#'):
        return asset.startswith(source) and len(asset) > len(source)
    return asset == source


def floor_units(amount: int, units: int) -> int:
    q = 10 ** (8 - units)
    return amount // q * q


def available_rights(credited: int, claimed: int, num: int, den: int, units: int) -> int:
    '''VC-5: floor_units(credited x num / den) - claimed, the product capped at MAX_MONEY as the
    node does (no vote can mint more, VC-6).'''
    return floor_units(min(credited * num // den, MAX_MONEY), units) - claimed


def attribute_claim(rights: Dict[str, dict], holders: Sequence[str], minted: int, num: int, den: int,
                    units: int) -> Optional[Dict[str, int]]:
    '''VC-5: the authorised holders in order of their first input each contribute
    min(available, remaining). Returns {holder: contribution}, or None if they can't cover it
    (bad-vote-claim-exceeds-rights). `rights`: holder -> {'credited', 'claimed'}.'''
    remaining = minted
    out = {}
    for a in dict.fromkeys(holders):
        r = rights.get(a) or {'credited': 0, 'claimed': 0}
        take = min(max(available_rights(r['credited'], r['claimed'], num, den, units), 0), remaining)
        out[a] = take
        remaining -= take
    return out if remaining == 0 else None


def vote_window_state(info: dict, height: int) -> str:
    '''State of a vote for the next block `height`: before the snapshot has passed, open for
    claims and casts, closed (after E), or final (tally final from E + 60).'''
    S, E = info['snapshot_height'], info['end_height']
    if height <= S:
        return 'snapshot pending'
    if height <= E:
        return 'open'
    if height - 1 >= E + VOTE_FINAL_DELAY:
        return 'final'
    return 'closed'


def compute_vote_rights(wallet: 'Abstract_Wallet', vote_name: str, info: dict, units: int) -> Dict[str, dict]:
    '''The wallet's rights in a vote, per holder address:
    {'credited', 'claimed', 'available_now', 'unspent' (snapshot coins still unspent),
     'unspent_amount', 'claimable' (what a claim spending them mints), 'pending_claim'}.
    Replays VC-1/VC-4/VC-5 over the wallet's coins and claims in chain order, then the mempool.
    A claim with an input of a holder outside the wallet is attributed as if that holder had
    no rights (the wallet itself never builds such claims).'''
    S, E = int(info['snapshot_height']), int(info['end_height'])
    num, den = int(info['ratio'][0]), int(info['ratio'][1])
    source = info['source']
    next_h = wallet.adb.get_local_height() + 1
    coins = {}            # prevout str -> PartialTxInput (all coins of the wallet, spent or not)
    for addr in wallet.get_addresses():
        for prevout, c in wallet.adb.get_addr_outputs(addr).items():
            coins[prevout.to_str()] = c

    def is_snapshot(c) -> bool:
        return bool(c.asset) and vote_source_matches(source, c.asset) and 0 < c.block_height <= S

    # Transactions that can credit or claim: those spending a coin of the wallet after S.
    cand = {}
    for c in coins.values():
        if c.spent_txid and (c.spent_height is None or c.spent_height <= 0 or c.spent_height > S):
            cand[c.spent_txid] = None
    order = []
    for txid in cand:
        tx = wallet.db.get_transaction(txid)
        if tx is None:
            continue
        mined = wallet.adb.get_tx_height(txid)
        h = mined.height if mined.height > 0 else None
        order.append(((h if h is not None else float('inf')), mined.txpos if mined.txpos is not None else -1, txid, tx, h))
    order.sort(key=lambda x: (x[0], x[1]))

    credited = defaultdict(int)
    claimed = defaultdict(int)
    pending = {}
    holders = set()
    for c in coins.values():
        if is_snapshot(c):
            holders.add(c.address)
    for _h, _pos, txid, tx, h in order:
        height = h if h is not None else next_h
        in_window = S < height <= E
        v_in = 0
        auth = []
        for txin in tx.inputs():
            prev = coins.get(txin.prevout.to_str())
            auth.append(prev.address if prev else None)
            if prev is None:
                continue
            if prev.asset == vote_name:
                v_in += prev.value_sats(asset_aware=True) or 0
            if in_window and is_snapshot(prev):
                credited[prev.address] += prev.value_sats(asset_aware=True) or 0
        v_out = sum(o.asset_aware_value() for o in tx.outputs() if o.asset == vote_name)
        minted = v_out - v_in
        if minted <= 0 or not in_window:
            continue
        remaining = minted
        for a in dict.fromkeys(auth):
            if a is None:
                continue
            holders.add(a)
            take = min(max(available_rights(credited[a], claimed[a], num, den, units), 0), remaining)
            claimed[a] += take
            remaining -= take
            if h is None:
                pending[a] = txid
    window_open = vote_window_state(info, next_h) == 'open'
    out = {}
    for a in sorted(holders | set(credited)):
        unspent = [c for c in coins.values() if c.address == a and is_snapshot(c) and not c.spent_txid]
        u_amount = sum(c.value_sats(asset_aware=True) or 0 for c in unspent)
        out[a] = {
            'credited': credited[a],
            'claimed': claimed[a],
            'available_now': max(0, available_rights(credited[a], claimed[a], num, den, units)),
            'unspent': unspent,
            'unspent_amount': u_amount,
            'claimable': max(0, available_rights(credited[a] + u_amount, claimed[a], num, den, units)) if window_open else 0,
            'pending_claim': pending.get(a),
        }
    return out


# ---------------------------------------------------------------- transaction building

def _fee_rate_estimator(wallet: 'Abstract_Wallet', fee):
    if fee is None:
        return wallet.config.estimate_fee
    if callable(fee):
        return fee
    return lambda size: fee


def make_custom_tx(wallet: 'Abstract_Wallet', *, inputs: Sequence[PartialTxInput], outputs: Sequence[PartialTxOutput],
                   release: int = 0, fee_from_output: Optional[int] = None, change_addr: str = None,
                   fee=None, coins: Sequence[PartialTxInput] = None, need_coin_input_of: Sequence[str] = ()) -> PartialTransaction:
    '''A transaction with fixed inputs and outputs in this order, whose assets need not balance
    (claims mint, melts burn units): coins of the wallet are added for the coin side, then a
    change output. `release` is coin the consensus rules release into the transaction (a melt's
    payout); with fee_from_output the fee comes out of that output instead of the wallet.
    `need_coin_input_of`: addresses that must sign with a plain coin when they have no fixed input.'''
    estimator = _fee_rate_estimator(wallet, fee)
    inputs = list(inputs)
    used = {i.prevout.to_str() for i in inputs}
    plain = [c for c in (coins if coins is not None else wallet.get_spendable_coins(None, nonlocal_only=False))
             if not c.asset and c.prevout.to_str() not in used]
    plain.sort(key=lambda c: -c.value_sats())
    have_addr = {i.address for i in inputs}
    for a in need_coin_input_of:
        if a in have_addr:
            continue
        c = next((c for c in plain if c.address == a), None)
        if c is None:
            raise VoteVaultError(f'{a} has no coin to sign with: send it a little coin first')
        inputs.append(c)
        plain.remove(c)
        used.add(c.prevout.to_str())
        have_addr.add(a)
    for i in inputs:
        wallet.add_input_info(i)
    if change_addr is None:
        # an imported wallet may have no change address: then the first input's, or a receiving one
        addrs = wallet.get_change_addresses_for_new_transaction()
        change_addr = addrs[0] if addrs else next((i.address for i in inputs if i.address and wallet.is_mine(i.address)),
                                                   None) or wallet.get_receiving_address()
    change_script = bytes.fromhex(bitcoin.address_to_script(change_addr))
    dust = wallet.dust_threshold()
    fee_needed = 0
    for _ in range(20):
        ins = list(inputs)
        outs = [PartialTxOutput(scriptpubkey=o.scriptpubkey, value=o.value) for o in outputs]
        out_sum = sum(o.value for o in outs)
        from_payout = False
        if fee_from_output is not None:
            o = outs[fee_from_output]
            if o.value - fee_needed > dust:
                o.value -= fee_needed
                out_sum -= fee_needed
                from_payout = True
        need = out_sum + (0 if from_payout else fee_needed)
        in_sum = release + sum(i.value_sats() for i in ins)
        for c in plain:
            if in_sum >= need:
                break
            wallet.add_input_info(c)
            ins.append(c)
            in_sum += c.value_sats()
        if in_sum < need:
            raise NotEnoughFunds()
        change = in_sum - need
        if change > dust:
            outs.append(PartialTxOutput(scriptpubkey=change_script, value=change))
        tx = PartialTransaction.from_io(ins, outs, locktime=wallet.adb.get_local_height(), BIP69_sort=False)
        tx.set_rbf(True)
        size = tx.estimated_size()
        fee_min = estimator(size)
        paid = in_sum - sum(o.value for o in outs)
        if paid >= fee_min:
            tx.add_info_from_wallet(wallet)
            return tx
        fee_needed = fee_min
    raise VoteVaultError('could not settle the fee')


def _asset_out(address: str, amount: int, asset: str) -> PartialTxOutput:
    return PartialTxOutput.from_address_and_value(address, amount, asset=asset)


def make_vote_claim_tx(wallet: 'Abstract_Wallet', vote_name: str, info: dict, units: int, *,
                       to_address: str = None, holders: Sequence[str] = None, amount: int = None,
                       cast_option: int = None, fee=None) -> Tuple[PartialTransaction, int]:
    '''A claim (VC-4): spends the wallet's unspent snapshot coins of the chosen holders back to
    the same holder, signs with a coin of every holder that has rights, and mints what they can
    claim to `to_address` (or to tally(V, cast_option): claim and vote in one transaction).
    Returns (tx, minted).'''
    height = wallet.adb.get_local_height() + 1
    if vote_window_state(info, height) != 'open':
        raise VoteVaultError(f'{vote_name} takes claims in blocks {info["snapshot_height"] + 1} to {info["end_height"]}')
    rights = compute_vote_rights(wallet, vote_name, info, units)
    if holders is not None:
        rights = {a: r for a, r in rights.items() if a in holders}
    waiting = {a: r['pending_claim'] for a, r in rights.items() if r['pending_claim']}
    usable = {a: r for a, r in rights.items() if r['claimable'] > 0 and a not in waiting}
    if not usable:
        if waiting:
            a, txid = next(iter(waiting.items()))
            raise VoteVaultError(f'Nothing to claim now: a claim of {vote_name} for {a} is waiting in the mempool ({txid}): '
                                 'one unconfirmed claim per vote and holder')
        raise VoteVaultError(f'Nothing to claim: no address of this wallet held {info["source"]} after block '
                             f'{info["snapshot_height"]}, or all claimed')
    total = sum(r['claimable'] for r in usable.values())
    minted = total if amount is None else amount
    if minted <= 0 or minted > total:
        raise VoteVaultError(f'At most {total} can be claimed now')
    if minted != floor_units(minted, units):
        raise VoteVaultError(f'The amount must be a multiple of {10 ** (8 - units)} (units {units})')
    inputs, outputs, sign_with = [], [], []
    for a, r in usable.items():
        if r['unspent']:
            inputs.extend(r['unspent'])
            by_asset = defaultdict(int)
            for c in r['unspent']:
                by_asset[c.asset] += c.value_sats(asset_aware=True)
            for asset, v in sorted(by_asset.items()):
                outputs.append(_asset_out(a, v, asset))      # the snapshot coins go back to their holder
        else:
            sign_with.append(a)                               # credited only: sign with one of its coins
    if cast_option is not None:
        if not 0 <= cast_option < int(info['options']):
            raise VoteVaultError('no such option')
        dest = vote_tally_address(vote_name, cast_option)
    else:
        dest = to_address or wallet.get_receiving_address()
    outputs.append(_asset_out(dest, minted, vote_name))
    tx = make_custom_tx(wallet, inputs=inputs, outputs=outputs, need_coin_input_of=sign_with, fee=fee)
    return tx, minted


def make_vote_cast_tx(wallet: 'Abstract_Wallet', vote_name: str, info: dict, option: int, amount: int, *,
                      fee=None) -> PartialTransaction:
    '''Casting (VT-4): a transfer of held vote tokens to tally(V, option). Final once mined.'''
    height = wallet.adb.get_local_height() + 1
    if vote_window_state(info, height) != 'open':
        raise VoteVaultError(f'{vote_name} can be cast in blocks {info["snapshot_height"] + 1} to {info["end_height"]}')
    if not 0 <= option < int(info['options']):
        raise VoteVaultError('no such option')
    coins = wallet.get_spendable_coins(None, nonlocal_only=False)
    v_coins = [c for c in coins if c.asset == vote_name]
    have = sum(c.value_sats(asset_aware=True) for c in v_coins)
    if amount > have:
        raise VoteVaultError(f'The wallet holds {have} of {vote_name}')
    out = _asset_out(vote_tally_address(vote_name, option), amount, vote_name)
    return wallet.make_unsigned_transaction(coins=[c for c in coins if c.asset in (None, vote_name)],
                                            outputs=[out], fee=fee)


def vote_tallies(balances: Sequence[int], minted: int) -> dict:
    '''Per option amount and share of the cast votes, as getvotetokentally.'''
    cast = sum(balances)
    return {'options': [{'option': i, 'amount': b, 'share': (b / cast) if cast else 0.0} for i, b in enumerate(balances)],
            'cast': cast, 'minted': minted, 'not_cast': max(0, minted - cast)}


def make_vault_topup_tx(wallet: 'Abstract_Wallet', name: str, deposit: int, *, fee=None) -> PartialTransaction:
    '''TOPUP (anyone): the payload output carries the deposit into the fund.'''
    if deposit < 1:
        raise VoteVaultError('the deposit must be at least 1 sat')
    out = PartialTxOutput(scriptpubkey=op_return_script(vault_payload(VAULT_TOPUP, name, deposit=deposit)), value=deposit)
    return make_custom_tx(wallet, inputs=[], outputs=[out], fee=fee)


def make_vault_melt_tx(wallet: 'Abstract_Wallet', name: str, units_amount: int, state: dict, *,
                       to_address: str = None, payout: int = None, fee=None) -> Tuple[PartialTransaction, int]:
    '''MELT (holders): the units leave circulation and their share of the fund is released to
    `to_address`, the fee taken from it (VL-5). `state` is vault.get_info's (settled to the tip);
    the payout is face_down at the next block. Returns (tx, payout).'''
    nxt = state.get('next_block') or {}
    fund = int(nxt.get('fund', state['fund']))
    circ = int(state['circulating'])
    if not 1 <= units_amount <= circ:
        raise VoteVaultError(f'1 to {circ} units can be melted')
    most = vault_face_down(units_amount, fund, circ)
    if payout is None:
        payout = most
    if payout > most:
        raise VoteVaultError(f'the payout can be at most {most}')
    coins = [c for c in wallet.get_spendable_coins(None, nonlocal_only=False) if c.asset == name]
    coins.sort(key=lambda c: -(c.block_height if c.block_height > 0 else 10 ** 9))
    ins, have, change_addr = [], 0, None
    for c in coins:
        if have >= units_amount:
            break
        ins.append(c)
        have += c.value_sats(asset_aware=True)
        change_addr = change_addr or c.address
    if have < units_amount:
        raise VoteVaultError(f'The wallet holds only {have} of {name}')
    to_address = to_address or wallet.get_receiving_address()
    outs = [PartialTxOutput(scriptpubkey=op_return_script(vault_payload(VAULT_MELT, name, amount=units_amount, payout=payout)), value=0),
            PartialTxOutput(scriptpubkey=bytes.fromhex(bitcoin.address_to_script(to_address)), value=payout)]
    if have > units_amount:
        outs.append(_asset_out(change_addr, have - units_amount, name))
    tx = make_custom_tx(wallet, inputs=ins, outputs=outs, release=payout,
                        fee_from_output=1 if payout > 0 else None, fee=fee)
    return tx, payout


def vault_ballot_holders(wallet: 'Abstract_Wallet', name: str, snapshot_height: int) -> List[str]:
    '''Addresses of the wallet whose weight in a vault vote can be positive: they had units of
    `name` after block S (a coin created at or before S that was unspent after S).'''
    out = []
    for addr in wallet.get_addresses():
        for c in wallet.adb.get_addr_outputs(addr).values():
            if c.asset == name and 0 < c.block_height <= snapshot_height and \
                    (not c.spent_txid or c.spent_height is None or c.spent_height <= 0 or c.spent_height > snapshot_height):
                out.append(addr)
                break
    return out


def make_vault_ballot_tx(wallet: 'Abstract_Wallet', name: str, proposal: dict, snapshot_block_hash: str, choice: int, *,
                         fee=None) -> PartialTransaction:
    '''A ballot on the vault's binding proposal (VV-5): one input of every holder of the wallet
    with a weight (its units, which go back to it, or a plain coin), and the AV ballot output.'''
    height = wallet.adb.get_local_height() + 1
    S, E = int(proposal['snapshot_height']), int(proposal['end_height'])
    if not S + VAULT_VOTE_DELAY <= height <= E:
        raise VoteVaultError(f'Voting is open in blocks {S + VAULT_VOTE_DELAY} to {E}')
    holders = vault_ballot_holders(wallet, name, S)
    if not holders:
        raise VoteVaultError(f'No address of this wallet held {name} after block {S}')
    coins = wallet.get_spendable_coins(None, nonlocal_only=False)
    ins, outs, sign_with = [], [], []
    for a in holders:
        unit_coin = next((c for c in coins if c.address == a and c.asset == name), None)
        if unit_coin is not None:
            ins.append(unit_coin)
            outs.append(_asset_out(a, unit_coin.value_sats(asset_aware=True), name))
        else:
            sign_with.append(a)
    outs.append(PartialTxOutput(scriptpubkey=op_return_script(ballot_payload(proposal['txid'], snapshot_block_hash, choice)), value=0))
    return make_custom_tx(wallet, inputs=ins, outputs=outs, need_coin_input_of=sign_with, fee=fee)


# ---------------------------------------------------------------- server reads (protocol 1.13)

async def fetch_vote(network, vote_name: str) -> Tuple[dict, int, int]:
    '''(vote record from blockchain.asset.vote.get_info, units of the vote token, minted).'''
    info = await network.get_vote_info(vote_name)
    if not info:
        raise VoteVaultError(f'{vote_name} is not a vote token the server knows')
    meta = await network.get_asset_metadata(vote_name) or {}
    units = int(meta.get('divisions', 0))
    minted = int(meta.get('sats_in_circulation', 0))
    return info, units, minted


async def fetch_vote_tally(network, vote_name: str, info: dict, minted: int) -> dict:
    '''The tally: what the tally addresses received (VT-4). Nobody can spend from them, so that is
    their balance, plus, once VT-7 has pruned the vote's coins (tally coins included), the
    values of the pruned coins, which a protocol 1.14 server lists in their history.'''
    balances = []
    for i, addr in enumerate(info['tally_addresses']):
        sh = bitcoin.address_to_scripthash(addr)
        b = await network.get_asset_balance_for_scripthash(sh, vote_name)
        amount = int(b['confirmed']) + int(b['unconfirmed'])
        if info.get('pruned') or info.get('pruned_coins'):
            for item in await network.get_history_for_scripthash(sh):
                p = item.get('vote_prune')
                if p and p.get('asset') == vote_name:
                    amount += int(p.get('value') or 0)
        balances.append(amount)
    res = vote_tallies(balances, minted)
    for o, addr in zip(res['options'], info['tally_addresses']):
        o['address'] = addr
    return res


def vault_proposal(info: Optional[dict]) -> Optional[dict]:
    '''The binding proposal of a vault.get_info result: flat under protocol 1.15, nested under
    'proposal' before (1.13/1.14). Integer amounts either way.'''
    p = (info or {}).get('proposal')
    if not p:
        return None
    if isinstance(p.get('proposal'), dict):
        q = dict(p['proposal'])
        for k, v in p.items():
            if k != 'proposal':
                q.setdefault(k, v)
        return q
    return p
