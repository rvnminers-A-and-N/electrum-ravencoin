# fee_split (docs/proposals/fee-split.md, deployment bit 19): asset fees are split between burn, a future-miner
# pool and a governed community fund. Nothing changes for the fees a wallet pays (the split is read from the
# fee output); the community fund has its own payloads: one OP_RETURN output, one minimal push of
#   "FND" 01 op fields    (at most 255 bytes), whose value is the deposit:
#   1 PROPOSE amount i64, payee str (P2PKH/P2SH script), document_hash 32, title str (1..64 bytes 0x20..0x7e)
#   2 BALLOT  proposal txid 32 (internal order), choice u8 (0 yes, 1 no, 2 abstain)
#   3 EXECUTE proposal txid 32, amount i64 (the fund releases it into the tx: fee = inputs + amount - outputs)
#   4 VETO    proposal txid 32 (coinbase only)
#   5 DONATE  target u8 (0 pool, 1 fund)

import struct
from typing import TYPE_CHECKING, List, Optional

from . import bitcoin
from .transaction import PartialTransaction, PartialTxOutput, Transaction
from .util import UserFacingException

if TYPE_CHECKING:
    from .wallet import Abstract_Wallet

MAGIC = b'FND'
VERSION = 1
COIN = 100_000_000
MAX_MONEY = 21_000_000_000 * COIN
OP_PROPOSE, OP_BALLOT, OP_EXECUTE, OP_VETO, OP_DONATE = 1, 2, 3, 4, 5
OPS = {1: 'propose', 2: 'ballot', 3: 'execute', 4: 'veto', 5: 'donate'}
CHOICES = {'yes': 0, 'no': 1, 'abstain': 2}
TARGETS = {'pool': 0, 'fund': 1}
MAX_BALLOT_INPUTS = 200


class FeeSplitError(UserFacingException):
    pass


# ---------------------------------------------------------------- split arithmetic (4.3)

def split_amounts(amount: int, shares: dict) -> dict:
    '''How a fee output of `amount` is split: pool and fund rounded down, the rest burned.'''
    pool = amount * int(shares['pool']) // 10000
    fund = amount * int(shares['fund']) // 10000
    return {'amount': amount, 'burn': amount - pool - fund, 'pool': pool, 'fund': fund}


def split_line(amount: int, info: Optional[dict], unit: str, fmt=None) -> Optional[str]:
    '''The issue confirm line, once fee_split is active: "500 RVN fee: 250 burned, 150 to the miner pool,
    100 to the community fund". None while it is not active (or the server serves no fee split).'''
    if not info or not info.get('active') or not info.get('shares'):
        return None
    s = split_amounts(amount, info['shares'])
    f = fmt or (lambda v: f'{v / COIN:f}'.rstrip('0').rstrip('.'))
    return (f'{f(amount)} {unit} fee: {f(s["burn"])} burned, {f(s["pool"])} to the miner pool, '
            f'{f(s["fund"])} to the community fund')


# ---------------------------------------------------------------- payloads

def _push(data: bytes) -> bytes:
    if len(data) <= 75:
        return bytes([len(data)]) + data
    if len(data) <= 255:
        return b'\x4c' + bytes([len(data)]) + data
    raise FeeSplitError('payload longer than 255 bytes')


def payload_script(op: int, body: bytes) -> bytes:
    return b'\x6a' + _push(MAGIC + bytes([VERSION, op]) + body)


def _txid_internal(txid: str) -> bytes:
    b = bytes.fromhex(txid)
    if len(b) != 32:
        raise FeeSplitError(f'{txid} is not a txid')
    return b[::-1]


def _check_amount(amount: int):
    if not COIN <= amount <= MAX_MONEY:
        raise FeeSplitError('the amount must be between 1 coin and the money supply')


def _payee_ok(s: bytes) -> bool:
    return (len(s) == 25 and s[:3] == b'\x76\xa9\x14' and s[23:] == b'\x88\xac') or \
           (len(s) == 23 and s[:2] == b'\xa9\x14' and s[22:] == b'\x87')


def propose_script(amount: int, payee_address: str, title: str, document_hash: str) -> bytes:
    _check_amount(amount)
    payee = bytes.fromhex(bitcoin.address_to_script(payee_address))
    if not _payee_ok(payee):
        raise FeeSplitError('the payee must be a P2PKH or P2SH address')
    t = title.encode('ascii', 'replace')
    if not 1 <= len(t) <= 64 or any(c < 0x20 or c > 0x7e for c in t):
        raise FeeSplitError('the title must be 1 to 64 printable ASCII characters')
    doc = bytes.fromhex(document_hash)
    if len(doc) != 32:
        raise FeeSplitError('the document hash must be 32 bytes (64 hex characters)')
    body = struct.pack('<q', amount) + bytes([len(payee)]) + payee + doc[::-1] + bytes([len(t)]) + t
    return payload_script(OP_PROPOSE, body)


def ballot_script(proposal_txid: str, choice: str) -> bytes:
    if choice not in CHOICES:
        raise FeeSplitError('choice: yes, no or abstain')
    return payload_script(OP_BALLOT, _txid_internal(proposal_txid) + bytes([CHOICES[choice]]))


def execute_script(proposal_txid: str, amount: int) -> bytes:
    _check_amount(amount)
    return payload_script(OP_EXECUTE, _txid_internal(proposal_txid) + struct.pack('<q', amount))


def donate_script(target: str) -> bytes:
    if target not in TARGETS:
        raise FeeSplitError('target: pool or fund')
    return payload_script(OP_DONATE, bytes([TARGETS[target]]))


def decode_payload(script: bytes) -> Optional[dict]:
    '''The decoded payload of an output script, None if it is not one; FeeSplitError for a bad one (as the
    node refuses it: unknown version or op, a missing field, bytes after the last field, a non-minimal push).'''
    script = bytes(script)
    if len(script) < 2 or script[0] != 0x6a:
        return None
    op = script[1]
    if 0 < op < 0x4c:
        n, i = op, 2
    elif op == 0x4c and len(script) >= 3:
        n, i = script[2], 3
    else:
        return None
    b = script[i:i + n]
    if b[:3] != MAGIC:
        return None
    if len(b) != n or i + n != len(script) or (op == 0x4c) != (n > 75):
        raise FeeSplitError('bad payload push')
    if len(b) < 5 or b[3] != VERSION or b[4] not in OPS:
        raise FeeSplitError('unknown payload version or operation')
    kind, j, out = b[4], 5, {'op': OPS[b[4]]}

    def take(k):
        nonlocal j
        if len(b) < j + k:
            raise FeeSplitError('truncated payload')
        v = b[j:j + k]
        j += k
        return v

    def amount():
        v, = struct.unpack('<q', take(8))
        _check_amount(v)
        return v
    if kind == OP_PROPOSE:
        out['amount'] = amount()
        payee = take(take(1)[0])
        if not _payee_ok(payee):
            raise FeeSplitError('payee is not a P2PKH or P2SH script')
        out['payee'] = bitcoin.script_to_address(payee.hex())
        out['document_hash'] = take(32)[::-1].hex()
        t = take(take(1)[0])
        if not 1 <= len(t) <= 64 or any(c < 0x20 or c > 0x7e for c in t):
            raise FeeSplitError('bad title')
        out['title'] = t.decode('ascii')
    elif kind in (OP_BALLOT, OP_EXECUTE, OP_VETO):
        out['proposal'] = take(32)[::-1].hex()
        if kind == OP_BALLOT:
            c = take(1)[0]
            if c not in CHOICES.values():
                raise FeeSplitError('bad choice')
            out['choice'] = {v: k for k, v in CHOICES.items()}[c]
        elif kind == OP_EXECUTE:
            out['amount'] = amount()
    else:
        t = take(1)[0]
        if t not in TARGETS.values():
            raise FeeSplitError('bad target')
        out['target'] = {v: k for k, v in TARGETS.items()}[t]
    if j != len(b):
        raise FeeSplitError('bytes after the last field')
    return out


def tx_payload(tx: Transaction) -> Optional[dict]:
    '''The fund payload of a transaction (decoded, with its output index and value), None without one.'''
    for n, o in enumerate(tx.outputs()):
        try:
            d = decode_payload(o.scriptpubkey)
        except FeeSplitError:
            continue
        if d is not None:
            d.update(index=n, value=o.value)
            return d
    return None


def tx_release(tx: Transaction) -> int:
    '''Coin the fund releases into a transaction (an EXECUTE payload): its fee is inputs + this - outputs.'''
    d = tx_payload(tx)
    return d['amount'] if d and d['op'] == 'execute' else 0


# ---------------------------------------------------------------- transactions

def make_propose_tx(wallet: 'Abstract_Wallet', amount: int, payee_address: str, title: str, document_hash: str,
                    deposit: int, *, fee=None, coins=None) -> PartialTransaction:
    '''A proposal; its deposit goes to the fund. `coins` limits the coins it may spend (coins spent here are
    created anew at the proposal's height, so they no longer vote on it).'''
    from .vote_vault import make_custom_tx
    out = PartialTxOutput(scriptpubkey=propose_script(amount, payee_address, title, document_hash), value=deposit)
    return make_custom_tx(wallet, inputs=[], outputs=[out], fee=fee, coins=coins)


def make_donate_tx(wallet: 'Abstract_Wallet', target: str, amount: int, *, fee=None) -> PartialTransaction:
    from .vote_vault import make_custom_tx
    if amount < 1:
        raise FeeSplitError('a donation is at least 1 sat')
    return make_custom_tx(wallet, inputs=[], outputs=[PartialTxOutput(scriptpubkey=donate_script(target), value=amount)],
                          fee=fee)


def make_execute_tx(wallet: 'Abstract_Wallet', proposal: dict, *, fee=None) -> PartialTransaction:
    '''Pays the payee from the fund: the payload releases the amount, the wallet pays the fee.'''
    from .vote_vault import make_custom_tx
    if proposal.get('status') != 'payable':
        raise FeeSplitError(f'the proposal is {proposal.get("status")}, not payable')
    amount = int(proposal['amount'])
    outs = [PartialTxOutput(scriptpubkey=execute_script(proposal['txid'], amount), value=0),
            PartialTxOutput.from_address_and_value(proposal['payee'], amount)]
    return make_custom_tx(wallet, inputs=[], outputs=outs, release=amount, fee=fee)


def ballot_coins(wallet: 'Abstract_Wallet', proposal_height: int) -> list:
    '''The wallet's coins that vote on a proposal of block proposal_height: plain coins created before it.'''
    return [c for c in wallet.get_spendable_coins(None, nonlocal_only=True)
            if not c.asset and 0 < (c.block_height or 0) < proposal_height]


def make_ballot_txs(wallet: 'Abstract_Wallet', proposal: dict, choice: str, *, fee=None,
                    max_inputs: int = MAX_BALLOT_INPUTS) -> List[PartialTransaction]:
    '''Ballots: every coin created before the proposal is spent back to the wallet with a BALLOT payload, in as many
    transactions as needed. The fee comes out of the spent coins (a ballot's weight is its inputs' value).'''
    if proposal.get('status') != 'voting':
        raise FeeSplitError(f'the proposal is {proposal.get("status")}, not voting')
    coins = ballot_coins(wallet, int(proposal['height']))
    if not coins:
        raise FeeSplitError('no coin of this wallet is older than the proposal')
    script = ballot_script(proposal['txid'], choice)
    from .vote_vault import _fee_rate_estimator
    estimator = _fee_rate_estimator(wallet, fee)
    txs = []
    for k in range(0, len(coins), max_inputs):
        batch = coins[k:k + max_inputs]
        for c in batch:
            wallet.add_input_info(c)
        total = sum(c.value_sats() for c in batch)
        dest = bytes.fromhex(bitcoin.address_to_script(wallet.get_change_addresses_for_new_transaction()[0]
                                                         if wallet.get_change_addresses_for_new_transaction()
                                                         else wallet.get_receiving_address()))
        fee_paid = 0
        for _ in range(5):
            outs = [PartialTxOutput(scriptpubkey=script, value=0), PartialTxOutput(scriptpubkey=dest, value=total - fee_paid)]
            tx = PartialTransaction.from_io(list(batch), outs, locktime=wallet.adb.get_local_height(), BIP69_sort=False)
            tx.set_rbf(True)
            need = estimator(tx.estimated_size())
            if fee_paid >= need:
                break
            fee_paid = need
        if total - fee_paid <= wallet.dust_threshold():
            continue
        tx.add_info_from_wallet(wallet)
        txs.append(tx)
    if not txs:
        raise FeeSplitError('the coins older than the proposal are too small to pay the ballot fee')
    return txs


# Amount fields of the server's fee-split results (integer base units).
AMOUNT_KEYS = {'balance', 'next_payout', 'paid', 'returned', 'cap_base', 'cap', 'spent', 'available', 'fees',
               'burned', 'to_pool', 'to_fund', 'deposits', 'donations_pool', 'donations_fund', 'amount', 'burn',
               'pool', 'fund', 'deposit', 'yes', 'no', 'abstain', 'cast', 'quorum'}


def fee_burn_addresses() -> set:
    '''The chain's asset-fee burn addresses (4.1): not the global burn address (voluntary burns stay burned).'''
    from . import constants
    b = constants.net.BURN_ADDRESSES
    out = {getattr(b, f) for f in b._fields if f != 'GlobalBurnAddress'}
    m = getattr(constants.net, 'ISSUE_MINEABLE_BURN_ADDRESS', None)
    if m:
        out.add(m)
    return out


def fee_output_total(tx: Transaction) -> int:
    '''Sum of a transaction's fee outputs: plain coin paid to the exact P2PKH script of a fee burn address.'''
    scripts = {bytes.fromhex(bitcoin.address_to_script(a)) for a in fee_burn_addresses()}
    return sum(o.value for o in tx.outputs() if not getattr(o, 'asset', None) and bytes(o.scriptpubkey) in scripts)
