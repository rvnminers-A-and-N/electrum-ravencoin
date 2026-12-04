'''Asset holder votes, versions 1 and 2 (phase 1; doc/asset-voting.md of core feat/qt-voting-v2).

No consensus change: a proposal is an OP_RETURN "AV" vv 01 payload, a ballot an "AV" vv 02 payload in
a transaction whose inputs are signed (ALL) by the holders who vote. A holder's weight is what it
held after the snapshot block S. Version 2 (vv = 02, section 10) also counts token-controlled (P2AH)
addresses: their ballot is a transaction that spends one of their outputs (made with assets_v2),
which the chain allows only when their tokens move; a version 2 proposal is one only in a block with
assets_v2, and a ballot counts only for a proposal of its own version. New proposals are version 2
once assets_v2 is active for the next block (decision V-12), else version 1. The server (protocol 1.15) lists proposals and ballots from its
index and passes the count through to its node (auditvote); the wallet makes and checks its own
ballots and proposals.
'''
import struct
from typing import TYPE_CHECKING, List, Optional, Sequence

from . import bitcoin, constants
from .bitcoin import construct_script, opcodes
from .transaction import PartialTxOutput
from .util import UserFacingException

if TYPE_CHECKING:
    from .wallet import Abstract_Wallet

VOTE_DELAY = 60
MAX_WINDOW = 525600
ABSTAIN = 0xffff
VERSIONS = (1, 2)


class AssetVoteError(UserFacingException):
    pass


def _op_return(payload: bytes) -> bytes:
    return bytes.fromhex(construct_script([opcodes.OP_RETURN, payload]))


def proposal_payload(asset_name: str, document_hash: str, options: int, snapshot_height: int, end_height: int,
                     quorum: int = 1000, threshold: int = 5000, approval: bool = False, signed: bool = False,
                     version: int = 1) -> bytes:
    if version not in VERSIONS:
        raise AssetVoteError('version must be 1 or 2')
    if not 2 <= options <= 16:
        raise AssetVoteError('2 to 16 options')
    if not (1 <= snapshot_height < end_height < 2 ** 31):
        raise AssetVoteError('need 1 <= snapshot height < end height < 2^31')
    if not (0 <= quorum <= 10000 and 0 <= threshold <= 10000):
        raise AssetVoteError('quorum and threshold are 0 to 10000 (1/10000)')
    name = asset_name.encode()
    if not 1 <= len(name) <= 31:
        raise AssetVoteError('asset name of 1 to 31 bytes')
    doc = bytes.fromhex(document_hash)
    if len(doc) != 32:
        raise AssetVoteError('document hash: 32 bytes (SHA256 of the document)')
    flags = (options - 1) | (0x10 if approval else 0) | (0x20 if signed else 0)
    return b'AV' + bytes([version]) + b'\x01' + bytes([flags]) + struct.pack('<IIHH', snapshot_height, end_height, quorum,
                                                                             threshold) + doc + name


def ballot_payload(proposal_txid: str, snapshot_block_hash: str, choice: int, version: int = 1) -> bytes:
    '''A ballot on the chain; its version is the proposal's (a ballot of another version is ignored).'''
    if version not in VERSIONS:
        raise AssetVoteError('version must be 1 or 2')
    if not 0 <= int(choice) <= 0xffff:
        raise AssetVoteError('choice')
    return (b'AV' + bytes([version]) + b'\x02' + bytes.fromhex(proposal_txid)[::-1]
            + bytes.fromhex(snapshot_block_hash)[::-1][:8] + struct.pack('<H', int(choice)))


def decode_vote_data(data: bytes) -> dict:
    '''A proposal or ballot payload (or an OP_RETURN script with exactly one minimal push of one),
    as the node's decodevotedata; AssetVoteError if it is not a valid one.'''
    if data[:1] == bytes([opcodes.OP_RETURN]):
        from .transaction import script_GetOp
        try:
            ops = list(script_GetOp(data[1:]))
        except Exception:
            raise AssetVoteError('bad script')
        if len(ops) != 1 or ops[0][1] is None:
            raise AssetVoteError('not one push after OP_RETURN')
        if bytes.fromhex(construct_script([opcodes.OP_RETURN, ops[0][1]])) != data:
            raise AssetVoteError('not a minimal push')
        data = ops[0][1]
    elif data[:2] != b'AV':
        raise AssetVoteError('not a vote payload')
    if data[:2] != b'AV' or len(data) < 4:
        raise AssetVoteError('not a vote payload')
    if data[2] not in VERSIONS:
        raise AssetVoteError(f'version {data[2]} is not known (1 or 2)')
    if data[3] == 1:
        if not 50 <= len(data) <= 80:
            raise AssetVoteError('a proposal is 50 to 80 bytes')
        flags = data[4]
        if flags & 0xc0:
            raise AssetVoteError('reserved bits set')
        if (flags & 0x0f) == 0:
            raise AssetVoteError('at least two options')
        s, e, q, t = struct.unpack('<IIHH', data[5:17])
        if s < 1 or e <= s or e >= 2 ** 31:
            raise AssetVoteError('heights')
        if q > 10000 or t > 10000:
            raise AssetVoteError('quorum or threshold over 10000')
        return {'type': 'proposal', 'version': data[2], 'options': (flags & 0x0f) + 1, 'method': 'approval' if flags & 0x10 else 'single',
                'ballots': 'signed' if flags & 0x20 else 'chain', 'snapshot_height': s, 'end_height': e,
                'quorum': q, 'threshold': t, 'document_hash': data[17:49].hex(), 'asset_name': data[49:].decode()}
    if data[3] == 2:
        if len(data) != 46:
            raise AssetVoteError('a ballot is 46 bytes')
        choice = struct.unpack('<H', data[44:46])[0]
        return {'type': 'ballot', 'version': data[2], 'proposal': data[4:36][::-1].hex(), 'snapshot_tag': data[36:44].hex(), 'choice': choice}
    raise AssetVoteError(f'type {data[3]} is not known')


def voting_window(proposal_height: int, snapshot_height: int, end_height: int) -> tuple:
    first = max(proposal_height, snapshot_height) + VOTE_DELAY
    return first, end_height, end_height + VOTE_DELAY


def owner_token_of(asset_name: str) -> str:
    n = asset_name.rstrip('#')
    if n.startswith('$'):
        n = n[1:]
    if n.startswith('#'):
        return n  # qualifiers have no owner token
    return n + '!'


def asset_matches(asset_name: str, coin_asset: Optional[str]) -> bool:
    if not coin_asset:
        return False
    if asset_name.endswith('#'):
        return coin_asset.startswith(asset_name) and len(coin_asset) > len(asset_name)
    return coin_asset == asset_name


def holders_at_snapshot(wallet: 'Abstract_Wallet', asset_name: str, snapshot_height: int, *, version: int = 1,
                        assets_v2_height: Optional[int] = None) -> List[str]:
    '''The wallet's key-hash and P2SH addresses that held the asset after block S, and for a version 2 vote
    the token-controlled addresses the wallet knows that held it in outputs made with assets_v2.'''
    def held(addr, made_from=0):
        for c in wallet.adb.get_addr_outputs(addr).values():
            h = c.block_height or 0
            if asset_matches(asset_name, c.asset) and 0 < h <= snapshot_height and h >= made_from and \
                    (not c.spent_txid or c.spent_height is None or c.spent_height <= 0 or c.spent_height > snapshot_height):
                return True
        return False
    out = [addr for addr in wallet.get_addresses() if held(addr)]
    if version >= 2 and assets_v2_height is not None:
        out += [a for a in token_controlled_holders(wallet) if a not in out and held(a, assets_v2_height)]
    return out


def token_controlled_holders(wallet: 'Abstract_Wallet') -> List[str]:
    '''The token-controlled addresses this wallet knows (added, or 1-of-1 of a token it holds).'''
    try:
        from . import assetauth
        return sorted(assetauth.known_addresses(wallet))
    except Exception:
        return []


def is_token_controlled(address: str) -> bool:
    from . import asset_vote_count as avc
    h = avc.holder_of_address(address)
    return bool(h and h[0] == avc.AUTH)


def default_version(deployments: Optional[dict], next_height: int) -> int:
    '''V-12: version 2 once assets_v2 is active for the next block, else 1.'''
    v2 = (deployments or {}).get('assets_v2')
    return 2 if v2 is not None and next_height >= int(v2) else 1


def _signing_inputs(wallet: 'Abstract_Wallet', addresses: Sequence[str]):
    '''One input per address, to be signed ALL by its holder: a plain coin, else an asset coin that
    goes back to the same address.'''
    from .vote_vault import _asset_out
    ins, outs = [], []
    plain_ok = []
    spendable = wallet.get_spendable_coins(None, nonlocal_only=False)
    for a in addresses:
        mine = [c for c in spendable if c.address == a]
        if any(not c.asset for c in mine):
            plain_ok.append(a)
            continue
        if not mine:
            raise AssetVoteError(f'{a} has no coin to sign the ballot with: send it a little coin first')
        c = mine[0]
        ins.append(c)
        outs.append(_asset_out(a, c.value_sats(asset_aware=True), c.asset))
    return ins, outs, plain_ok


def check_choice(proposal: dict, choice: int):
    method = proposal.get('method', 'single')
    n = int(proposal['options'])
    if method == 'approval':
        if not 0 <= choice < (1 << n):
            raise AssetVoteError(f'approval: a bit per option (0 to {(1 << n) - 1}), 0 to abstain')
    elif choice != ABSTAIN and not 0 <= choice < n:
        raise AssetVoteError(f'choice 0 to {n - 1}, or abstain')
    if proposal.get('ballots') == 'signed':
        raise AssetVoteError('this proposal takes signed ballots (signvoteballot), not ballots on the chain')


def make_cast_tx(wallet: 'Abstract_Wallet', proposal: dict, snapshot_block_hash: str, choice: int, *,
                 addresses: Sequence[str] = None, fee=None, assets_v2_height: Optional[int] = None):
    '''castvote for key-hash and script-hash holders: one ballot transaction for all of the wallet's holders
    (or the given addresses). Token-controlled holders vote with make_auth_ballot_tx.'''
    from .vote_vault import make_custom_tx
    check_choice(proposal, choice)
    version = int(proposal.get('version', 1))
    holders = list(addresses) if addresses else holders_at_snapshot(
        wallet, proposal['asset_name'], int(proposal['snapshot_height']), version=version, assets_v2_height=assets_v2_height)
    holders = [a for a in holders if not is_token_controlled(a)]
    if not holders:
        raise AssetVoteError(f'none of this wallet\'s addresses held {proposal["asset_name"]} after block {proposal["snapshot_height"]}')
    ins, outs, plain = _signing_inputs(wallet, holders)
    ballot = PartialTxOutput(scriptpubkey=_op_return(ballot_payload(proposal['proposal'], snapshot_block_hash, choice, version)),
                             value=0)
    tx = make_custom_tx(wallet, inputs=ins, outputs=outs + [ballot], fee=fee, need_coin_input_of=plain)
    return tx, holders


def make_auth_ballot_tx(wallet: 'Abstract_Wallet', proposal: dict, snapshot_block_hash: str, choice: int, address: str, *,
                        fee=None):
    '''The ballot of a token-controlled holder (version 2, section 10 rule 4): a transaction that spends a coin of
    the address back to it, authorised by moving its tokens (each back where it was), with the ballot output.
    The input needs no signature; the token holders sign ALL and vote the same way in this transaction.'''
    from . import assetauth
    check_choice(proposal, choice)
    if int(proposal.get('version', 1)) < 2:
        raise AssetVoteError('token-controlled addresses vote only in version 2 proposals')
    if not any(not c.asset for c in assetauth.utxos(wallet, address)):
        raise AssetVoteError(f'{address} has no coin to cast the ballot with: send it a little coin first')
    ballot = PartialTxOutput(scriptpubkey=_op_return(ballot_payload(proposal['proposal'], snapshot_block_hash, choice, 2)),
                             value=0)
    tx = assetauth.build_spend(wallet, address, [ballot], fee=fee, root_change='same')
    tx._assetauth_consented = True
    return tx


def make_proposal_tx(wallet: 'Abstract_Wallet', asset_name: str, document_hash: str, options: int, snapshot_height: int,
                     end_height: int, *, quorum: int = 1000, threshold: int = 5000, approval: bool = False,
                     signed: bool = False, fee=None, version: int = 1):
    '''createvoteproposal: official if the wallet holds the owner token (it goes back to its address).'''
    from .vote_vault import make_custom_tx, _asset_out
    payload = proposal_payload(asset_name, document_hash, options, snapshot_height, end_height, quorum, threshold, approval,
                               signed, version)
    ins, outs = [], []
    owner = owner_token_of(asset_name)
    official = False
    for c in wallet.get_spendable_coins(None, nonlocal_only=False):
        if c.asset == owner:
            ins.append(c)
            outs.append(_asset_out(c.address, c.value_sats(asset_aware=True), owner))
            official = True
            break
    outs.append(PartialTxOutput(scriptpubkey=_op_return(payload), value=0))
    return make_custom_tx(wallet, inputs=ins, outputs=outs, fee=fee), official


def ballot_message(proposal_txid: str, snapshot_block_hash: str, address: str, choice: int, sequence: int) -> str:
    return f'AssetVote1 {proposal_txid} {snapshot_block_hash} {address} {int(choice)} {int(sequence)}'


def sign_ballot(wallet: 'Abstract_Wallet', proposal_txid: str, snapshot_block_hash: str, address: str, choice: int,
                sequence: int, password=None) -> dict:
    import base64
    if not wallet.is_mine(address):
        raise AssetVoteError(f'{address} is not an address of this wallet')
    sig = wallet.sign_message(address, ballot_message(proposal_txid, snapshot_block_hash, address, choice, sequence), password)
    return {'address': address, 'choice': int(choice), 'sequence': int(sequence),
            'signatures': [base64.b64encode(sig).decode()]}


def verify_ballot(proposal_txid: str, snapshot_block_hash: str, ballot: dict) -> bool:
    '''A signed ballot of a key-hash holder (multisig holders: the node's verifyvoteballot).'''
    import base64
    from . import ecc
    sigs = ballot.get('signatures') or []
    if len(sigs) != 1 or ballot.get('redeem_script'):
        raise AssetVoteError('only single-key ballots are checked here')
    msg = ballot_message(proposal_txid, snapshot_block_hash, ballot['address'], ballot['choice'], ballot['sequence']).encode()
    try:
        return ecc.verify_message_with_address(ballot['address'], base64.b64decode(sigs[0], validate=True), msg)
    except Exception:
        return False


def my_ballots(wallet: 'Abstract_Wallet', ballots: Sequence[dict]) -> List[dict]:
    return [b for b in ballots if b.get('address') and wallet.is_mine(b['address'])]
