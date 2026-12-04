# Copyright (c) 2026, the Ravencoin and Evrmore developers
# Distributed under the MIT software license, see the accompanying
# file LICENCE or http://www.opensource.org/licenses/mit-license.php

'''Issuing and updating assets (assets_v2 sections 6, 9 and 10; vote tokens section 4; vault
assets section 4), as the node's issue, issueunique, reissue, updatemetadata, remint,
issuemineable, issuevotetoken and issuevault.

Every builder returns an unsigned PartialTransaction with RBF on. Shapes follow the node:
the burn first, owner tokens sent back, then coin change, and the issue or update outputs last
(F-3, F-5: an R output must be the last output).
'''

from decimal import Decimal
from typing import TYPE_CHECKING, Optional, Sequence, List

from . import bitcoin, constants
from .asset import (generate_create_script, generate_owner_script, generate_reissue_script,
                    get_error_for_asset_name, ASSET_OWNER_IDENTIFIER)
from . import assets_v2 as av2
from .bitcoin import COIN, address_to_script, construct_script, opcodes
from .transaction import PartialTxOutput, PartialTransaction
from .util import UserFacingException

if TYPE_CHECKING:
    from .wallet import Abstract_Wallet


METADATA_BURN = COIN            # operation 2 (6.2)
REMINT_BURN = COIN // 10        # operation 3 (6.2)
MINEABLE_MIN_BURN = 500 * COIN  # C-8: at least max(500, total / per_block) coins
VOTE_TOKEN_BURN = 100 * COIN    # VR-6


class AssetIssueError(UserFacingException):
    pass


def _err(e):
    raise AssetIssueError(str(e)) from e


def v2_script(address: str, letter: bytes, data: bytes) -> bytes:
    '''base || c0 || push(M || letter || data) || 75 (S-1) on the address's K, S or A base.'''
    base = bytes.fromhex(address_to_script(address))
    return base + bytes.fromhex(construct_script([opcodes.OP_ASSET, constants.net.ASSET_PREFIX + letter + data,
                                                  opcodes.OP_DROP]))


def op_return(payload: bytes, value: int = 0) -> PartialTxOutput:
    return PartialTxOutput(scriptpubkey=bytes.fromhex(construct_script([opcodes.OP_RETURN, payload])), value=value)


def burn_output(address: str, amount: int) -> PartialTxOutput:
    return PartialTxOutput(scriptpubkey=bytes.fromhex(address_to_script(address)), value=int(amount))


def burn_addresses() -> dict:
    '''getburnaddresses (13.1).'''
    net = constants.net
    b = net.BURN_ADDRESSES
    return {'issue_asset': b.IssueAssetBurnAddress, 'issue_sub_asset': b.IssueSubAssetBurnAddress,
            'issue_unique_asset': b.IssueUniqueAssetBurnAddress,
            'issue_msg_channel_asset': b.IssueMsgChannelAssetBurnAddress,
            'issue_qualifier_asset': b.IssueQualifierAssetBurnAddress,
            'issue_sub_qualifier_asset': b.IssueSubQualifierAssetBurnAddress,
            'issue_restricted_asset': b.IssueRestrictedAssetBurnAddress,
            'issue_mineable_asset': net.ISSUE_MINEABLE_BURN_ADDRESS,
            'issue_vote_token': net.ISSUE_VOTE_TOKEN_BURN_ADDRESS,
            'reissue_or_remint_asset': b.ReissueAssetBurnAddress,
            'add_null_qualifier_tag': b.AddNullQualifierTagBurnAddress,
            'global_burn_address': b.GlobalBurnAddress, 'burn_mint_address': net.BURN_MINT_ADDRESS}


def owner_coin(wallet: 'Abstract_Wallet', base: str):
    '''The wallet's spendable coin of the owner token BASE!, or an error.'''
    token = base if base.endswith(ASSET_OWNER_IDENTIFIER) else base + ASSET_OWNER_IDENTIFIER
    for c in wallet.get_spendable_coins(None, nonlocal_only=False):
        if c.asset == token:
            return c
    raise AssetIssueError(f'This wallet holds no spendable {token}')


def _owner_back(coin) -> PartialTxOutput:
    return PartialTxOutput.from_address_and_value(coin.address, coin.value_sats(asset_aware=True), asset=coin.asset)


def build(wallet: 'Abstract_Wallet', *, inputs: Sequence = (), head: Sequence[PartialTxOutput] = (),
          tail: Sequence[PartialTxOutput] = (), fee=None, change_addr: str = None) -> PartialTransaction:
    '''Fixed inputs, `head` outputs, the wallet's coins and change, then `tail` outputs last.'''
    from .vote_vault import make_custom_tx, _fee_rate_estimator
    tail = list(tail)
    extra = sum(len(o.serialize_to_network()) for o in tail)
    est = _fee_rate_estimator(wallet, fee)
    tx = make_custom_tx(wallet, inputs=list(inputs), outputs=list(head), change_addr=change_addr,
                        fee=lambda size: est(size + extra))
    tx = PartialTransaction.from_io(list(tx.inputs()), list(tx.outputs()) + tail, locktime=tx.locktime,
                                    BIP69_sort=False)
    tx.set_rbf(True)
    tx.add_info_from_wallet(wallet)
    return tx


def _root_of(name: str) -> str:
    return name.split('/')[0]


def _parent_of(name: str) -> Optional[str]:
    if '#' in name:
        return name.split('#')[0]
    if '/' in name:
        return name.rsplit('/', 1)[0]
    return None


def _check_amount(amount: int, units: int):
    if not (0 <= units <= 8):
        raise AssetIssueError('units are 0 to 8')
    if amount % (10 ** (8 - units)):
        raise AssetIssueError(f'the amount has more than {units} decimals')


# ------------------------------------------------------------------ issue (Q, or legacy q)

def make_issue_tx(wallet: 'Abstract_Wallet', name: str, amount: int, *, units: int = 0, reissuable: bool = True,
                  to_address: str = None, change_address: str = None, ipfs: str = '', permanent_ipfs: str = '',
                  metadata_mutable: bool = None, remintable: bool = None, version: int = None,
                  fee=None) -> PartialTransaction:
    '''issue: a root or sub-asset. Version 2 (Q) when asked for or when a v2 feature is used
    (metadata_mutable, remintable, a permanent hash, a CIDv1 hash); otherwise the legacy q.'''
    net = constants.net
    if err := get_error_for_asset_name(name):
        raise AssetIssueError(f'Bad asset name: {err}')
    if name[0] in '$#~&^' or '#' in name or '~' in name or '^' in name or name.endswith('!'):
        raise AssetIssueError('issue makes root and sub-assets; uniques use issueunique')
    _check_amount(amount, units)
    try:
        meta = av2.hash_field_from_text(ipfs)
        perm = av2.hash_field_from_text(permanent_ipfs)
    except av2.AssetV2Error as e:
        _err(e)
    if version is None:
        version = 2 if (metadata_mutable or remintable or perm or (meta and meta[0] == 0x01)) else 1
    if version == 1 and (metadata_mutable or remintable or perm or (meta and meta[0] == 0x01)):
        raise AssetIssueError('metadata_mutable, remintable, a permanent hash and CIDv1 need version 2')
    to_address = to_address or wallet.get_receiving_address()
    parent = _parent_of(name)
    inputs, head = [], []
    if parent:
        pcoin = owner_coin(wallet, parent)
        inputs.append(pcoin)
        head = [burn_output(net.BURN_ADDRESSES.IssueSubAssetBurnAddress, net.BURN_AMOUNTS.IssueSubAssetBurnAmount * COIN),
                _owner_back(pcoin)]
    else:
        head = [burn_output(net.BURN_ADDRESSES.IssueAssetBurnAddress, net.BURN_AMOUNTS.IssueAssetBurnAmount * COIN)]
    owner = PartialTxOutput(scriptpubkey=bytes.fromhex(generate_owner_script(to_address, name)), value=0)
    if version == 2:
        try:
            data = av2.encode_issue(name, amount, units, reissuable=reissuable, metadata_mutable=bool(metadata_mutable),
                                    remintable=bool(remintable), metadata=meta, permanent=perm)
        except av2.AssetV2Error as e:
            _err(e)
        issue = PartialTxOutput(scriptpubkey=v2_script(to_address, b'Q', data), value=0)
    else:
        issue = PartialTxOutput(scriptpubkey=bytes.fromhex(generate_create_script(
            to_address, name, amount, units, reissuable, meta or None)), value=0)
    return build(wallet, inputs=inputs, head=head, tail=[owner, issue], fee=fee, change_addr=change_address)


def make_issue_unique_tx(wallet: 'Abstract_Wallet', root: str, tags: Sequence[str], *, ipfs: Sequence[str] = (),
                         permanent_ipfs: Sequence[str] = (), metadata_mutable: bool = False, version: int = None,
                         to_address: str = None, change_address: str = None, fee=None) -> PartialTransaction:
    '''issueunique: ROOT#TAG for each tag, 1 unit each; in v2 every output is a Q (F-3).'''
    net = constants.net
    if not tags:
        raise AssetIssueError('no tags')
    ipfs = list(ipfs) + [''] * (len(tags) - len(ipfs))
    permanent_ipfs = list(permanent_ipfs) + [''] * (len(tags) - len(permanent_ipfs))
    try:
        metas = [av2.hash_field_from_text(t) for t in ipfs]
        perms = [av2.hash_field_from_text(t) for t in permanent_ipfs]
    except av2.AssetV2Error as e:
        _err(e)
    if version is None:
        version = 2 if (metadata_mutable or any(perms) or any(m and m[0] == 0x01 for m in metas)) else 1
    to_address = to_address or wallet.get_receiving_address()
    pcoin = owner_coin(wallet, root)
    head = [burn_output(net.BURN_ADDRESSES.IssueUniqueAssetBurnAddress,
                        net.BURN_AMOUNTS.IssueUniqueAssetBurnAmount * COIN * len(tags)), _owner_back(pcoin)]
    tail = []
    for tag, meta, perm in zip(tags, metas, perms):
        name = f'{root}#{tag}'
        if err := get_error_for_asset_name(name):
            raise AssetIssueError(f'Bad asset name {name}: {err}')
        if version == 2:
            try:
                data = av2.encode_issue(name, COIN, 0, metadata_mutable=metadata_mutable, metadata=meta, permanent=perm)
            except av2.AssetV2Error as e:
                _err(e)
            tail.append(PartialTxOutput(scriptpubkey=v2_script(to_address, b'Q', data), value=0))
        else:
            tail.append(PartialTxOutput(scriptpubkey=bytes.fromhex(generate_create_script(
                to_address, name, COIN, 0, False, meta or None)), value=0))
    return build(wallet, inputs=[pcoin], head=head, tail=tail, fee=fee, change_addr=change_address)


# ------------------------------------------------------------------ updates (R, or legacy r)

def effective_flags(meta: Optional[dict]) -> dict:
    '''reissuable, metadata_mutable, remintable, record version and burn counters of an asset
    from the server's get_meta (M-2 for a version 1 record).'''
    meta = meta or {}
    v2 = meta.get('v2') or {}
    reiss = bool(meta.get('reissuable'))
    return {'reissuable': reiss, 'metadata_mutable': bool(v2.get('metadata_mutable', reiss)),
            'remintable': bool(v2.get('remintable', reiss)), 'version': int(v2.get('version', 1)),
            'issue_version': int(v2.get('issue_version', 1)), 'units': meta.get('divisions'),
            'currently_burned': int(v2.get('currently_burned', 0)),
            'permanent': (v2.get('permanent_hash') or {}).get('text', '')}


def _update_tx(wallet, name, op, burn, *, to_address, amount, units, flags, meta, perm, change_address, fee):
    owner_base = name.split('#')[0] if '#' in name else name
    ocoin = owner_coin(wallet, owner_base)
    to_address = to_address or ocoin.address
    try:
        data = av2.encode_update(op, name, amount=amount, units=units, metadata=meta, permanent=perm, **flags)
    except av2.AssetV2Error as e:
        _err(e)
    head = [burn_output(constants.net.BURN_ADDRESSES.ReissueAssetBurnAddress, burn), _owner_back(ocoin)]
    upd = PartialTxOutput(scriptpubkey=v2_script(to_address, b'R', data), value=0)
    return build(wallet, inputs=[ocoin], head=head, tail=[upd], fee=fee, change_addr=change_address)


def _new_flags(cur: dict, reissuable, metadata_mutable, remintable) -> dict:
    out = {}
    for k, v in (('reissuable', reissuable), ('metadata_mutable', metadata_mutable), ('remintable', remintable)):
        new = cur[k] if v is None else bool(v)
        if new and not cur[k]:
            raise AssetIssueError(f'{k} can only be cleared, never set again (M-1)')
        out[k] = new
    if cur['issue_version'] == 1 and out['metadata_mutable'] and not out['reissuable']:
        raise AssetIssueError('an asset issued as version 1 cannot keep metadata_mutable once it is not reissuable (M-3)')
    return out


def make_reissue_tx(wallet: 'Abstract_Wallet', name: str, amount: int, meta: dict, *, to_address: str = None,
                    change_address: str = None, reissuable: bool = None, new_units: int = None, ipfs: str = '',
                    permanent_ipfs: str = '', metadata_mutable: bool = None, remintable: bool = None,
                    version: int = None, fee=None) -> PartialTransaction:
    '''reissue: operation 1 (R) on a version 2 record or when a v2 feature is used; the legacy r
    on a version 1 record otherwise (F-8).'''
    cur = effective_flags(meta)
    if not cur['reissuable']:
        raise AssetIssueError(f'{name} is not reissuable')
    units = cur['units'] if new_units is None else int(new_units)
    if cur['units'] is not None and units < cur['units']:
        raise AssetIssueError('units can only go up')
    _check_amount(amount, units)
    try:
        hmeta = av2.hash_field_from_text(ipfs)
        perm = av2.hash_field_from_text(permanent_ipfs)
    except av2.AssetV2Error as e:
        _err(e)
    if version is None:
        version = 2 if (cur['version'] == 2 or metadata_mutable is not None or remintable is not None or perm
                        or (hmeta and hmeta[0] == 0x01)) else 1
    if version == 1 and cur['version'] == 2:
        raise AssetIssueError(f'{name} has a version 2 record: the legacy reissue is refused (F-8)')
    if hmeta and not cur['metadata_mutable']:
        raise AssetIssueError(f'the metadata of {name} cannot change (M-4)')
    if perm and cur['permanent']:
        raise AssetIssueError(f'{name} already has a permanent hash (M-5)')
    reiss = cur['reissuable'] if reissuable is None else bool(reissuable)
    unit_field = 0xff if new_units is None or units == cur['units'] else units
    if version == 1:
        ocoin = owner_coin(wallet, name)
        to_address = to_address or ocoin.address
        head = [burn_output(constants.net.BURN_ADDRESSES.ReissueAssetBurnAddress,
                            constants.net.BURN_AMOUNTS.ReissueAssetBurnAmount * COIN), _owner_back(ocoin)]
        r = PartialTxOutput(scriptpubkey=bytes.fromhex(generate_reissue_script(
            to_address, name, amount, unit_field, reiss, hmeta or None)), value=0)
        return build(wallet, inputs=[ocoin], head=head, tail=[r], fee=fee, change_addr=change_address)
    flags = _new_flags(cur, reiss, metadata_mutable, remintable)
    return _update_tx(wallet, name, av2.UPDATE_REISSUE, constants.net.BURN_AMOUNTS.ReissueAssetBurnAmount * COIN,
                      to_address=to_address, amount=amount, units=unit_field, flags=flags, meta=hmeta, perm=perm,
                      change_address=change_address, fee=fee)


def make_updatemetadata_tx(wallet: 'Abstract_Wallet', name: str, meta: dict, *, ipfs: str = '',
                           permanent_ipfs: str = '', metadata_mutable: bool = None, remintable: bool = None,
                           reissuable: bool = None, change_address: str = None, fee=None) -> PartialTransaction:
    '''updatemetadata: operation 2, a new metadata hash and/or the permanent hash, or cleared
    flags; burns 1 coin. Must change something (M-6).'''
    cur = effective_flags(meta)
    try:
        hmeta = av2.hash_field_from_text(ipfs)
        perm = av2.hash_field_from_text(permanent_ipfs)
    except av2.AssetV2Error as e:
        _err(e)
    if hmeta and not cur['metadata_mutable']:
        raise AssetIssueError(f'the metadata of {name} cannot change (M-4)')
    if perm and cur['permanent']:
        raise AssetIssueError(f'{name} already has a permanent hash (M-5)')
    if '#' in name:
        reissuable, remintable = False, False
        cur = dict(cur, reissuable=False, remintable=False)
    flags = _new_flags(cur, reissuable, metadata_mutable, remintable)
    if not hmeta and not perm and all(flags[k] == cur[k] for k in flags):
        raise AssetIssueError('nothing to change (M-6)')
    return _update_tx(wallet, name, av2.UPDATE_METADATA, METADATA_BURN, to_address=None, amount=0, units=0xff,
                      flags=flags, meta=hmeta, perm=perm, change_address=change_address, fee=fee)


def make_remint_tx(wallet: 'Abstract_Wallet', name: str, amount: int, meta: dict, *, to_address: str = None,
                   change_address: str = None, remintable: bool = True, fee=None) -> PartialTransaction:
    '''remint: operation 3, re-creates up to currently_burned units sent to the burn-mint
    address; burns 0.1 coin. remintable=False clears the flag in the same update (R-2).'''
    cur = effective_flags(meta)
    if not cur['remintable']:
        raise AssetIssueError(f'{name} is not remintable')
    if amount < 1 or amount > cur['currently_burned']:
        raise AssetIssueError(f'{name} can remint at most {Decimal(cur["currently_burned"]) / COIN} (burned and not reminted)')
    if cur['units'] is not None:
        _check_amount(amount, cur['units'])
    flags = {'reissuable': cur['reissuable'], 'metadata_mutable': cur['metadata_mutable'],
             'remintable': bool(remintable)}
    return _update_tx(wallet, name, av2.UPDATE_REMINT, REMINT_BURN, to_address=to_address, amount=amount, units=0xff,
                      flags=flags, meta=b'', perm=b'', change_address=change_address, fee=fee)


# ------------------------------------------------------------------ mineable (&NAME)

def mineable_cost(total: int, per_block: int) -> int:
    '''C-8: max(500, total / per_block) coins.'''
    return max(MINEABLE_MIN_BURN, (total // per_block) * COIN)


def make_mineable_tx(wallet: 'Abstract_Wallet', name: str, total: int, per_block: int, *, nth_block: int = 10,
                     units: int = 0, fund_amount: int = 0, ipfs: str = '', change_address: str = None,
                     fee=None) -> PartialTransaction:
    '''issuemineable: registers &NAME (section 9.1). The owner token of NAME (and of its root for
    a sub-asset) is spent and sent back; that token is the fund token.'''
    if not name.startswith('&'):
        name = '&' + name
    base = name[1:]
    try:
        h = av2.hash_field_from_text(ipfs, allow_cidv1=False)
        payload = av2.encode_mineable(name, total, per_block, fund_amount=fund_amount, nth_block=nth_block,
                                      units=units, hash_field=h)
    except av2.AssetV2Error as e:
        _err(e)
    coins = [owner_coin(wallet, base)]
    if '/' in base:
        coins.append(owner_coin(wallet, _root_of(base)))
    head = [burn_output(constants.net.ISSUE_MINEABLE_BURN_ADDRESS, mineable_cost(total, per_block))]
    head += [_owner_back(c) for c in coins]
    head.append(op_return(payload))
    return build(wallet, inputs=coins, head=head, fee=fee, change_addr=change_address)


# ------------------------------------------------------------------ vote tokens (BASE^PART)

def make_vote_token_tx(wallet: 'Abstract_Wallet', source: str, part: str, options: int, end_height: int, *,
                       snapshot_height: int = 0, units: int = 0, ratio: str = '1:1', quorum: int = 1000,
                       threshold: int = 5000, document: str = '', proposal_txid: str = '',
                       change_address: str = None, fee=None) -> PartialTransaction:
    '''issuevotetoken: registers BASE^PART on a source (base, $base, base# or &base); the owner
    token base! is spent and sent back; 100 coins burnt (vote-tokens spec 4).'''
    base = source.lstrip('$&').rstrip('#')
    name = f'{base}^{part}'
    try:
        num, den = (int(x) for x in str(ratio).split(':'))
        doc = av2.hash_field_from_text(document, allow_cidv1=False)
        prop = bytes.fromhex(proposal_txid)[::-1] if proposal_txid else b''
        payload = av2.encode_vote_registration(name, source, options, units=units, ratio_num=num, ratio_den=den,
                                               snapshot_height=snapshot_height, end_height=end_height,
                                               quorum=quorum, threshold=threshold, document=doc, proposal=prop)
    except (av2.AssetV2Error, ValueError) as e:
        _err(e)
    coin = owner_coin(wallet, base)
    head = [burn_output(constants.net.ISSUE_VOTE_TOKEN_BURN_ADDRESS, VOTE_TOKEN_BURN), _owner_back(coin),
            op_return(payload)]
    return build(wallet, inputs=[coin], head=head, fee=fee, change_addr=change_address)


# ------------------------------------------------------------------ vault assets (^NAME)

def make_vault_issue_tx(wallet: 'Abstract_Wallet', name: str, amount: int, fund: int, *, units: int = 0,
                        reserve: int = 0, to_address: str = None, change_address: str = None,
                        remintable: bool = True, unmelt_by_vote: bool = False, zero_remint_by_vote: bool = False,
                        terms_by_vote: bool = False, metadata_mutable: bool = False, ipfs: str = '',
                        period: int = 1440, rate: int = 0, fixed: int = 0, interest_address: str = None,
                        quorum_min: int = 5000, threshold_min: int = 5001, fee=None) -> PartialTransaction:
    '''issuevault: MINT of ^NAME (vault-assets spec 4 and 8). base! is spent and sent back,
    fund + reserve go into escrow as the payload's value, the units go to to_address, and the
    burn is 500 coins (root base) or 100 (sub base).'''
    net = constants.net
    if not name.startswith('^'):
        name = '^' + name
    base = name[1:]
    _check_amount(amount, units)
    flags = ((av2.VAULT_REMINTABLE if remintable else 0) | (av2.VAULT_UNMELT_BY_VOTE if unmelt_by_vote else 0)
             | (av2.VAULT_ZERO_REMINT_BY_VOTE if zero_remint_by_vote else 0)
             | (av2.VAULT_TERMS_BY_VOTE if terms_by_vote else 0)
             | (av2.VAULT_METADATA_MUTABLE if metadata_mutable else 0))
    script = bytes.fromhex(address_to_script(interest_address)) if interest_address else b''
    try:
        payload = av2.encode_vault_mint(name, amount, units=units, fund=fund, reserve=reserve, flags=flags,
                                        period=period, rate=rate, fixed=fixed, interest_script=script,
                                        quorum_min=quorum_min, threshold_min=threshold_min,
                                        metadata=av2.hash_field_from_text(ipfs))
    except av2.AssetV2Error as e:
        _err(e)
    coin = owner_coin(wallet, base)
    to_address = to_address or wallet.get_receiving_address()
    if '/' in base:
        burn = burn_output(net.BURN_ADDRESSES.IssueSubAssetBurnAddress, net.BURN_AMOUNTS.IssueSubAssetBurnAmount * COIN)
    else:
        burn = burn_output(net.BURN_ADDRESSES.IssueAssetBurnAddress, net.BURN_AMOUNTS.IssueAssetBurnAmount * COIN)
    head = [burn, _owner_back(coin), op_return(payload, fund + reserve),
            PartialTxOutput.from_address_and_value(to_address, amount, asset=name)]
    return build(wallet, inputs=[coin], head=head, fee=fee, change_addr=change_address)
