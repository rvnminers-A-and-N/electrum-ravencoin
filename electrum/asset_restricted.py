# Copyright (c) 2026, the Ravencoin and Evrmore developers
# Distributed under the MIT software license, see the accompanying
# file LICENCE or http://www.opensource.org/licenses/mit-license.php

'''Restricted and qualifier assets, as the node's issuequalifierasset, issuerestrictedasset,
addtagtoaddress, removetagfromaddress, freezeaddress, unfreezeaddress, freezerestrictedasset and
unfreezerestrictedasset (legacy parity, C-32).

Every builder returns an unsigned PartialTransaction with RBF on, in the node's shapes:
- issue: the burn, the owner or parent token sent back, coin change, then (restricted) the verifier
  output and the issue output last;
- tags and freezes: the qualifier or owner token sent back (the authority must move), coin change,
  the null asset data outputs; added tags burn 0.1 coin each (with the funded outputs).
A tag or address freeze for a key address is c0 14 <hash>; for a script or token-controlled address it
is the typed form c0 15 <02|03 hash>, which the chain takes only with assets_v2.
'''

from typing import TYPE_CHECKING, Optional, Sequence

from . import constants
from .asset import (AssetType, QUALIFIER_ASSET_AMOUNT_MAX, compress_verifier_string, generate_create_script,
                    generate_freeze_tag, generate_null_tag, generate_verifier_tag, get_error_for_asset_typed,
                    parse_verifier_string, ASSET_OWNER_IDENTIFIER)
from .asset_issue import AssetIssueError, build, burn_output, owner_coin, _owner_back, _check_amount
from .bitcoin import COIN, b58_address_to_hash160, construct_script, opcodes
from .transaction import PartialTxOutput, PartialTransaction

if TYPE_CHECKING:
    from .wallet import Abstract_Wallet


def _coin_of(wallet: 'Abstract_Wallet', asset: str):
    for c in wallet.get_spendable_coins(None, nonlocal_only=False):
        if c.asset == asset:
            return c
    raise AssetIssueError(f'This wallet holds no spendable {asset}')


def _back(coin) -> PartialTxOutput:
    return _owner_back(coin)


def address_kind(address: str) -> int:
    '''1 key hash, 2 script hash, 3 token-controlled; else an error.'''
    try:
        ver, h = b58_address_to_hash160(address)
    except Exception:
        raise AssetIssueError(f'{address} is not an address')
    net = constants.net
    if ver == net.ADDRTYPE_P2PKH:
        return 1
    if ver == net.ADDRTYPE_P2SH:
        return 2
    if getattr(net, 'ADDRTYPE_P2AH', None) is not None and ver == net.ADDRTYPE_P2AH:
        return 3
    raise AssetIssueError(f'{address} is not an address of this network')


def null_data_script(asset: str, address: str, flag: bool) -> bytes:
    '''The null asset data output that tags (#QUALIFIER) or freezes ($RESTRICTED) an address.'''
    kind = address_kind(address)
    _ver, h160 = b58_address_to_hash160(address)
    if kind == 1:
        return bytes.fromhex(generate_null_tag(asset, h160.hex(), flag))
    data = f'{len(asset):02x}{asset.encode().hex()}{"01" if flag else "00"}'
    return bytes.fromhex(construct_script([opcodes.OP_ASSET, bytes([kind]) + bytes(h160), data]))


def _check_qualifier(name: str) -> AssetType:
    if name.startswith('#') and '/#' in name:
        t = AssetType.SUB_QUALIFIER
    elif name.startswith('#'):
        t = AssetType.QUALIFIER
    else:
        raise AssetIssueError('a qualifier name starts with #')
    if err := get_error_for_asset_typed(name, t):
        raise AssetIssueError(f'Bad qualifier name: {err}')
    return t


def check_verifier(verifier: str) -> str:
    '''The verifier string as the chain stores it (compressed), or an error.'''
    v = (verifier or 'true').strip()
    try:
        parse_verifier_string(v)
    except Exception as e:
        raise AssetIssueError(f'Bad verifier string: {e}')
    return compress_verifier_string(v)


def verifier_qualifiers(verifier: str) -> list:
    out = []
    parse_verifier_string(verifier).iterate_variables(lambda n: out.append(f'#{n}'))
    return out


def make_issue_qualifier_tx(wallet: 'Abstract_Wallet', name: str, amount: int = COIN, *, to_address: str = None,
                            ipfs: str = '', change_address: str = None, fee=None) -> PartialTransaction:
    '''issuequalifierasset: #NAME (1000 coins burnt) or #PARENT/#SUB (100 coins, the parent qualifier goes back).
    1 to 10 units, no decimals, not reissuable.'''
    net = constants.net
    t = _check_qualifier(name)
    if not (COIN <= amount <= QUALIFIER_ASSET_AMOUNT_MAX * COIN) or amount % COIN:
        raise AssetIssueError(f'a qualifier is issued in whole units, 1 to {QUALIFIER_ASSET_AMOUNT_MAX}')
    to_address = to_address or wallet.get_receiving_address()
    inputs, head = [], []
    if t == AssetType.SUB_QUALIFIER:
        parent = name.rsplit('/', 1)[0]
        pc = _coin_of(wallet, parent)
        inputs.append(pc)
        head = [burn_output(net.BURN_ADDRESSES.IssueSubQualifierAssetBurnAddress,
                            net.BURN_AMOUNTS.IssueSubQualifierAssetBurnAmount * COIN), _back(pc)]
    else:
        head = [burn_output(net.BURN_ADDRESSES.IssueQualifierAssetBurnAddress,
                            net.BURN_AMOUNTS.IssueQualifierAssetBurnAmount * COIN)]
    meta = _ipfs(ipfs)
    issue = PartialTxOutput(scriptpubkey=bytes.fromhex(generate_create_script(to_address, name, amount, 0, False, meta)),
                            value=0)
    return build(wallet, inputs=inputs, head=head, tail=[issue], fee=fee, change_addr=change_address)


def _ipfs(ipfs: str) -> Optional[bytes]:
    if not ipfs:
        return None
    from . import assets_v2 as av2
    try:
        return av2.hash_field_from_text(ipfs) or None
    except av2.AssetV2Error as e:
        raise AssetIssueError(str(e))


def make_issue_restricted_tx(wallet: 'Abstract_Wallet', name: str, amount: int, verifier: str, *, to_address: str = None,
                             units: int = 0, reissuable: bool = True, ipfs: str = '', change_address: str = None,
                             fee=None) -> PartialTransaction:
    '''issuerestrictedasset: $NAME needs the owner token NAME! (it goes back) and burns 1500 coins. The verifier
    string names the qualifiers an address must carry to receive it ("true": any address).'''
    net = constants.net
    if not name.startswith('$'):
        raise AssetIssueError('a restricted asset name starts with $')
    if err := get_error_for_asset_typed(name, AssetType.RESTRICTED):
        raise AssetIssueError(f'Bad restricted asset name: {err}')
    _check_amount(amount, units)
    v = check_verifier(verifier)
    oc = owner_coin(wallet, name[1:])
    to_address = to_address or wallet.get_receiving_address()
    head = [burn_output(net.BURN_ADDRESSES.IssueRestrictedAssetBurnAddress,
                        net.BURN_AMOUNTS.IssueRestrictedAssetBurnAmount * COIN), _back(oc)]
    tail = [PartialTxOutput(scriptpubkey=bytes.fromhex(generate_verifier_tag(v)), value=0),
            PartialTxOutput(scriptpubkey=bytes.fromhex(generate_create_script(to_address, name, amount, units, reissuable,
                                                                              _ipfs(ipfs))), value=0)]
    return build(wallet, inputs=[oc], head=head, tail=tail, fee=fee, change_addr=change_address)


def _authority(asset: str) -> str:
    '''The token whose holder may change the tags or freezes of `asset`: the qualifier itself, or NAME! for $NAME.'''
    if asset.startswith('#'):
        _check_qualifier(asset)
        return asset
    if asset.startswith('$'):
        if err := get_error_for_asset_typed(asset, AssetType.RESTRICTED):
            raise AssetIssueError(f'Bad restricted asset name: {err}')
        return asset[1:] + ASSET_OWNER_IDENTIFIER
    raise AssetIssueError('tags are of qualifiers (#NAME), freezes of restricted assets ($NAME)')


def make_address_tag_tx(wallet: 'Abstract_Wallet', asset: str, addresses: Sequence[str], flag: bool, *,
                        change_address: str = None, fee=None) -> PartialTransaction:
    '''addtagtoaddress / removetagfromaddress (asset #QUALIFIER) and freezeaddress / unfreezeaddress
    (asset $RESTRICTED): one null data output per address. Added tags burn 0.1 coin each.'''
    net = constants.net
    addresses = list(dict.fromkeys(addresses))
    if not addresses:
        raise AssetIssueError('no address')
    ac = _coin_of(wallet, _authority(asset))
    tail = [PartialTxOutput(scriptpubkey=null_data_script(asset, a, flag), value=0) for a in addresses]
    head = [_back(ac)]
    if asset.startswith('#') and flag:
        # the burn has value: it goes with the funded outputs, not the zero-value tail
        head.append(burn_output(net.BURN_ADDRESSES.AddNullQualifierTagBurnAddress,
                                int(net.BURN_AMOUNTS.AddNullQualifierTagBurnAmount * COIN) * len(addresses)))
    return build(wallet, inputs=[ac], head=head, tail=tail, fee=fee, change_addr=change_address)


def make_global_freeze_tx(wallet: 'Abstract_Wallet', asset: str, frozen: bool, *, change_address: str = None,
                          fee=None) -> PartialTransaction:
    '''freezerestrictedasset / unfreezerestrictedasset: $NAME everywhere; NAME! goes back.'''
    if not asset.startswith('$'):
        raise AssetIssueError('only restricted assets ($NAME) freeze')
    ac = _coin_of(wallet, _authority(asset))
    tail = [PartialTxOutput(scriptpubkey=bytes.fromhex(generate_freeze_tag(asset, frozen)), value=0)]
    return build(wallet, inputs=[ac], head=[_back(ac)], tail=tail, fee=fee, change_addr=change_address)
