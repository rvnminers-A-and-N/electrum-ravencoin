import attr
import itertools
import re
import hashlib

from enum import Enum, auto
from decimal import Decimal
from typing import Optional, Sequence, Mapping, Union, TYPE_CHECKING, List, Tuple

from . import constants
from .bitcoin import address_to_script, construct_script, int_to_hex, opcodes, COIN, base_decode, base_encode, _op_push, TOTAL_COIN_SUPPLY_LIMIT_IN_BTC
from .boolean_ast_tree import parse_boolean_equation, AbstractBooleanASTNode
from .i18n import _

from .transaction import PartialTxOutput, MalformedBitcoinScript, script_GetOp
from .json_db import StoredObject, stored_as

from .util import ByteReader

# https://github.com/RavenProject/Ravencoin/blob/master/src/assets/assets.cpp

MAX_NAME_LENGTH = 32
MAX_CHANNEL_NAME_LENGTH = 12
MIN_ASSET_LENGTH = 3
MAX_VERIFIER_STING_LENGTH = 0x4c - 1
MAX_ASSET_DIVISIONS = 8

DEFAULT_ASSET_AMOUNT_MAX = TOTAL_COIN_SUPPLY_LIMIT_IN_BTC
UNIQUE_ASSET_AMOUNT_MAX = 1
QUALIFIER_ASSET_AMOUNT_MAX = 10

RVN_ASSET_TYPE_CREATE = b'q'
RVN_ASSET_TYPE_CREATE_INT = RVN_ASSET_TYPE_CREATE[0]
RVN_ASSET_TYPE_OWNER = b'o'
RVN_ASSET_TYPE_OWNER_INT = RVN_ASSET_TYPE_OWNER[0]
RVN_ASSET_TYPE_TRANSFER = b't'
RVN_ASSET_TYPE_TRANSFER_INT = RVN_ASSET_TYPE_TRANSFER[0]
RVN_ASSET_TYPE_REISSUE = b'r'
RVN_ASSET_TYPE_REISSUE_INT = RVN_ASSET_TYPE_REISSUE[0]
# assets_v2: issue (version 2 / 3 with toll) and update (reissue, metadata, remint).
RVN_ASSET_TYPE_ISSUE_V2 = b'Q'
RVN_ASSET_TYPE_UPDATE_V2 = b'R'

ASSET_OWNER_IDENTIFIER = '!'

_ROOT_NAME_CHARACTERS = r'^[A-Z0-9._]{3,}$'
_SUB_NAME_CHARACTERS = r'^[A-Z0-9._]+$'
_UNIQUE_TAG_CHARACTERS = r'^[-A-Za-z0-9@$%&*()[\]{}_.?:]+$'
_MSG_CHANNEL_TAG_CHARACTERS = r'^[A-Za-z0-9_]+$'
_QUALIFIER_NAME_CHARACTERS = r'#[A-Z0-9._]{3,}$'
_SUB_QUALIFIER_NAME_CHARACTERS = r'#[A-Z0-9._]+$'
_RESTRICTED_NAME_CHARACTERS = r'\$[A-Z0-9._]{3,}$'

_DOUBLE_PUNCTUATION = r'^.*[._]{2,}.*$'
_LEADING_PUNCTUATION = r'^[._].*$'
_TRAILING_PUNCTUATION = r'^.*[._]$'
_QUALIFIER_LEADING_PUNCTUATION = r'^[#\$][._].*$'

_SUB_NAME_DELIMITER = '/'
_UNIQUE_TAG_DELIMITER = '#'
_MSG_CHANNEL_DELIMITER = '~'
_RESTRICTED_TAG_DELIMITER = '$'
_QUALIFIER_TAG_DELIMITER = '#'

_UNIQUE_INDICATOR = r'(^[^^~#!]+#[^~#!\/]+$)'
_MSG_CHANNEL_INDICATOR = r'(^[^^~#!]+~[^~#!\/]+$)'
_OWNER_INDICATOR = r'(^[^^~#!]+!$)'
_QUALIFIER_INDICATOR = r'^[#][A-Z0-9._]{3,}$'
_SUB_QUALIFIER_INDICATOR = r'^#[A-Z0-9._]+\/#[A-Z0-9._]+$'
_RESTRICTED_INDICATOR = r'^[\$][A-Z0-9._]{3,}$'

_BAD_NAMES = '^RVN$|^RAVEN$|^RAVENCOIN$|^RVNS$|^RAVENS$|^RAVENCOINS$|^#RVN$|^#RAVEN$|^#RAVENCOIN$|^#RVNS$|^#RAVENS$|^#RAVENCOINS$'

def _isMatchAny(symbol: str, badMatches: Sequence[str]) -> bool:
    return any((re.match(x, symbol) for x in badMatches))

def _isRootNameValid(symbol: str) -> bool:
    return re.match(_ROOT_NAME_CHARACTERS, symbol) and \
        not _isMatchAny(symbol, [_DOUBLE_PUNCTUATION, _LEADING_PUNCTUATION, _TRAILING_PUNCTUATION, _BAD_NAMES])

def _isQualifierNameValid(symbol: str) -> bool:
    return re.match(_QUALIFIER_NAME_CHARACTERS, symbol) and \
        not _isMatchAny(symbol, [_DOUBLE_PUNCTUATION, _QUALIFIER_LEADING_PUNCTUATION, _TRAILING_PUNCTUATION, _BAD_NAMES])

def _isRestrictedNameValid(symbol: str) -> bool:
    return re.match(_RESTRICTED_NAME_CHARACTERS, symbol) and \
        not _isMatchAny(symbol, [_DOUBLE_PUNCTUATION, _LEADING_PUNCTUATION, _TRAILING_PUNCTUATION, _BAD_NAMES])

def _isSubQualifierNameValid(symbol: str) -> bool:
    return re.match(_SUB_QUALIFIER_NAME_CHARACTERS, symbol) and \
        not _isMatchAny(symbol, [_DOUBLE_PUNCTUATION, _LEADING_PUNCTUATION, _TRAILING_PUNCTUATION])

def _isSubNameValid(symbol: str) -> bool:
    return re.match(_SUB_NAME_CHARACTERS, symbol) and \
        not _isMatchAny(symbol, [_DOUBLE_PUNCTUATION, _LEADING_PUNCTUATION, _TRAILING_PUNCTUATION])

def _isUniqueTagValid(symbol: str) -> bool:
    return re.match(_UNIQUE_TAG_CHARACTERS, symbol)

def _isMsgChannelTagValid(symbol: str) -> bool:
    return re.match(_MSG_CHANNEL_TAG_CHARACTERS, symbol) and \
        not _isMatchAny(symbol, [_DOUBLE_PUNCTUATION, _LEADING_PUNCTUATION, _TRAILING_PUNCTUATION])

def _isNameValidBeforeTag(symbol: str) -> bool:
    parts = symbol.split(_SUB_NAME_DELIMITER)
    for i, part in enumerate(parts):
        if i == 0:
            if not _isRootNameValid(part): return False
        else:
            if not _isSubNameValid(part): return False
    return True

def _isQualifierNameValidBeforeTag(symbol: str) -> bool:
    parts = symbol.split(_SUB_NAME_DELIMITER)
    if not _isQualifierNameValid(parts[0]): return False
    if len(parts) > 2: return False
    for part in parts[1:]:
        if not _isSubQualifierNameValid(part): return False

    return True

def _isAssetNameASubAsset(asset: str) -> bool:
    parts = asset.split(_SUB_NAME_DELIMITER)
    if not _isRootNameValid(parts[0]): return False
    return len(parts) > 1

def _isAssetNameASubQualifier(asset: str) -> bool:
    parts = asset.split(_SUB_NAME_DELIMITER)
    if not _isQualifierNameValid(parts[0]): return False
    return len(parts) > 1

class AssetType(Enum):
    ROOT = 1
    SUB = 2
    MSG_CHANNEL = 3
    OWNER = 4
    UNIQUE = 5
    QUALIFIER = 6
    SUB_QUALIFIER = 7
    RESTRICTED = 8

class AssetException(Exception):
    pass

def get_error_for_asset_typed(asset: str, asset_type: AssetType) -> Optional[str]:
    if asset_type == AssetType.SUB and _SUB_NAME_DELIMITER not in asset:
        return _('Not a sub asset.')
    if asset_type == AssetType.ROOT and _SUB_NAME_DELIMITER in asset:
        return _('Not a root asset.')
    if asset_type == AssetType.ROOT or asset_type == AssetType.SUB:
        if len(asset) > MAX_NAME_LENGTH - 1:
            return _('Name is greater than max length of {}.'.format(MAX_NAME_LENGTH - 1))
        
        if not _isAssetNameASubAsset(asset) and len(asset) < MIN_ASSET_LENGTH:
            return _('Name must contain at least {} characters.'.format(MIN_ASSET_LENGTH))

        valid = _isNameValidBeforeTag(asset)
        if not valid and _isAssetNameASubAsset(asset) and len(asset) < MIN_ASSET_LENGTH:
            return _('Name must have at least {} characters (Valid characters are: A-Z 0-9 _ .)'.format(MIN_ASSET_LENGTH))
        
        if not valid:
            return _('Name contains invalid characters (Valid characters are: A-Z 0-9 _ .) (special characters can\'t be the first or last characters)')

        return None
    else:
        if len(asset) > MAX_NAME_LENGTH:
            return _('Name is greater than max length of {}.'.format(MAX_NAME_LENGTH))

        if asset_type == AssetType.UNIQUE:
            parts = asset.split(_UNIQUE_TAG_DELIMITER)
            if len(parts) == 1:
                return _('Not a unique tag.')
            if not _isNameValidBeforeTag(parts[0]) or not _isUniqueTagValid(parts[-1]):
                return _('Unique name contains invalid characters (Valid characters are: A-Z a-z 0-9 @ $ % & * ( ) [ ] { } _ . ? : -)')
        elif asset_type == AssetType.MSG_CHANNEL:
            parts = asset.split(_MSG_CHANNEL_DELIMITER)
            if len(parts) == 1:
                return _('Not a message channel.')
            if len(parts[-1]) > MAX_CHANNEL_NAME_LENGTH:
                return _('Channel name is greater than max length of {}.'.format(MAX_CHANNEL_NAME_LENGTH))
            if not _isNameValidBeforeTag(parts[0]) or not _isMsgChannelTagValid(parts[-1]):
                return _('Message Channel name contains invalid characters (Valid characters are: A-Z 0-9 _ .) (special characters can\'t be the first or last characters)')
        elif asset_type == AssetType.OWNER:
            if asset[-1] != ASSET_OWNER_IDENTIFIER:
                return _('Not an owner asset')
            if not _isNameValidBeforeTag(asset[:-1]):
                return _('Owner name contains invalid characters (Valid characters are: A-Z 0-9 _ .) (special characters can\'t be the first or last characters)')
        elif asset_type == AssetType.QUALIFIER or asset_type == AssetType.SUB_QUALIFIER:
            if asset_type == AssetType.QUALIFIER:
                if _SUB_NAME_DELIMITER in asset:
                    return _('Not a qualifier')
            else:
                if _SUB_NAME_DELIMITER not in asset:
                    return _('Not a sub qualifier')
            if len(asset) < 4:
                return _('Name must contain at least {} characters.'.format(MIN_ASSET_LENGTH))
            if not _isQualifierNameValidBeforeTag(asset):
                return _('Qualifier name contains invalid characters (Valid characters are: A-Z 0-9 _ .) (# must be the first character, _ . special characters can\'t be the first or last characters)')
        elif asset_type == AssetType.RESTRICTED:
            if not _isRestrictedNameValid(asset):
                return _('Restricted name contains invalid characters (Valid characters are: A-Z 0-9 _ .) ($ must be the first character, _ . special characters can\'t be the first or last characters)')
        else:
            return _('Unknown asset type.')
        return None

def get_error_for_asset_name(asset: str) -> Optional[str]:
    if len(asset) > 40: return _('Asset is too long')

    # Names of the deployments built on assets_v2: mineable &NAME (G-5), vault ^NAME (VN-1 of the
    # vault spec) and vote tokens BASE^PART (VN-1 of the vote token spec).
    if asset[:1] == '&' or (asset[:1] == '^' and '^' not in asset[1:]):
        base = asset[1:]
        if not base or base[:1] in '$#' or base[-1:] == '!' or any(c in base for c in '#~^$&'):
            return _('Bad mineable or vault asset name')
        return get_error_for_asset_typed(base, AssetType.SUB if _isAssetNameASubAsset(base) else AssetType.ROOT)
    if '^' in asset:
        base, _sep, part = asset.partition('^')
        if len(asset) > MAX_NAME_LENGTH or not part or not re.fullmatch(r'[A-Z0-9._]+', part):
            return _('Bad vote token name')
        return get_error_for_asset_typed(base, AssetType.SUB if _isAssetNameASubAsset(base) else AssetType.ROOT)

    if re.match(_UNIQUE_INDICATOR, asset): return get_error_for_asset_typed(asset, AssetType.UNIQUE)
    elif re.match(_MSG_CHANNEL_INDICATOR, asset): return get_error_for_asset_typed(asset, AssetType.MSG_CHANNEL)
    elif re.match(_OWNER_INDICATOR, asset): return get_error_for_asset_typed(asset, AssetType.OWNER)
    elif re.match(_QUALIFIER_INDICATOR, asset): return get_error_for_asset_typed(asset, AssetType.QUALIFIER)
    elif re.match(_SUB_QUALIFIER_INDICATOR, asset): return get_error_for_asset_typed(asset, AssetType.SUB_QUALIFIER)
    elif re.match(_RESTRICTED_INDICATOR, asset): return get_error_for_asset_typed(asset, AssetType.RESTRICTED)
    else: return get_error_for_asset_typed(asset, AssetType.SUB if _isAssetNameASubAsset(asset) else AssetType.ROOT)

def generate_create_script(address: str, asset: str, amount: int, divisions: int, reissuable: bool, associated_data: Optional[bytes]) -> 'str':
    if get_error_for_asset_name(asset):
        raise AssetException('Bad asset')
    if not amount > 0 or amount > DEFAULT_ASSET_AMOUNT_MAX * COIN:
        raise AssetException('Bad amount')
    if divisions < 0 or divisions > 8:
        raise AssetException('Bad divisions')
    if associated_data and len(associated_data) != 34:
        raise AssetException('Bad data')

    asset_data = (f'{constants.net.ASSET_PREFIX.hex()}{RVN_ASSET_TYPE_CREATE.hex()}'
                  f'{int_to_hex(len(asset))}{asset.encode().hex()}'
                  f'{int_to_hex(amount, 8)}{int_to_hex(divisions)}'
                  f"{'01' if reissuable else '00'}{'01' if associated_data else '00'}"
                  f'{associated_data.hex() if associated_data else ""}')
    asset_script = construct_script([opcodes.OP_ASSET, asset_data, opcodes.OP_DROP])
    base_script = address_to_script(address)
    return base_script + asset_script

def generate_reissue_script(address: str, asset: str, amount: int, divisions: int, reissuable: bool, associated_data: Optional[bytes]) -> str:
    if get_error_for_asset_name(asset):
        raise AssetException('Bad asset')
    if not amount >= 0 or amount > DEFAULT_ASSET_AMOUNT_MAX * COIN:
        raise AssetException('Bad amount')
    if (divisions < 0 or divisions > 8) and divisions != 0xff:
        raise AssetException('Bad divisions')
    if associated_data and len(associated_data) != 34:
        raise AssetException('Bad data')

    asset_data = (f'{constants.net.ASSET_PREFIX.hex()}{RVN_ASSET_TYPE_REISSUE.hex()}'
                  f'{int_to_hex(len(asset))}{asset.encode().hex()}'
                  f'{int_to_hex(amount, 8)}{int_to_hex(divisions)}'
                  f"{'01' if reissuable else '00'}"
                  f'{associated_data.hex() if associated_data else ""}')
    asset_script = construct_script([opcodes.OP_ASSET, asset_data, opcodes.OP_DROP])
    base_script = address_to_script(address)
    return base_script + asset_script

def generate_owner_script(address: str, asset: str) -> 'str':
    base_script = address_to_script(address)
    return generate_owner_script_from_base(asset, base_script)

def generate_owner_script_from_base(asset: str, base_script: str) -> 'str':
    if asset[-1] != ASSET_OWNER_IDENTIFIER:
        asset += ASSET_OWNER_IDENTIFIER
    if error := get_error_for_asset_name(asset):
        raise AssetException(f'Bad asset: {asset} {error}')
    
    asset_data = (f'{constants.net.ASSET_PREFIX.hex()}{RVN_ASSET_TYPE_OWNER.hex()}'
                  f'{int_to_hex(len(asset))}{asset.encode().hex()}')
    
    asset_script = construct_script([opcodes.OP_ASSET, asset_data, opcodes.OP_DROP])
    return base_script + asset_script

def _asset_portion_of_transfer_script(asset: str, amount: int, *, memo: 'AssetMemo' = None) -> str:
    asset_data = (f'{constants.net.ASSET_PREFIX.hex()}{RVN_ASSET_TYPE_TRANSFER.hex()}'
                  f'{int_to_hex(len(asset))}{asset.encode().hex()}'
                  f'{int_to_hex(amount, 8)}{memo.hex() if memo else ""}')
    asset_script = construct_script([opcodes.OP_ASSET, asset_data, opcodes.OP_DROP])
    return asset_script

def extra_size_for_asset_transfer(asset: str):
    return len(_asset_portion_of_transfer_script(asset, 0)) // 2

def generate_transfer_script_from_base(asset: str, amount: int, base_script: str, *, memo: 'AssetMemo' = None):
    return base_script + _asset_portion_of_transfer_script(asset, amount, memo=memo)

def generate_verifier_tag(verifier_string: str) -> str:
    assert len(verifier_string) <= MAX_VERIFIER_STING_LENGTH
    asset_data = f'{int_to_hex(len(verifier_string))}{verifier_string.encode().hex()}'
    return construct_script([opcodes.OP_ASSET, opcodes.OP_RESERVED, asset_data])

def generate_null_tag(asset: str, h160: str, flag: bool) -> str:
    assert (error := get_error_for_asset_name(asset)) is None, error
    assert len(h160) == 40
    asset_data = f'{int_to_hex(len(asset))}{asset.encode().hex()}{"01" if flag else "00"}'
    return construct_script([opcodes.OP_ASSET, h160, asset_data])

def generate_freeze_tag(asset: str, frozen: bool) -> str:
    assert (error := get_error_for_asset_typed(asset, AssetType.RESTRICTED)) is None, error
    asset_data = f'{int_to_hex(len(asset))}{asset.encode().hex()}{"01" if frozen else "00"}'
    return construct_script([opcodes.OP_ASSET, opcodes.OP_RESERVED, opcodes.OP_RESERVED, asset_data])

def _associated_data_converter(input):
    if not input:
        return None
    if isinstance(input, str) and len(input) == 68:
        input = bytes.fromhex(input)
    if isinstance(input, bytes):
        if len(input) != 34:
            raise ValueError(f'{input=} is not 34 bytes')
        return input
    result = base_decode(input, base=58)
    if len(result) != 34:
        raise ValueError(f'{input=} decoded is not 34 bytes')
    return result


@attr.s
class AssetMemo:
    data = attr.ib(type=bytes, converter=_associated_data_converter)
    timestamp = attr.ib(default=None, type=int)

    def hex(self) -> str:
        return f'{self.data.hex()}{int_to_hex(self.timestamp, 8) if self.timestamp is not None else ""}'

def _validate_sats(instance, attribute, value):
    # 0 is valid for the records of assets_v2 deployments: a vote token starts with a total of 0
    # (VR-9 of the vote token spec) and a mineable asset before its first payout.
    if value < 0:
        raise ValueError('sats must not be negative!')

def _validate_divisions(instance, attribute, value):
    if value < 0 or value > 8:
        raise ValueError('divisions must be 0-8!')

@attr.s
class StrictAssetMetadata(StoredObject):
    sats_in_circulation = attr.ib(type=int, validator=_validate_sats)
    divisions = attr.ib(type=int, validator=_validate_divisions)
    reissuable = attr.ib(type=bool)
    associated_data = attr.ib(default=None, type=Optional[bytes], converter=_associated_data_converter)

    def is_associated_data_ipfs(self) -> bool:
        return self.associated_data and len(self.associated_data) == 34 and self.associated_data[:2] == b'\x12\x20'

    def associated_data_as_ipfs(self) -> Optional[str]:
        if not self.associated_data:
            return None
        return base_encode(self.associated_data, base=58)
    
    def status(self, state_hash: Optional[str] = None) -> Optional[str]:
        """ Returns the asset status as a hex string. state_hash: the v2 state hash a protocol
        1.13 server adds to get_meta (its status covers the version 2 state too). """
        h = ''.join([str(self.sats_in_circulation), 
                     str(self.divisions),
                     str(self.reissuable),
                     str(self.associated_data is not None)])
        if self.associated_data is not None:
            h += self.associated_data_as_ipfs()
        if state_hash:
            h += ':' + state_hash

        return hashlib.sha256(h.encode('ascii')).digest().hex()

class AssetVoutType(Enum):
    NONE = 1
    TRANSFER = 2
    CREATE = 3
    OWNER = 4
    REISSUE = 5

    NULL = 6
    VERIFIER = 7
    FREEZE = 8

class BaseAssetVoutInformation():
    asset = None
    amount: Optional[int] = None

    def __init__(self, type_: AssetVoutType, well_formed):
        self._type = type_
        self.well_formed_script = well_formed

    def get_type(self):
        return self._type
    
    def is_transferable(self):
        return self._type in (AssetVoutType.CREATE, AssetVoutType.OWNER, AssetVoutType.TRANSFER, AssetVoutType.REISSUE)

    def is_deterministic(self):
        return self._type in (AssetVoutType.TRANSFER, AssetVoutType.OWNER, AssetVoutType.NONE) and self.well_formed_script

    def is_tag(self):
        return False

class NoAssetVoutInformation(BaseAssetVoutInformation):
    def __init__(self):
        BaseAssetVoutInformation.__init__(self, AssetVoutType.NONE, True)

class MetadataAssetVoutInformation(BaseAssetVoutInformation):
    def __init__(self, type_: AssetVoutType, well_formed, asset: str, amount: int, divisions: int, reissuable: bool, associated_data: Optional[bytes]):
        BaseAssetVoutInformation.__init__(self, type_, well_formed)
        self.asset = asset
        self.amount = amount
        self.divisions = divisions
        self.reissuable = reissuable
        self.associated_data = associated_data

class OwnerAssetVoutInformation(BaseAssetVoutInformation):
    def __init__(self, well_formed, asset: str):
        BaseAssetVoutInformation.__init__(self, AssetVoutType.OWNER, well_formed)
        self.asset = asset
        self.amount = COIN

class TransferAssetVoutInformation(BaseAssetVoutInformation):
    def __init__(self, well_formed, asset: str, amount: int, asset_memo: Optional[bytes], asset_memo_timestamp: Optional[int]):
        BaseAssetVoutInformation.__init__(self, AssetVoutType.TRANSFER, well_formed)
        self.asset = asset
        self.amount = amount
        self.asset_memo = asset_memo
        self.asset_memo_timestamp = asset_memo_timestamp

    def is_deterministic(self):
        return self.asset_memo is None and self.asset_memo_timestamp is None and super().is_deterministic()

class TagAssetVoutInformation(BaseAssetVoutInformation):
    def is_deterministic(self):
        return True
    
    def is_tag(self):
        return True
    
class NullTagAssetVoutInformation(TagAssetVoutInformation):
    def __init__(self, asset: str, h160: str, flag: bool):
        BaseAssetVoutInformation.__init__(self, AssetVoutType.NULL, True)
        self.asset = asset
        self.h160 = h160
        self.flag = flag

    @property
    def holder_key(self) -> str:
        '''The key the server lists this holder under.'''
        return self.h160

    def holder_address(self) -> Optional[str]:
        from .bitcoin import hash160_to_b58_address
        return hash160_to_b58_address(bytes.fromhex(self.h160), constants.net.ADDRTYPE_P2PKH)

class VerifierTagAssetVoutInformation(TagAssetVoutInformation):
    def __init__(self, verifier_string: str):
        BaseAssetVoutInformation.__init__(self, AssetVoutType.VERIFIER, True)
        self.verifier_string = verifier_string

class FreezeTagAssetVoutInformation(TagAssetVoutInformation):
    def __init__(self, asset: str, flag: bool):
        BaseAssetVoutInformation.__init__(self, AssetVoutType.FREEZE, True)
        self.asset = asset
        self.flag = flag

class V2MetadataAssetVoutInformation(MetadataAssetVoutInformation):
    '''A Q (issue) or R (update) output of assets_v2.

    The legacy fields are filled as the server's version 1 view fills them: associated_data
    is the metadata hash when it has the 34-byte legacy form (CIDv0 or txid), else None.
    '''
    def __init__(self, type_: AssetVoutType, well_formed, info: dict):
        metadata = info['metadata']
        MetadataAssetVoutInformation.__init__(
            self, type_, well_formed, info['name'].decode('ascii'), info['amount'], info['units'],
            info['reissuable'], metadata if len(metadata) == 34 else None)
        self.v2 = info
        self.update_op = info.get('op')  # None for Q

    def is_transferable(self):
        # A metadata-only R has amount 0 and never enters the UTXO set (F-6).
        return super().is_transferable() and self.amount > 0


class TypedNullTagAssetVoutInformation(NullTagAssetVoutInformation):
    '''A tag or freeze of a P2SH (2) or token-controlled (3) holder: c0 15 <type> <20> ...'''
    def __init__(self, asset: str, holder_type: int, h160: str, flag: bool):
        NullTagAssetVoutInformation.__init__(self, asset, h160, flag)
        self.holder_type = holder_type

    @property
    def holder_key(self) -> str:
        return f'{self.holder_type:02x}{self.h160}'

    def holder_address(self) -> Optional[str]:
        from .bitcoin import hash160_to_b58_address
        verbyte = {2: constants.net.ADDRTYPE_P2SH, 3: constants.net.ADDRTYPE_P2AH}.get(self.holder_type)
        if verbyte is None:
            return None
        return hash160_to_b58_address(bytes.fromhex(self.h160), verbyte)


def get_asset_info_from_script(script: bytes) -> BaseAssetVoutInformation:
    try:
        decoded = [x for x in script_GetOp(script)]
    except MalformedBitcoinScript:
        return None

    try:
        for i, (op, _, index) in enumerate(decoded):
            if op == opcodes.OP_ASSET:
                asset_portion = script[index:]
                if i == 0:
                    if decoded[i + 1][0] == opcodes.OP_RESERVED:
                        if decoded[i + 2][0] == opcodes.OP_RESERVED:
                            internal_data = decoded[i + 3][1]
                            reader = ByteReader(internal_data)
                            asset_length = reader.read_byte_as_int()
                            asset_b = reader.read_bytes(asset_length)
                            flag = True if reader.read_byte_as_int() != 0 else False
                            return FreezeTagAssetVoutInformation(asset_b.decode(), flag)
                        else:
                            internal_data = decoded[i + 2][1]
                            verifier_string = next(script_GetOp(internal_data))[1]
                            return VerifierTagAssetVoutInformation(verifier_string.decode())
                    else:
                        from . import assets_v2
                        typed = assets_v2.parse_typed_null(bytes(script))
                        if typed is not None:
                            holder_type, h160, name, flag = typed
                            return TypedNullTagAssetVoutInformation(
                                name.decode('ascii'), holder_type, h160.hex(), bool(flag))
                        reader = ByteReader(asset_portion)
                        first_byte = reader.read_byte_as_int()
                        if first_byte != 0x14: continue
                        h160 = reader.read_bytes(0x14)
                        internal_asset_portion_len = reader.read_byte_as_int()
                        asset_name_len = reader.read_byte_as_int()
                        asset_bytes = reader.read_bytes(asset_name_len)
                        flag = reader.read_byte_as_int()
                        return NullTagAssetVoutInformation(asset_bytes.decode(), h160.hex(), False if flag == 0 else True)
                else:
                    decoded_has_good_length = len(decoded) > i + 1
                    next_op_is_a_push = False
                    remaining_matches = False
                    if decoded_has_good_length:
                        next_op_is_a_push = decoded[i+1][1] is not None
                        if next_op_is_a_push:
                            op_push_prefix = bytes.fromhex(_op_push(len(decoded[i+1][1])))
                            remaining_matches = (op_push_prefix + decoded[i+1][1] + b'\x75') == asset_portion
                    well_formed = decoded_has_good_length and next_op_is_a_push and remaining_matches
                    
                    asset_prefix_position = asset_portion.find(constants.net.ASSET_PREFIX)
                    if asset_prefix_position < 0: break
                    if len(asset_portion) < len(constants.net.ASSET_PREFIX) + 3: break
                    reader = ByteReader(asset_portion[asset_prefix_position + len(constants.net.ASSET_PREFIX):])
                    vout_type = reader.read_bytes(1)
                    if vout_type == RVN_ASSET_TYPE_CREATE:
                        asset_vout_type = AssetVoutType.CREATE
                    elif vout_type == RVN_ASSET_TYPE_OWNER:
                        asset_vout_type = AssetVoutType.OWNER
                    elif vout_type == RVN_ASSET_TYPE_TRANSFER:
                        asset_vout_type = AssetVoutType.TRANSFER
                    elif vout_type == RVN_ASSET_TYPE_REISSUE:
                        asset_vout_type = AssetVoutType.REISSUE
                    elif vout_type in (RVN_ASSET_TYPE_ISSUE_V2, RVN_ASSET_TYPE_UPDATE_V2):
                        from . import assets_v2
                        if not well_formed:
                            break
                        pushed = decoded[i + 1][1]
                        start = pushed.find(constants.net.ASSET_PREFIX) + len(constants.net.ASSET_PREFIX) + 1
                        try:
                            if vout_type == RVN_ASSET_TYPE_ISSUE_V2:
                                return V2MetadataAssetVoutInformation(
                                    AssetVoutType.CREATE, True, assets_v2.parse_issue(pushed[start:]))
                            return V2MetadataAssetVoutInformation(
                                AssetVoutType.REISSUE, True, assets_v2.parse_update(pushed[start:]))
                        except assets_v2.AssetV2Error:
                            break
                    else: break

                    asset_length = reader.read_byte_as_int()
                    asset = reader.read_bytes(asset_length).decode()
                    if asset_vout_type == AssetVoutType.OWNER:
                        return OwnerAssetVoutInformation(well_formed, asset)

                    asset_amount_bytes = reader.read_bytes(8)
                    asset_amount = int.from_bytes(asset_amount_bytes, 'little')

                    if asset_vout_type == AssetVoutType.TRANSFER:
                        memo = None
                        timestamp = None
                        if reader.can_read_amount(34):
                            memo = reader.read_bytes(34)
                            if reader.can_read_amount(8):
                                timestamp_bytes = reader.read_bytes(8)
                                timestamp = int.from_bytes(timestamp_bytes, 'little')
                        return TransferAssetVoutInformation(well_formed, asset, asset_amount, memo, timestamp)
                    
                    divisions = reader.read_byte_as_int()
                    reissuable = reader.read_byte_as_int() == 1

                    if asset_vout_type == AssetVoutType.CREATE:
                        has_associated_data = reader.read_byte_as_int() == 1
                        if has_associated_data:
                            associated_data = reader.read_bytes(34)
                            return MetadataAssetVoutInformation(asset_vout_type, well_formed, asset, asset_amount, divisions, reissuable, associated_data)
                        else:
                            return MetadataAssetVoutInformation(asset_vout_type, well_formed, asset, asset_amount, divisions, reissuable, None)
                    elif asset_vout_type == AssetVoutType.REISSUE:
                        if reader.can_read_amount(34):
                            associated_data = reader.read_bytes(34)
                            return MetadataAssetVoutInformation(asset_vout_type, well_formed, asset, asset_amount, divisions, reissuable, associated_data)
                        else:
                            return MetadataAssetVoutInformation(asset_vout_type, well_formed, asset, asset_amount, divisions, reissuable, None)
                    break
    except IndexError:
        pass
    return NoAssetVoutInformation()

def compress_verifier_string(verifier: str) -> str:
    return ''.join(verifier.split()).replace(_QUALIFIER_TAG_DELIMITER, '')

def parse_verifier_string(verifier: str) -> AbstractBooleanASTNode:
    return parse_boolean_equation(compress_verifier_string(verifier))


def format_v2_details(v2: Optional[dict], format_amount=None) -> List[Tuple[str, str]]:
    '''(label, text) rows of the "v2" object of blockchain.asset.get_meta (protocol 1.13).

    Pure function, used by the GUI and the command line; amounts go through format_amount
    (satoshi int -> str) when given.
    '''
    if not v2:
        return []
    fa = format_amount or (lambda sats: str(Decimal(sats) / COIN))
    kinds = {'asset': 'Asset', 'mineable': 'Mineable asset', 'vote_token': 'Vote token', 'vault': 'Vault asset'}
    rows = [
        ('Record version', f"{v2.get('version')} (issued as version {v2.get('issue_version')})"),
        ('Kind', kinds.get(v2.get('kind'), str(v2.get('kind')))),
        ('Metadata mutable', 'yes' if v2.get('metadata_mutable') else 'no'),
        ('Remintable', 'yes' if v2.get('remintable') else 'no'),
    ]
    for key, label in (('metadata_hash', 'Metadata hash'), ('permanent_hash', 'Permanent hash')):
        h = v2.get(key)
        if h:
            rows.append((label, f"{h.get('text')} ({h.get('kind')})"))
    if v2.get('burned_total'):
        rows.append(('Burned to the burn-mint address', fa(v2['burned_total'])))
        rows.append(('Currently burned', fa(v2.get('currently_burned', 0))))
        rows.append(('Reminted', fa(v2.get('reminted_total', 0))))
    if 'circulating' in v2:
        rows.append(('Circulating', fa(v2['circulating'])))
    toll = v2.get('toll')
    if toll:
        rows.append(('Toll per unit transferred', f"{fa(toll.get('toll_amount', 0))} to "
                                                  f"{toll.get('toll_holder_address') or toll.get('toll_holder_script')}"))
        rows.append(('Toll changeable', f"amount {'yes' if toll.get('toll_amount_mutable') else 'no'}, "
                                        f"holder {'yes' if toll.get('toll_holder_mutable') else 'no'}"))
    m = v2.get('mineable')
    if m:
        rows.append(('Mined so far', f"{fa(m.get('minted', 0))} of {fa(m.get('total', 0))}"))
        rows.append(('Per payout', f"{fa(m.get('per_block', 0))} every {m.get('interval')} block(s)"))
        rows.append(('Payouts', f"{m.get('payouts_claimed')} claimed, {m.get('payouts_matured')} matured, "
                                f"{m.get('backlog')} in backlog"))
        rows.append(('Next payout height', str(m.get('next_payout_height'))))
        rows.append(('Fund share to', f"{fa(m.get('fund_amount', 0))} per payout to {m.get('fund_token')} holders"))
    vote = v2.get('vote')
    if vote:
        rows.append(('Vote on', str(vote.get('source'))))
        rows.append(('Options', str(vote.get('options'))))
        rows.append(('Voting heights', f"{vote.get('snapshot_height')} to {vote.get('end_height')}"))
        rows.append(('Quorum / threshold', f"{vote.get('quorum')} / {vote.get('threshold')}"))
        for i, a in enumerate(vote.get('tally_addresses') or []):
            rows.append((f'Tally address {i}', a))
    vault = v2.get('vault')
    if vault:
        for k, val in sorted(vault.items()):
            rows.append((f'Vault {k}', str(val)))
    return rows


def toll_outputs_for_transfer(v2: Optional[dict], amount_sats: int) -> Optional[Tuple[str, int]]:
    '''(holder address, coin amount) a transfer of amount_sats units must pay, or None.

    Mirrors CalculateToll (T-5): floor(units * toll_amount / COIN), at least MIN_TOLL and at most
    MAX_TOLL, paid in coins to the toll holder in the same transaction.
    '''
    toll = (v2 or {}).get('toll')
    if not toll or not toll.get('toll_amount'):
        return None
    from .assets_v2 import calculate_toll
    due = calculate_toll(amount_sats, toll['toll_amount'])
    if due <= 0:
        return None
    if not toll.get('toll_holder_address'):
        raise AssetException('the toll holder has no address form')
    return toll['toll_holder_address'], due


def toll_requirements(inputs: Sequence[Tuple[Optional[str], Optional[bytes], int]],
                      outputs: Sequence[Tuple[Optional[str], Optional[bytes], int]],
                      terms: Mapping[str, Tuple[int, bytes]],
                      global_burn_script: Optional[bytes]) -> dict:
    '''What a transaction owes the toll holders (assets_v2 spec A.4, T-4).

    inputs and outputs are (asset name or None, base script or None, amount) in transaction
    order; only transfer outputs should be passed as outputs. terms maps an asset name to
    (toll_amount, holder script). Returns {holder script: coins required}.
    '''
    from .assets_v2 import calculate_toll
    credit = {}
    for asset, base, amount in inputs:
        if asset and base is not None:
            credit[(asset, base)] = credit.get((asset, base), 0) + amount
    required = {}
    for asset, base, amount in outputs:
        if not asset or asset.endswith(ASSET_OWNER_IDENTIFIER):
            continue
        if global_burn_script is not None and base == global_burn_script:
            continue
        t = terms.get(asset)
        if not t or not t[0]:
            continue
        c = min(amount, credit.get((asset, base), 0))
        if c:
            credit[(asset, base)] -= c
        tollable = amount - c
        if tollable > 0:
            required[t[1]] = required.get(t[1], 0) + calculate_toll(tollable, t[0])
    return required


def toll_breakdown(inputs, outputs, terms: Mapping[str, Tuple[int, bytes]],
                   global_burn_script: Optional[bytes]) -> List[dict]:
    '''The tolls a transaction pays, per holder: [{'holder_script', 'amount', 'assets',
    'paid'}], with 'amount' what the consensus rule asks (toll_requirements) and 'paid' the coins
    the transaction sends to that holder script. Same arguments as toll_requirements; outputs may
    also hold coin outputs as (None, script, value), which count as payments.'''
    required = toll_requirements(inputs, [o for o in outputs if o[0]], terms, global_burn_script)
    paid = {}
    for asset, base, amount in outputs:
        if asset is None and base is not None:
            paid[base] = paid.get(base, 0) + amount
    rows = []
    for holder, amount in required.items():
        assets = sorted(a for a, t in terms.items() if t[1] == holder
                        and any(o[0] == a for o in outputs))
        rows.append({'holder_script': holder, 'amount': amount, 'assets': assets,
                     'paid': paid.get(holder, 0)})
    return rows


def base_script_of(scriptpubkey: bytes) -> Optional[bytes]:
    '''The K, S or A base in front of an asset envelope (or the whole plain script).'''
    from .assets_v2 import base_of, base_len
    holder = base_of(bytes(scriptpubkey))
    if holder is None:
        return None
    return bytes(scriptpubkey[:base_len(holder)])


def registration_for_script(scriptpubkey: bytes) -> Optional[dict]:
    '''The registration an OP_RETURN output makes (assets_v2 deployments), or None.

    {'name': str, 'units': int or None, 'field': bytes (metadata/document hash or b''), 'kind': str,
     'reissuable': bool (vaults only)}
    for a mineable registration (MNBL), a vote token registration (VTKN) or the mint of a vault
    asset (VLT op 1). These records have no asset output; wallets verify their source here.
    '''
    from . import assets_v2 as av2
    payload = av2.op_return_payload(bytes(scriptpubkey))
    if not payload:
        return None
    try:
        if payload[:4] == av2.MAGIC_MINEABLE:
            r = av2.parse_mineable(payload)
            return {'name': r['name'].decode('ascii'), 'units': r['units'], 'field': r['hash'] or b'', 'kind': 'mineable'}
        if payload[:4] == av2.MAGIC_VOTE:
            r = av2.parse_vote_registration(payload)
            return {'name': r['name'].decode('ascii'), 'units': r['units'], 'field': r['document'] or b'', 'kind': 'vote_token'}
        if payload[:3] == av2.MAGIC_VAULT:
            r = av2.parse_vault(payload)
            # A vault's record is reissuable while its remintable flag is set (the node's
            # nReissuable); a REMINT may clear the flag, raise the units (ff: unchanged) or set a
            # new hash, so it can be the source of the record too.
            if r['op'] in (1, 5):
                return {'name': r['name'].decode('ascii'),
                        'units': None if r['units'] == 0xff else r['units'],
                        'field': r['metadata'] or b'', 'kind': 'vault',
                        'reissuable': bool(r['flags'] & 1)}
    except (av2.AssetV2Error, UnicodeDecodeError):
        return None
    return None
