ELECTRUM_VERSION = "1.2.5"  # version of the client package
APK_VERSION = "4.4.6.0"  # read by buildozer.spec

PROTOCOL_VERSION = "1.11"  # lowest protocol version accepted
# Highest version asked for. 1.13 serves assets_v2 (v2 asset records, tags of P2SH and
# token-controlled holders, mineable / vote / vault info); a 1.11 server still works.
PROTOCOL_VERSION_MAX = "1.15"
PROTOCOL_VERSION_ASSETS_V2 = "1.13"
# 1.14: history entries for vote token coins the consensus pruned (VT-7), "vote_prune"
PROTOCOL_VERSION_VOTE_PRUNE = "1.14"
# 1.15: names (blockchain.name.*), phase-1 asset votes (blockchain.asset.voting.*), indexed binding
# vault proposals (vault.list_proposals, vault.get_holder)
PROTOCOL_VERSION_ROUND4 = "1.15"

# The hash of the mnemonic seed must begin with this
SEED_PREFIX = "01"  # Standard wallet
SEED_PREFIX_SW = "100"  # Segwit wallet
SEED_PREFIX_2FA = "101"  # Two-factor authentication
SEED_PREFIX_2FA_SW = "102"  # Two-factor auth, using segwit


def seed_prefix(seed_type):
    if seed_type == "standard":
        return SEED_PREFIX
    elif seed_type == "segwit":
        return SEED_PREFIX_SW
    elif seed_type == "2fa":
        return SEED_PREFIX_2FA
    elif seed_type == "2fa_segwit":
        return SEED_PREFIX_2FA_SW
    raise Exception(f"unknown seed_type: {seed_type}")
