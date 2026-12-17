import hashlib
import logging
import os
import subprocess

from bip32 import BIP32
from bip32.utils import coincurve
from test_framework.serializations import (
    PSBT,
    CTxInWitness,
    CScriptWitness,
    ser_compact_size,
    sighash_all_witness,
    PSBT_GLOBAL_UNSIGNED_TX,
    PSBT_IN_BIP32_DERIVATION,
    PSBT_IN_WITNESS_SCRIPT,
    PSBT_IN_PARTIAL_SIG,
    PSBT_IN_FINAL_SCRIPTWITNESS,
    PSBT_IN_TAP_KEY_SIG,
    PSBT_IN_TAP_SCRIPT_SIG,
    PSBT_IN_TAP_LEAF_SCRIPT,
    PSBT_IN_TAP_BIP32_DERIVATION,
    PSBT_IN_TAP_INTERNAL_KEY,
    PSBT_IN_TAP_MERKLE_ROOT,
)

# Taproot / tapscript constants (BIP-341, BIP-342).
TAPSCRIPT_LEAF_VERSION = 0xC0
_OP_CHECKSIG = 0xAC
_OP_CHECKSIGVERIFY = 0xAD
_OP_CHECKSIGADD = 0xBA
_OP_NUMEQUAL = 0x9C
_OP_NUMEQUALVERIFY = 0x9D
_OP_CHECKSEQUENCEVERIFY = 0xB2
_OP_IFDUP = 0x73
_OP_NOTIF = 0x64
_OP_IF = 0x63
_OP_ELSE = 0x67
_OP_ENDIF = 0x68
_OP_VERIFY = 0x69

# Signature hash types a BIP-341 signature may commit to. The default one is not
# serialized: it is the 64-byte signature, while any other valid type makes it 65 bytes.
_TAPROOT_SIGHASH_TYPES = frozenset([0x01, 0x02, 0x03, 0x81, 0x82, 0x83])


def sign_psbt_wsh(psbt, hds):
    """Sign a transaction.

    This will fill the 'partial_sigs' field of all inputs.

    :param psbt: PSBT of the transaction to be signed.
    :param hds: the BIP32 objects to sign the transaction with.
    :returns: PSBT with a signature in each input for the given keys.
    """
    assert isinstance(psbt, PSBT)

    # Sign each input.
    for i, psbt_in in enumerate(psbt.i):
        # First, gather the needed information from the PSBT input.
        # 'hd_keypaths' is of the form {pubkey: (fingerprint (4 bytes), derivation path (n * 4 bytes))}
        fing_der = next(iter(psbt_in.map[PSBT_IN_BIP32_DERIVATION].values()))
        raw_der_path = fing_der[4:]
        der_path = [
            int.from_bytes(raw_der_path[i : i + 4], byteorder="little", signed=True)
            for i in range(0, len(raw_der_path), 4)
        ]
        script_code = psbt_in.map[PSBT_IN_WITNESS_SCRIPT]

        # Now sign the transaction for all the given keys.
        for hd in hds:
            sighash = sighash_all_witness(script_code, psbt, i)
            privkey = coincurve.PrivateKey(hd.get_privkey_from_path(der_path))
            pubkey = privkey.public_key.format()
            assert pubkey in psbt_in.map[PSBT_IN_BIP32_DERIVATION].keys(), (
                der_path,
                fing_der,
                pubkey,
                psbt_in.map[PSBT_IN_BIP32_DERIVATION].keys(),
            )
            sig = privkey.sign(sighash, hasher=None) + b"\x01"
            logging.debug(
                f"Adding signature {sig.hex()} for pubkey {pubkey.hex()} (path {der_path})"
            )
            if PSBT_IN_PARTIAL_SIG not in psbt_in.map:
                psbt_in.map[PSBT_IN_PARTIAL_SIG] = {pubkey: sig}
            else:
                psbt_in.map[PSBT_IN_PARTIAL_SIG][pubkey] = sig

    return psbt


def _check_unsigned_tx(psbt):
    """The PSBT is serialized from its global unsigned transaction, not from psbt.tx.
    Refuse to go on if a caller modified one without the other."""
    if psbt.tx.serialize_without_witness() != psbt.g.map[PSBT_GLOBAL_UNSIGNED_TX]:
        raise ValueError("PSBT transaction does not match its unsigned transaction")


def sign_psbt_taproot(psbt, hds):
    """Sign a transaction.

    This will fill the 'tap_script_sig' / 'tap_key_sig' field of all inputs.

    :param psbt: PSBT of the transaction to be signed.
    :param hds: the BIP32 objects to sign the transaction with.
    :returns: PSBT with a signature in each input for the given keys.
    """
    assert isinstance(psbt, PSBT)

    # This file is under tests/test_framework/ and we want tests/tools/taproot_signer/target/release/taproot_signer.
    bin_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "tools",
        "taproot_signer",
        "target",
        "release",
        "taproot_signer",
    )
    if not os.path.exists(bin_path):
        raise Exception(
            "Please compile the Taproot signer under tests/tools using 'cargo bin --release'."
        )

    _check_unsigned_tx(psbt)
    psbt_str = psbt.to_base64()
    for hd in hds:
        xprv = hd.get_xpriv()
        proc = subprocess.run(
            [bin_path, psbt_str, xprv], capture_output=True, check=True
        )
        psbt_str = proc.stdout.decode("utf-8")

    return PSBT.from_base64(psbt_str)


def _tagged_hash(tag, msg):
    tag_hash = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def _tapleaf_hash(script, leaf_version):
    return _tagged_hash(
        "TapLeaf", bytes([leaf_version]) + ser_compact_size(len(script)) + script
    )


def _tapbranch_hash(left, right):
    if right < left:
        left, right = right, left
    return _tagged_hash("TapBranch", left + right)


def _check_taproot_sig(sig):
    """Check a BIP-341 signature is a 64-byte default one or a 65-byte explicit one."""
    if len(sig) == 64:
        return
    if len(sig) == 65 and sig[64] in _TAPROOT_SIGHASH_TYPES:
        return
    raise ValueError(f"Invalid Taproot signature: {sig.hex()}")


def _tokenize_tapscript(script):
    """Split a Script into ('push', bytes) and ('op', opcode) tokens.

    Small integer opcodes (OP_0, OP_1..OP_16) are normalized to pushes of their
    script number so that numeric arguments are handled like any other push.
    """
    tokens = []
    i = 0
    while i < len(script):
        op = script[i]
        i += 1
        if op == 0:
            tokens.append(("push", b""))
        elif 0x01 <= op <= 0x4B:
            if i + op > len(script):
                raise ValueError("Truncated push in tapscript")
            tokens.append(("push", script[i : i + op]))
            i += op
        elif op in (0x4C, 0x4D, 0x4E):
            len_size = {0x4C: 1, 0x4D: 2, 0x4E: 4}[op]
            if i + len_size > len(script):
                raise ValueError("Truncated PUSHDATA length in tapscript")
            n = int.from_bytes(script[i : i + len_size], "little")
            i += len_size
            if i + n > len(script):
                raise ValueError("Truncated push in tapscript")
            tokens.append(("push", script[i : i + n]))
            i += n
        elif 0x51 <= op <= 0x60:
            tokens.append(("push", bytes([op - 0x50])))
        else:
            tokens.append(("op", op))
    return tokens


def _script_num(token):
    """Decode a pushed script number (up to 5 bytes for a locktime), or None."""
    if token[0] != "push" or len(token[1]) > 5:
        return None
    data = token[1]
    if len(data) == 0:
        return 0
    value = int.from_bytes(data, "little")
    if data[-1] & 0x80:
        value &= ~(0x80 << (8 * (len(data) - 1)))
        return -value
    return value


def _is_xonly_key(token):
    return token[0] == "push" and len(token[1]) == 32


def _parse_taproot_miniscript(script):
    """Parse the taproot miniscript fragments Liana descriptors may contain.

    The tapscript is the only witness material available from a PSBT, so the
    satisfaction order is derived from it directly (as rust-miniscript does when
    finalizing). Supported fragments: pk(), older(), multi_a(), and_v(), or_d(),
    or_i() and the v: wrapper. Raises ValueError on any other fragment.
    """
    tokens = _tokenize_tapscript(script)
    memo = {}

    def parse_expr(i, j):
        if i >= j:
            return None
        if (i, j) in memo:
            return memo[(i, j)]
        node = None

        # <key> CHECKSIG[VERIFY]
        if j - i == 2 and _is_xonly_key(tokens[i]):
            if tokens[i + 1] == ("op", _OP_CHECKSIG):
                node = ("pk", tokens[i][1], False)
            elif tokens[i + 1] == ("op", _OP_CHECKSIGVERIFY):
                node = ("pk", tokens[i][1], True)

        # <n> CHECKSEQUENCEVERIFY
        if (
            node is None
            and j - i == 2
            and tokens[i + 1]
            == (
                "op",
                _OP_CHECKSEQUENCEVERIFY,
            )
        ):
            n = _script_num(tokens[i])
            if n is not None and n >= 0:
                node = ("older", n)

        # multi_a(k, key1, ..., keyn), possibly checked by a v: wrapper
        if node is None and j - i >= 4:
            if _is_xonly_key(tokens[i]) and tokens[i + 1] == ("op", _OP_CHECKSIG):
                keys = [tokens[i][1]]
                pos = i + 2
                while pos + 1 < j and _is_xonly_key(tokens[pos]):
                    if tokens[pos + 1] != ("op", _OP_CHECKSIGADD):
                        break
                    keys.append(tokens[pos][1])
                    pos += 2
                if pos + 2 == j and tokens[pos + 1][0] == "op":
                    if tokens[pos + 1][1] in (
                        _OP_NUMEQUAL,
                        _OP_NUMEQUALVERIFY,
                    ):
                        k = _script_num(tokens[pos])
                        if k is not None and 1 <= k <= len(keys):
                            verified = tokens[pos + 1][1] == _OP_NUMEQUALVERIFY
                            node = ("multi_a", k, keys, verified)

        # <sub> VERIFY (the v: wrapper on a non-Check fragment)
        if node is None and tokens[j - 1] == ("op", _OP_VERIFY):
            sub = parse_expr(i, j - 1)
            if sub is not None:
                node = ("v", sub)

        # or_i(sub1, sub2): IF <sub1> ELSE <sub2> ENDIF
        if (
            node is None
            and tokens[i] == ("op", _OP_IF)
            and tokens[j - 1] == ("op", _OP_ENDIF)
        ):
            for m in range(i + 1, j - 1):
                if tokens[m] == ("op", _OP_ELSE):
                    left = parse_expr(i + 1, m)
                    right = parse_expr(m + 1, j - 1)
                    if left is not None and right is not None:
                        node = ("or_i", left, right)
                        break

        # or_d(sub1, sub2): <sub1> IFDUP NOTIF <sub2> ENDIF
        if node is None and tokens[j - 1] == ("op", _OP_ENDIF):
            for m in range(i + 1, j - 3):
                if tokens[m] == ("op", _OP_IFDUP) and tokens[m + 1] == (
                    "op",
                    _OP_NOTIF,
                ):
                    left = parse_expr(i, m)
                    right = parse_expr(m + 2, j - 1)
                    if left is not None and right is not None:
                        node = ("or_d", left, right)
                        break

        # and_v(sub1, sub2): <sub1> <sub2>
        if node is None:
            for m in range(i + 1, j):
                left = parse_expr(i, m)
                if left is None:
                    continue
                right = parse_expr(m, j)
                if right is not None:
                    node = ("and_v", left, right)
                    break

        memo[(i, j)] = node
        return node

    node = parse_expr(0, len(tokens))
    if node is None:
        raise ValueError(f"Unsupported tapscript miniscript: {script.hex()}")
    return node


def _witness_size(witness):
    """Serialized size of a witness stack, as rust-miniscript measures it."""
    return len(ser_compact_size(len(witness))) + sum(
        len(ser_compact_size(len(item))) + len(item) for item in witness
    )


def _select_satisfaction(first, second):
    """Pick between two candidate satisfactions the way miniscript does.

    A satisfaction is a (witness, has_sig) tuple where witness is None if the
    option is unavailable. Without any signature a satisfaction is malleable;
    otherwise the smallest witness wins (the second one on a tie).
    """
    w1, sig1 = first
    w2, sig2 = second
    if w1 is None:
        return second
    if w2 is None:
        return first
    if not sig1 and not sig2:
        return (None, False)
    if not sig1:
        return first
    if not sig2:
        return second
    return first if _witness_size(w1) < _witness_size(w2) else second


def _older_is_satisfied(blocks, tx, input_index):
    """Whether the input's sequence satisfies a BIP-68 relative timelock."""
    if tx.nVersion < 2:
        return False
    sequence = tx.vin[input_index].nSequence
    if sequence & (1 << 31):
        return False
    type_flag = 1 << 22
    value_mask = 0xFFFF
    if (sequence & type_flag) != (blocks & type_flag):
        return False
    return (sequence & (type_flag | value_mask)) >= (blocks & (type_flag | value_mask))


def _satisfy_miniscript(node, signatures, tx, input_index):
    """Build the witness stack satisfying a parsed taproot miniscript.

    Returns a (witness, has_sig) tuple, witness being None if unavailable.
    """
    kind = node[0]
    if kind == "pk":
        sig = signatures.get(node[1])
        return ([sig], True) if sig is not None else (None, False)
    if kind == "older":
        if _older_is_satisfied(node[1], tx, input_index):
            return ([], False)
        return (None, False)
    if kind == "multi_a":
        k, keys = node[1], node[2]
        # OP_CHECKSIGADD consumes the witness from the top of the stack down, so
        # the signature for the last key of the script comes first in the witness.
        witness = [b""] * len(keys)
        found = 0
        for i, key in enumerate(reversed(keys)):
            sig = signatures.get(key)
            if sig is not None:
                witness[i] = sig
                found += 1
                if found == k:
                    break
        if found < k:
            return (None, False)
        return (witness, True)
    if kind == "v":
        return _satisfy_miniscript(node[1], signatures, tx, input_index)
    if kind == "and_v":
        left, left_sig = _satisfy_miniscript(node[1], signatures, tx, input_index)
        right, right_sig = _satisfy_miniscript(node[2], signatures, tx, input_index)
        if left is None or right is None:
            return (None, False)
        # The first sub-expression is executed first: its witness is on top.
        return (right + left, left_sig or right_sig)
    if kind == "or_d":
        left = _satisfy_miniscript(node[1], signatures, tx, input_index)
        left_nsat = _dissatisfy_miniscript(node[1])
        right = _satisfy_miniscript(node[2], signatures, tx, input_index)
        alternative = (None, False)
        if right[0] is not None and left_nsat[0] is not None:
            alternative = (right[0] + left_nsat[0], right[1] or left_nsat[1])
        return _select_satisfaction(left, alternative)
    if kind == "or_i":
        left = _satisfy_miniscript(node[1], signatures, tx, input_index)
        right = _satisfy_miniscript(node[2], signatures, tx, input_index)
        if left[0] is not None:
            left = (left[0] + [b"\x01"], left[1])
        if right[0] is not None:
            right = (right[0] + [b""], right[1])
        return _select_satisfaction(left, right)
    raise ValueError(f"Unsupported tapscript fragment: {kind}")


def _dissatisfy_miniscript(node):
    """Build the witness stack dissatisfying a parsed taproot miniscript."""
    kind = node[0]
    if kind == "pk":
        # A CHECKSIGVERIFY (v:pk) cannot be dissatisfied without failing the script.
        return (None, False) if node[2] else ([b""], False)
    if kind == "multi_a":
        # A checked multi_a (OP_NUMEQUALVERIFY) cannot be dissatisfied.
        if node[3]:
            return (None, False)
        return ([b""] * len(node[2]), False)
    return (None, False)


def _finalize_taproot_script_path(psbt, input_index):
    """Build the script-path witness of a Taproot PSBT input."""
    psbt_in = psbt.i[input_index]
    leaf_scripts = psbt_in.map.get(PSBT_IN_TAP_LEAF_SCRIPT, {})
    script_sigs = psbt_in.map.get(PSBT_IN_TAP_SCRIPT_SIG, {})
    if not leaf_scripts or not script_sigs:
        raise ValueError(
            f"Input {input_index} of the PSBT cannot be satisfied: missing "
            "Taproot leaf script or script signature"
        )

    # Validate the signatures once, and index them by (pubkey, leaf hash).
    signatures_by_leaf = {}
    for key, sig in script_sigs.items():
        if len(key) != 64:
            raise ValueError(
                f"Invalid Taproot script signature key {key.hex()} in input {input_index}"
            )
        _check_taproot_sig(sig)
        signatures_by_leaf.setdefault(key[32:], {})[key[:32]] = sig

    best_witness = None
    best_size = None
    internal_key = psbt_in.map.get(PSBT_IN_TAP_INTERNAL_KEY)
    merkle_root = psbt_in.map.get(PSBT_IN_TAP_MERKLE_ROOT)
    # Iterate in the same order as rust-bitcoin's BTreeMap of control blocks.
    for control_block, leaf_data in sorted(leaf_scripts.items()):
        if len(control_block) < 33 or (len(control_block) - 33) % 32 != 0:
            raise ValueError(
                f"Invalid control block {control_block.hex()} in input {input_index}"
            )
        leaf_version = control_block[0] & 0xFE
        if leaf_version != TAPSCRIPT_LEAF_VERSION:
            # We only know how to satisfy tapscript leaf version 0xc0.
            continue
        if len(leaf_data) < 1 or leaf_data[-1] != leaf_version:
            raise ValueError(
                f"PSBT_IN_TAP_LEAF_SCRIPT leaf version mismatch in input {input_index}"
            )
        script = leaf_data[:-1]
        if internal_key is not None and control_block[1:33] != internal_key:
            raise ValueError(
                f"Control block internal key mismatch in input {input_index}"
            )
        leaf_hash = _tapleaf_hash(script, leaf_version)
        if merkle_root is not None:
            root = leaf_hash
            for i in range(33, len(control_block), 32):
                root = _tapbranch_hash(root, control_block[i : i + 32])
            if root != merkle_root:
                raise ValueError(
                    f"Control block merkle path mismatch in input {input_index}"
                )
        leaf_signatures = signatures_by_leaf.get(leaf_hash)
        if not leaf_signatures:
            continue
        try:
            node = _parse_taproot_miniscript(script)
        except ValueError:
            # This leaf may not be miniscript, but another one could be.
            continue
        satisfaction, has_sig = _satisfy_miniscript(
            node, leaf_signatures, psbt.tx, input_index
        )
        if satisfaction is None or not has_sig:
            continue
        witness = satisfaction + [script, control_block]
        size = _witness_size(witness)
        if best_size is None or size <= best_size:
            best_witness, best_size = witness, size

    if best_witness is None:
        raise ValueError(
            f"Input {input_index} of the PSBT cannot be satisfied with the "
            "provided Taproot signatures"
        )
    return best_witness


def finalize_psbt_taproot(psbt):
    """Create a valid witness for all inputs in the PSBT.

    This fills PSBT_IN_FINAL_SCRIPTWITNESS of every input and sets the
    witnesses on the PSBT transaction, so it can be serialized with them.
    It fails if a PSBT input does not contain enough material.

    :param psbt: PSBT of the transaction to be finalized.
    :returns: PSBT with finalized inputs.
    """
    assert isinstance(psbt, PSBT)
    _check_unsigned_tx(psbt)

    witnesses = []
    for i, psbt_in in enumerate(psbt.i):
        if PSBT_IN_TAP_KEY_SIG in psbt_in.map:
            sig = psbt_in.map[PSBT_IN_TAP_KEY_SIG]
            _check_taproot_sig(sig)
            stack = [sig]
        else:
            stack = _finalize_taproot_script_path(psbt, i)
        witness = CTxInWitness(CScriptWitness(stack))
        psbt_in.map[PSBT_IN_FINAL_SCRIPTWITNESS] = witness.serialize()
        witnesses.append(witness)

    psbt.tx.wit.vtxinwit = witnesses
    return psbt


class SingleSigner:
    """Assumes a simple 1-primary path 1-recovery path Liana descriptor."""

    def __init__(self, is_taproot):
        self.primary_hd = BIP32.from_seed(os.urandom(32), network="test")
        self.recovery_hd = BIP32.from_seed(os.urandom(32), network="test")
        self.is_taproot = is_taproot

    def sign_psbt(self, psbt, recovery=False):
        """Sign a transaction.

        This will fill the 'partial_sigs' field of all inputs. Uses either the 'primary'
        'recovery' key as specified.

        :param psbt: PSBT of the transaction to be signed.
        :returns: PSBT with a signature in each input for the specified key.
        """
        assert isinstance(recovery, bool)
        if self.is_taproot:
            return sign_psbt_taproot(
                psbt, [self.recovery_hd if recovery else self.primary_hd]
            )
        return sign_psbt_wsh(psbt, [self.recovery_hd if recovery else self.primary_hd])


class MultiSigner:
    """A signer that has multiple keys and may have multiple recovery path."""

    def __init__(self, primary_hds_count, recovery_hds_counts, is_taproot):
        self.prim_hds = [
            BIP32.from_seed(os.urandom(32), network="test")
            for _ in range(primary_hds_count)
        ]
        self.recov_hds = {}
        for timelock, count in recovery_hds_counts.items():
            self.recov_hds[timelock] = [
                BIP32.from_seed(os.urandom(32), network="test") for _ in range(count)
            ]
        self.is_taproot = is_taproot

    def sign_psbt(self, psbt, key_indices):
        """Sign a transaction with the keys at the specified indices.

        The key indices may be specified as a mapping from timelock value to list of
        indices to sign with the keys of a specific recovery path.
        """
        if isinstance(key_indices, dict):
            hds = [
                self.recov_hds[timelock][i]
                for timelock, indices in key_indices.items()
                for i in indices
            ]
        else:
            hds = [self.prim_hds[i] for i in key_indices]
        if self.is_taproot:
            return sign_psbt_taproot(psbt, hds)
        return sign_psbt_wsh(psbt, hds)
