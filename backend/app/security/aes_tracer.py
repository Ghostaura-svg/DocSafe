"""Educational AES-128 traces. Vault encryption always uses PyCA AESGCM."""

from typing import Any

# Standard FIPS 197 AES S-Box (256 bytes)
_SBOX: tuple[int, ...] = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

# Round constants Rcon[1..10] for AES-128 (only top byte is non-zero)
_RCON: tuple[int, ...] = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _to_hex_list(data: bytes) -> list[str]:
    return [f"{b:02X}" for b in data]


def _to_matrix_rows(block16: bytes) -> list[list[str]]:
    """Convert 16 bytes (column-major AES state) to 4x4 row-indexed hex strings."""
    return [[f"{block16[row + 4 * col]:02X}" for col in range(4)] for row in range(4)]


def _rot_word(word: list[int]) -> list[int]:
    return [word[1], word[2], word[3], word[0]]


def _sub_word(word: list[int]) -> list[int]:
    return [_SBOX[b] for b in word]


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1) & 0xFF


def _sub_bytes(state: bytearray) -> bytearray:
    return bytearray(_SBOX[b] for b in state)


def _shift_rows(state: bytearray) -> bytearray:
    out = bytearray(16)
    for col in range(4):
        out[0 + 4 * col] = state[0 + 4 * col]
        out[1 + 4 * col] = state[1 + 4 * ((col + 1) % 4)]
        out[2 + 4 * col] = state[2 + 4 * ((col + 2) % 4)]
        out[3 + 4 * col] = state[3 + 4 * ((col + 3) % 4)]
    return out


def _mix_columns(state: bytearray) -> bytearray:
    out = bytearray(16)
    for col in range(4):
        idx = 4 * col
        a0, a1, a2, a3 = state[idx], state[idx + 1], state[idx + 2], state[idx + 3]
        t = a0 ^ a1 ^ a2 ^ a3
        out[idx] = a0 ^ t ^ _xtime(a0 ^ a1)
        out[idx + 1] = a1 ^ t ^ _xtime(a1 ^ a2)
        out[idx + 2] = a2 ^ t ^ _xtime(a2 ^ a3)
        out[idx + 3] = a3 ^ t ^ _xtime(a3 ^ a0)
    return out


def _add_round_key(state: bytearray, round_key: bytes) -> bytearray:
    return bytearray(s ^ k for s, k in zip(state, round_key))


def _expand_key_128(key16: bytes) -> tuple[list[bytes], dict[str, Any]]:
    """Expand a 128-bit (16-byte) key into 11 128-bit round keys (W[0..43]) + trace."""
    if len(key16) != 16:
        raise ValueError("AES-128 requires a 16-byte (128-bit) key.")

    words: list[list[int]] = [list(key16[4 * i : 4 * (i + 1)]) for i in range(4)]
    first_expansion_trace: dict[str, Any] = {}
    following_words_trace: list[dict[str, Any]] = []

    for i in range(4, 44):
        temp = list(words[i - 1])
        if i % 4 == 0:
            before_rot = list(temp)
            rotated = _rot_word(temp)
            subbed = _sub_word(rotated)
            rcon_byte = _RCON[i // 4]
            after_rcon = [subbed[0] ^ rcon_byte, subbed[1], subbed[2], subbed[3]]
            new_word = [words[i - 4][j] ^ after_rcon[j] for j in range(4)]
            if i == 4:
                first_expansion_trace = {
                    "target_word": "W[4]",
                    "prev_word_label": "W[3]",
                    "base_word_label": "W[0]",
                    "prev_word": _to_hex_list(bytes(before_rot)),
                    "after_rot_word": _to_hex_list(bytes(rotated)),
                    "after_sub_word": _to_hex_list(bytes(subbed)),
                    "rcon_word": [f"{rcon_byte:02X}", "00", "00", "00"],
                    "after_rcon_xor": _to_hex_list(bytes(after_rcon)),
                    "base_word": _to_hex_list(bytes(words[0])),
                    "result_word": _to_hex_list(bytes(new_word)),
                }
            temp = after_rcon

        new_word = [words[i - 4][j] ^ temp[j] for j in range(4)]
        words.append(new_word)
        if i in {5, 6, 7}:
            following_words_trace.append(
                {
                    "target_word": f"W[{i}]",
                    "left_label": f"W[{i - 1}]",
                    "right_label": f"W[{i - 4}]",
                    "left_word": _to_hex_list(bytes(words[i - 1])),
                    "right_word": _to_hex_list(bytes(words[i - 4])),
                    "result_word": _to_hex_list(bytes(new_word)),
                }
            )

    round_keys: list[bytes] = []
    for r in range(11):
        rk = bytes(b for w in words[4 * r : 4 * (r + 1)] for b in w)
        round_keys.append(rk)

    key_trace = {
        "key_bits": 128,
        "total_rounds": 10,
        "total_round_keys": 11,
        "master_dek_hex": key16.hex(),
        "initial_words": [_to_hex_list(bytes(w)) for w in words[:4]],
        "first_expansion": first_expansion_trace,
        "following_words": following_words_trace,
        "round_keys": [
            {
                "round": idx,
                "label": f"K{idx}",
                "hex": rk.hex(),
                "matrix": _to_matrix_rows(rk),
            }
            for idx, rk in enumerate(round_keys)
        ],
    }
    return round_keys, key_trace


def _safe_ascii_chars(data: bytes) -> list[str]:
    chars: list[str] = []
    for b in data:
        if 32 <= b <= 126:
            chars.append(chr(b))
        elif b == 10:
            chars.append("\\n")
        elif b == 13:
            chars.append("\\r")
        elif b == 9:
            chars.append("\\t")
        else:
            chars.append("·")
    return chars


def build_aes_128_gcm_trace(
    *,
    plaintext: bytes,
    dek: bytes,
    nonce: bytes,
    actual_ciphertext: bytes,
) -> dict[str, Any]:
    """Build a complete step-by-step AES-128-GCM trace for Block 1 (first <= 16 bytes).

    Verifies that the animated GCM XOR ciphertext matches `actual_ciphertext[:len(block)]`
    byte-for-byte.
    """
    if len(nonce) != 12:
        raise ValueError("AES-GCM requires a 12-byte nonce.")
    if len(dek) != 16:
        raise ValueError("AES-128 requires a 16-byte DEK.")

    first_block_plain = plaintext[:16]
    block_len = len(first_block_plain)
    icb_1 = nonce + b"\x00\x00\x00\x02"  # NIST SP 800-38D Counter Block 1

    round_keys, key_trace = _expand_key_128(dek)

    rounds_trace, keystream_block = _trace_block(icb_1, round_keys)
    animated_cipher_bytes = bytes(a ^ b for a, b in zip(first_block_plain, keystream_block[:block_len]))
    decrypted_check_bytes = bytes(
        a ^ b for a, b in zip(animated_cipher_bytes, keystream_block[:block_len])
    )
    stored_first_bytes = actual_ciphertext[:block_len]
    auth_tag_bytes = actual_ciphertext[-16:]

    if animated_cipher_bytes != stored_first_bytes:
        raise RuntimeError("AES-128-GCM trace output mismatch against stored ciphertext.")

    return {
        "algorithm": "AES-128-GCM",
        "block_size_bits": 128,
        "key_size_bits": 128,
        "total_rounds": 10,
        "total_file_bytes": len(plaintext),
        "visualized_block_bytes": block_len,
        "nonce_hex": nonce.hex(),
        "counter_block_hex": icb_1.hex(),
        "counter_block_matrix": _to_matrix_rows(icb_1),
        "plaintext_block": {
            "byte_length": block_len,
            "ascii_preview": _safe_ascii_chars(first_block_plain),
            "hex_bytes": _to_hex_list(first_block_plain),
            "hex": first_block_plain.hex(),
            "padded_matrix": _to_matrix_rows(first_block_plain.ljust(16, b"\x00")),
        },
        "key_schedule": key_trace,
        "rounds": rounds_trace,
        "skipped_rounds_summary": "Rounds 3 through 9 repeat SubBytes, ShiftRows, MixColumns, and AddRoundKey with K3..K9.",
        "gcm_stream": {
            "keystream_hex": keystream_block.hex(),
            "keystream_bytes": _to_hex_list(keystream_block[:block_len]),
            "keystream_matrix": _to_matrix_rows(keystream_block),
            "ciphertext_hex": animated_cipher_bytes.hex(),
            "ciphertext_bytes": _to_hex_list(animated_cipher_bytes),
            "decrypted_hex": decrypted_check_bytes.hex(),
            "decrypted_ascii": _safe_ascii_chars(decrypted_check_bytes),
            "stored_first_block_hex": stored_first_bytes.hex(),
            "auth_tag_hex": auth_tag_bytes.hex(),
            "verified_exact_match": animated_cipher_bytes == stored_first_bytes,
        },
    }


def _trace_block(block: bytes, round_keys: list[bytes]) -> tuple[list[dict[str, Any]], bytes]:
    state = bytearray(block)
    r0_after = _add_round_key(state, round_keys[0])

    rounds_trace: list[dict[str, Any]] = [
        {
            "round": 0,
            "title": "Round 0 — Initial AddRoundKey",
            "is_final": False,
            "steps": [
                {
                    "operation": "AddRoundKey",
                    "description": "XOR the input block with Round Key K0.",
                    "input_matrix": _to_matrix_rows(bytes(state)),
                    "round_key_label": "K0",
                    "round_key_matrix": _to_matrix_rows(round_keys[0]),
                    "output_matrix": _to_matrix_rows(bytes(r0_after)),
                }
            ],
        }
    ]

    state = r0_after
    for rnd in range(1, 11):
        is_final = rnd == 10
        after_sub = _sub_bytes(state)
        after_shift = _shift_rows(after_sub)
        if not is_final:
            after_mix = _mix_columns(after_shift)
            after_ark = _add_round_key(after_mix, round_keys[rnd])
        else:
            after_mix = None
            after_ark = _add_round_key(after_shift, round_keys[rnd])

        steps = [
            {
                "operation": "SubBytes",
                "description": "Substitute every byte independently using the FIPS 197 non-linear S-Box.",
                "input_matrix": _to_matrix_rows(bytes(state)),
                "output_matrix": _to_matrix_rows(bytes(after_sub)),
            },
            {
                "operation": "ShiftRows",
                "description": "Cyclically shift Row 1 left by 1, Row 2 by 2, and Row 3 by 3 bytes.",
                "input_matrix": _to_matrix_rows(bytes(after_sub)),
                "output_matrix": _to_matrix_rows(bytes(after_shift)),
            },
        ]
        if not is_final and after_mix is not None:
            steps.append(
                {
                    "operation": "MixColumns",
                    "description": "Mix each 4-byte column in GF(2^8) for full block diffusion.",
                    "input_matrix": _to_matrix_rows(bytes(after_shift)),
                    "output_matrix": _to_matrix_rows(bytes(after_mix)),
                }
            )
        steps.append(
            {
                "operation": "AddRoundKey",
                "description": (
                    f"XOR state with Round Key K{rnd}"
                    + (" (Final Round — MixColumns omitted)." if is_final else ".")
                ),
                "input_matrix": _to_matrix_rows(
                    bytes(after_mix if after_mix is not None else after_shift)
                ),
                "round_key_label": f"K{rnd}",
                "round_key_matrix": _to_matrix_rows(round_keys[rnd]),
                "output_matrix": _to_matrix_rows(bytes(after_ark)),
            }
        )
        rounds_trace.append(
            {
                "round": rnd,
                "title": (
                    f"Round {rnd} — Final Round"
                    if is_final
                    else f"Round {rnd}"
                ),
                "is_final": is_final,
                "steps": steps,
            }
        )

        state = after_ark

    return rounds_trace, bytes(state)


def build_block_demo(plaintext: bytes, demo_key: bytes) -> dict[str, Any]:
    """Show one AES block with a separate teaching key."""
    sample = plaintext[:16]
    padded = sample.ljust(16, bytes(1))
    round_keys, schedule = _expand_key_128(demo_key)
    rounds, ciphertext = _trace_block(padded, round_keys)
    return {
        "algorithm": "AES-128",
        "key_schedule": schedule,
        "plaintext_block": {"byte_length": len(sample), "hex_bytes": _to_hex_list(padded)},
        "rounds": rounds,
        "ciphertext_bytes": _to_hex_list(ciphertext),
    }
