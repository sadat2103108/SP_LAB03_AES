from constants import INV_SBOX
from utils import bytes_to_matrix, matrix_to_bytes, add_round_key, print_state
from key_expansion import key_expansion
from encryption import unpad_data


def inv_sub_bytes(state):

    for row in range(4):
        for col in range(4):
            state[row][col] = INV_SBOX[state[row][col]]

    return state


def inv_shift_rows(state):

    for row in range(1, 4):
        state[row] = state[row][-row:] + state[row][:-row]

    return state


def gf_multiply(a, b):

    result = 0

    for _ in range(8):

        if b & 1:
            result ^= a

        high_bit = a & 0x80

        a = (a << 1) & 0xFF

        if high_bit:
            a ^= 0x1B

        b >>= 1

    return result


def inv_mix_columns(state):

    for col in range(4):

        a0 = state[0][col]
        a1 = state[1][col]
        a2 = state[2][col]
        a3 = state[3][col]

        state[0][col] = (
            gf_multiply(a0, 0x0E)
            ^ gf_multiply(a1, 0x0B)
            ^ gf_multiply(a2, 0x0D)
            ^ gf_multiply(a3, 0x09)
        )

        state[1][col] = (
            gf_multiply(a0, 0x09)
            ^ gf_multiply(a1, 0x0E)
            ^ gf_multiply(a2, 0x0B)
            ^ gf_multiply(a3, 0x0D)
        )

        state[2][col] = (
            gf_multiply(a0, 0x0D)
            ^ gf_multiply(a1, 0x09)
            ^ gf_multiply(a2, 0x0E)
            ^ gf_multiply(a3, 0x0B)
        )

        state[3][col] = (
            gf_multiply(a0, 0x0B)
            ^ gf_multiply(a1, 0x0D)
            ^ gf_multiply(a2, 0x09)
            ^ gf_multiply(a3, 0x0E)
        )

    return state


def aes128_decrypt(ciphertext, key, verbose=False):

    if len(ciphertext) != 16:
        raise ValueError("Ciphertext block must contain exactly 16 bytes")

    if len(key) != 16:
        raise ValueError("AES-128 key must contain exactly 16 bytes")

    round_keys = key_expansion(key)

    state = bytes_to_matrix(ciphertext)

    if verbose:
        print_state(state, "INITIAL CIPHERTEXT STATE")

    # Initial AddRoundKey using Round Key 10
    add_round_key(state, round_keys[10])

    if verbose:
        print_state(state, "AFTER INITIAL ADD ROUND KEY (10)")

    # Rounds 9-1
    for round_number in range(9, 0, -1):

        inv_shift_rows(state)

        if verbose:
            print_state(state, f"ROUND {round_number} - INV SHIFT ROWS")

        inv_sub_bytes(state)

        if verbose:
            print_state(state, f"ROUND {round_number} - INV SUB BYTES")

        add_round_key(state, round_keys[round_number])

        if verbose:
            print_state(state, f"ROUND {round_number} - ADD ROUND KEY")

        inv_mix_columns(state)

        if verbose:
            print_state(state, f"ROUND {round_number} - INV MIX COLUMNS")

    # Final round (no InvMixColumns)
    inv_shift_rows(state)

    if verbose:
        print_state(state, "ROUND 0 - INV SHIFT ROWS")

    inv_sub_bytes(state)

    if verbose:
        print_state(state, "ROUND 0 - INV SUB BYTES")

    add_round_key(state, round_keys[0])

    if verbose:
        print_state(state, "ROUND 0 - ADD ROUND KEY")

    return matrix_to_bytes(state)


def DECRYPT(ciphertext_blocks, key, raw=False, verbose=False):

    decrypted_data = bytearray()

    for i, block in enumerate(ciphertext_blocks):

        if verbose:
            print(f"\n========== DECRYPTING BLOCK {i+1} ==========")

        decrypted_data.extend(
            aes128_decrypt(block, key, verbose)
        )

    plaintext = unpad_data(bytes(decrypted_data))

    if raw:
        return plaintext

    return plaintext.decode("utf-8")