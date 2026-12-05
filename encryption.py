from constants import S_BOX
from utils import bytes_to_matrix, add_round_key, print_state


def sub_bytes(state):

    for row in range(4):
        for col in range(4):
            state[row][col] = S_BOX[state[row][col]]

    return state


def shift_rows(state):

    for row in range(1, 4):
        state[row] = state[row][row:] + state[row][:row]

    return state


def xtime(a):

    if a & 0x80:
        return ((a << 1) ^ 0x1B) & 0xFF

    return (a << 1) & 0xFF


def mix_columns(state):

    for col in range(4):

        a = state[0][col]
        b = state[1][col]
        c = state[2][col]
        d = state[3][col]

        t = a ^ b ^ c ^ d

        state[0][col] ^= t ^ xtime(a ^ b)
        state[1][col] ^= t ^ xtime(b ^ c)
        state[2][col] ^= t ^ xtime(c ^ d)
        state[3][col] ^= t ^ xtime(d ^ a)

    return state


def encrypt_block(block, keys, verbose=False):

    if len(block) != 16:
        raise ValueError("AES block must contain exactly 16 bytes")

    if len(keys) != 11 or any(len(key) != 16 for key in keys):
        raise ValueError("AES-128 requires 11 round keys of 16 bytes")

    state = bytes_to_matrix(block)

    if verbose:
        print_state(state, "INITIAL STATE")

    # Initial AddRoundKey
    add_round_key(state, keys[0])

    if verbose:
        print_state(state, "AFTER INITIAL ADD ROUND KEY")

    # Rounds 1-9
    for round_number in range(1, 10):

        sub_bytes(state)

        if verbose:
            print_state(state, f"ROUND {round_number} - SUB BYTES")

        shift_rows(state)

        if verbose:
            print_state(state, f"ROUND {round_number} - SHIFT ROWS")

        mix_columns(state)

        if verbose:
            print_state(state, f"ROUND {round_number} - MIX COLUMNS")

        add_round_key(state, keys[round_number])

        if verbose:
            print_state(state, f"ROUND {round_number} - ADD ROUND KEY")

    # Final round (no MixColumns)
    sub_bytes(state)

    if verbose:
        print_state(state, "ROUND 10 - SUB BYTES")

    shift_rows(state)

    if verbose:
        print_state(state, "ROUND 10 - SHIFT ROWS")

    add_round_key(state, keys[10])

    if verbose:
        print_state(state, "ROUND 10 - ADD ROUND KEY")

    return [
        state[row][col]
        for col in range(4)
        for row in range(4)
    ]


def pad_data(data):

    padding_length = 16 - (len(data) % 16)

    return data + bytes([padding_length] * padding_length)


def unpad_data(data):

    if not data:
        raise ValueError("Invalid padded data")

    padding_length = data[-1]

    if not 1 <= padding_length <= 16:
        raise ValueError("Invalid padding")

    if data[-padding_length:] != bytes([padding_length] * padding_length):
        raise ValueError("Invalid padding")

    return data[:-padding_length]


def ENCRYPT(message, keys, raw=False, verbose=False):

    if raw:
        data = bytes(message)
    else:
        data = message.encode("utf-8")

    data = pad_data(data)

    blocks = [
        data[i:i+16]
        for i in range(0, len(data), 16)
    ]

    encrypted_blocks = []

    for i, block in enumerate(blocks):

        if verbose:
            print(f"\n========== ENCRYPTING BLOCK {i+1} ==========")

        encrypted_blocks.append(
            encrypt_block(block, keys, verbose)
        )

    return encrypted_blocks