def bytes_to_matrix(data):

    if len(data) != 16:
        raise ValueError("AES block must contain exactly 16 bytes")

    return [
        [data[row + 4 * col] for col in range(4)]
        for row in range(4)
    ]


def matrix_to_bytes(state):

    return bytes(
        state[row][col]
        for col in range(4)
        for row in range(4)
    )


def add_round_key(state, round_key):

    key_state = bytes_to_matrix(round_key)

    for row in range(4):
        for col in range(4):
            state[row][col] ^= key_state[row][col]

    return state


def print_state(state, title):

    print(f"\n{title}")

    for row in state:
        print(" ".join(f"{value:02X}" for value in row))