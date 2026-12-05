from constants import S_BOX, RCON


def rot_word(word):

    return word[1:] + word[:1]


def sub_word(word):

    return [S_BOX[b] for b in word]


def xor_words(a, b):

    return [a[i] ^ b[i] for i in range(4)]


def key_expansion(key):

    if len(key) != 16:
        raise ValueError("AES-128 requires exactly 16 key bytes")

    key = list(key)

    # Initial four words
    words = [
        key[i:i+4]
        for i in range(0, 16, 4)
    ]

    # Generate remaining 40 words
    for i in range(4, 44):

        temp = words[i-1].copy()

        if i % 4 == 0:

            temp = rot_word(temp)
            temp = sub_word(temp)

            temp[0] ^= RCON[i // 4]

        new_word = xor_words(words[i-4], temp)

        words.append(new_word)

    # Combine four words into each round key
    round_keys = []

    for i in range(0, 44, 4):

        round_key = []

        for word in words[i:i+4]:
            round_key.extend(word)

        round_keys.append(round_key)

    return round_keys