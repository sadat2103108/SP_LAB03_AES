from key_expansion import key_expansion
from encryption import encrypt_block, ENCRYPT
from decryption import aes128_decrypt, DECRYPT


# Change this to False if you only want final results
VERBOSE = True


def print_line():
    print("=" * 65)


def main():

    print_line()
    print("                 AES-128 ALGORITHM")
    print_line()

    # Standard AES-128 test vector
    key = bytes.fromhex(
        "000102030405060708090a0b0c0d0e0f"
    )

    plaintext = bytes.fromhex(
        "00112233445566778899aabbccddeeff"
    )

    expected_ciphertext = bytes.fromhex(
        "69c4e0d86a7b0430d8cdb78070b4c55a"
    )

    # ------------------------------------------------
    # 1. KEY EXPANSION
    # ------------------------------------------------

    print("\n[1] KEY EXPANSION")

    print("Original Key:", key.hex())

    round_keys = key_expansion(key)

    for i, round_key in enumerate(round_keys):

        print(f"Round Key {i:2}:", bytes(round_key).hex())

    # ------------------------------------------------
    # 2. ENCRYPTION
    # ------------------------------------------------

    print("\n[2] AES ENCRYPTION")

    print("Plaintext:", plaintext.hex())

    ciphertext = bytes(
        encrypt_block(plaintext, round_keys, VERBOSE)
    )

    print("\nEncrypted Ciphertext:", ciphertext.hex())

    print("Expected Ciphertext :", expected_ciphertext.hex())

    # ------------------------------------------------
    # 3. DECRYPTION
    # ------------------------------------------------

    print("\n[3] AES DECRYPTION")

    decrypted = aes128_decrypt(
        ciphertext,
        key,
        VERBOSE
    )

    print("\nDecrypted Plaintext:", decrypted.hex())

    # ------------------------------------------------
    # 4. VERIFICATION
    # ------------------------------------------------

    print("\n[4] VERIFICATION")

    if ciphertext == expected_ciphertext:
        print("ENCRYPTION: SUCCESSFUL")
    else:
        print("ENCRYPTION: FAILED")

    if decrypted == plaintext:
        print("DECRYPTION: SUCCESSFUL")
    else:
        print("DECRYPTION: FAILED")

    # ------------------------------------------------
    # 5. CUSTOM MESSAGE DEMONSTRATION
    # ------------------------------------------------

    print("\n[5] CUSTOM MESSAGE DEMONSTRATION")

    message = "Hello! This is an AES-128 demonstration."

    print("Original Message:", message)

    encrypted_blocks = ENCRYPT(
        message,
        round_keys
    )

    print(
        "Encrypted Hex:",
        b"".join(bytes(block) for block in encrypted_blocks).hex()
    )

    decrypted_message = DECRYPT(
        encrypted_blocks,
        key
    )

    print("Decrypted Message:", decrypted_message)

    print_line()

    if decrypted_message == message:
        print("CUSTOM MESSAGE TEST: SUCCESSFUL")
    else:
        print("CUSTOM MESSAGE TEST: FAILED")

    print_line()


if __name__ == "__main__":
    main()