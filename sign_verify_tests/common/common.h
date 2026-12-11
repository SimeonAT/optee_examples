#pragma once

#include <Hacl_Ed25519.h>
#include <Lib_RandomBuffer_System.h>

#define ED25519_PRIVATE_KEY_LENGTH 32
#define ED25519_PUBLIC_KEY_LENGTH 32
#define ED25519_SIGNATURE_LENGTH 64

#define SHA2_256_HASH_LENGTH 256

/*
 * Payload size is 96 bytes and 64 bytes for signature. If payload is
 * is input to signature, then we want to sign 96 - 64 = 32 bytes.
*/
#define SIGN_VERIFY_TEST_MESSAGE_SIZE 32

#define NUM_TRIALS 1000

#define ClearBufMem(buffer, size) memset(buffer, 0, size)

void hexdump(uint8_t *buffer, size_t size, const char* print_string);