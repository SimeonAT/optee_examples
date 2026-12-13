#pragma once

#include <Hacl_Ed25519.h>
#include <Lib_RandomBuffer_System.h>

#define ED25519_PRIVATE_KEY_LENGTH 32
#define ED25519_PUBLIC_KEY_LENGTH 32
#define ED25519_SIGNATURE_LENGTH 64

#define SHA2_256_HASH_LENGTH 32

#define HMAC_SHA_256_KEY_LENGTH 64

/*
 * Payload size is 96 bytes and 64 bytes for signature. If payload is
 * is input to signature, then we want to sign 96 - 64 = 32 bytes.
*/
#define SIGN_VERIFY_TEST_MESSAGE_SIZE 32

#define NS_TO_US(ns) ns / 1000
#define US_TO_MS(us) us / 1000

#define MS_TO_US(ms) ms * 1000
#define US_TO_NS(us) us * 1000

#define MS_TO_SECONDS(ms) ms / 1000
#define MS_TO_MINUTES(ms) MS_TO_SECONDS(ms) / 60
#define US_TO_MINUTES(us) MS_TO_MINUTES(US_TO_MS(us))
#define US_TO_SECONDS(us) MS_TO_SECONDS(US_TO_MS(us))

#define SECONDS_TO_MS(secs) secs * 1000
#define SECONDS_TO_US(secs) MS_TO_US(SECONDS_TO_MS(secs))
#define SECONDS_TO_NS(secs) US_TO_NS(SECONDS_TO_US(secs))

#define MINUTES_TO_SECONDS(mins) mins * 60
#define SECONDS_TO_MINUTES(secs) secs / 60

#define NS_TO_MS(ns) US_TO_MS(NS_TO_US(ns))

#define NUM_TRIALS 10000

#define KB_TO_BYTES(kb) kb * 1024
#define MB_TO_BYTES(mb) KB_TO_BYTES(mb * 1024)

#define ClearBufMem(buffer, size) memset(buffer, 0, size)

void hexdump(uint8_t *buffer, size_t size, const char* print_string);