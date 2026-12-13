#pragma once

#include <inttypes.h>
#include <stddef.h>

#define ClearBufMem(buffer, size) memset(buffer, 0, size)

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

void hexdump(uint8_t *buffer, size_t size, const char* print_string);