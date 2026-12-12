/*
 * Copyright (c) 2016, Linaro Limited
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 * this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 * this list of conditions and the following disclaimer in the documentation
 * and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/** Additionally: The following Stack Overflow answer: https://stackoverflow.com/a/11765441,
 *  has example code on how to use `clock_gettime`, which I used for the tests/experiments
 *  source code throughout this file.
 */
#include <time.h>
#include <err.h>
#include <stdio.h>
#include <string.h>

#include <Hacl_Ed25519.h>
#include <Lib_RandomBuffer_System.h>

/* OP-TEE TEE client API (built by optee_client) */
#include <tee_client_api.h>

/* For the UUID (found in the TA's h-file(s)) */
#include <sign_verify_tests.h>

#include <common.h>

/**
 * We can use unsigned 32 bit integers for nanoseconds, as per the manpage:
 * https://manpages.debian.org/unstable/manpages-dev/timespec.3type.en.html
 * 
 * `tv_nsec` can be casted into any 32 bit integer.
 */
uint32_t get_elapsed_ns(struct timespec start, struct timespec end)
{
  uint32_t ns_start = SECONDS_TO_NS(start.tv_sec) + start.tv_nsec;
  uint32_t ns_end = SECONDS_TO_NS(end.tv_sec) + end.tv_nsec;
  uint32_t elapsed = ns_end - ns_start;

  return elapsed;
}

void invoke_command(uint32_t commmand_id, TEEC_Session *sess, TEEC_Operation *op, 
                    uint32_t *err_origin)
{
  TEEC_Result result = TEEC_InvokeCommand(sess, commmand_id, op, err_origin);
	if (result != TEEC_SUCCESS)
  {
    errx(1, "TEEC_InvokeCommand failed with code 0x%x origin 0x%x", result, *err_origin);
  }
  return;
}

void sign_test(TEEC_Session *sess, TEEC_Operation *op, uint32_t *err_origin)
{
  op->paramTypes = TEEC_PARAM_TYPES(
    TEEC_MEMREF_TEMP_INPUT,           // message to sign
    TEEC_NONE, TEEC_NONE, TEEC_NONE
  );

  Lib_RandomBuffer_System_randombytes(op->params[1].tmpref.buffer, 
                                      SIGN_VERIFY_TEST_MESSAGE_SIZE);
  op->params[1].tmpref.size = SIGN_VERIFY_TEST_MESSAGE_SIZE;

  struct timespec start_time;
  struct timespec end_time;

  ClearBufMem(&start_time, sizeof(start_time));
  ClearBufMem(&end_time, sizeof(end_time));

  clock_gettime(CLOCK_REALTIME, &start_time);

  TEEC_Result res = TEEC_InvokeCommand(sess, TA_RUN_TEST_SIGN, op, err_origin);
	if (res != TEEC_SUCCESS)
  {
    errx(1, "TEEC_InvokeCommand failed with code 0x%x origin 0x%x", res, *err_origin);
  }

  clock_gettime(CLOCK_REALTIME, &end_time);
  uint32_t elapsed_ns = get_elapsed_ns(start_time, end_time);

  printf("(Signing Test) Nanoseconds Elapsed: %" PRIu32 "\n", elapsed_ns);
  return;
}

void verify_test(TEEC_Session *sess, TEEC_Operation *op, uint32_t *err_origin)
{
  uint8_t private_key[ED25519_PRIVATE_KEY_LENGTH];
  uint8_t public_key[ED25519_PUBLIC_KEY_LENGTH];
  uint8_t signature[ED25519_SIGNATURE_LENGTH];
  uint8_t message[SIGN_VERIFY_TEST_MESSAGE_SIZE];

  ClearBufMem(&private_key, ED25519_PRIVATE_KEY_LENGTH);
  ClearBufMem(&public_key, ED25519_PUBLIC_KEY_LENGTH);
  ClearBufMem(&signature, ED25519_SIGNATURE_LENGTH);
  ClearBufMem(&message, SIGN_VERIFY_TEST_MESSAGE_SIZE);

  Hacl_Ed25519_secret_to_public(public_key, private_key);
  Hacl_Ed25519_sign(signature, private_key, sizeof(message), (uint8_t *) message);

  Lib_RandomBuffer_System_randombytes(&private_key, ED25519_PRIVATE_KEY_LENGTH);

  op->paramTypes = TEEC_PARAM_TYPES(
    TEEC_MEMREF_TEMP_INPUT,   // public key
    TEEC_MEMREF_TEMP_INPUT,   // message
    TEEC_MEMREF_TEMP_INPUT,   // signature
    TEEC_NONE
  );

  op->params[0].tmpref.buffer = (void *) public_key;
  op->params[0].tmpref.size = ED25519_PUBLIC_KEY_LENGTH;

  op->params[1].tmpref.buffer = (void *) message;
  op->params[1].tmpref.size = SIGN_VERIFY_TEST_MESSAGE_SIZE;

  op->params[2].tmpref.buffer = (void *) signature;
  op->params[2].tmpref.size = ED25519_SIGNATURE_LENGTH;

  struct timespec start_time;
  struct timespec end_time;

  ClearBufMem(&start_time, sizeof(start_time));
  ClearBufMem(&end_time, sizeof(end_time));

  clock_gettime(CLOCK_REALTIME, &start_time);

  TEEC_Result res = TEEC_InvokeCommand(sess, TA_RUN_TEST_VERIFY, op, err_origin);
	if (res != TEEC_SUCCESS)
  {
    if (res == TEE_ERROR_SIGNATURE_INVALID) {
      err(1, "ED25519 failed with invalid signature.\n");
    }
    else {
      errx(1, "TEEC_InvokeCommand failed with code 0x%x origin 0x%x", res, *err_origin);
    }
  }

  clock_gettime(CLOCK_REALTIME, &end_time);
  uint32_t elapsed_ns = get_elapsed_ns(start_time, end_time);

  printf("(Verification Test) Nanoseconds Elapsed: %" PRIu32 "\n", elapsed_ns);
  return;
}

int main(void)
{
	TEEC_Result res;
	TEEC_Context ctx;
	TEEC_Session sess;
	TEEC_Operation op;
	TEEC_UUID uuid = TA_SIGN_VERIFY_TESTS_UUID;
	uint32_t err_origin;

	res = TEEC_InitializeContext(NULL, &ctx);
	if (res != TEEC_SUCCESS) {
    errx(1, "TEEC_InitializeContext failed with code 0x%x", res);
  }

	res = TEEC_OpenSession(&ctx, &sess, &uuid, TEEC_LOGIN_PUBLIC, NULL, NULL, &err_origin);
	if (res != TEEC_SUCCESS) {
    errx(1, "TEEC_Opensession failed with code 0x%x origin 0x%x", res, err_origin);
  }

	memset(&op, 0, sizeof(op));
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_NONE, TEEC_NONE, TEEC_NONE, TEEC_NONE);

  // printf("---------- Begin ED25519 Signing Tests ----------\n");
  // invoke_command(TA_RUN_CREATE_PRIVATE_KEY, &sess, &op, &err_origin);
  // for (int i = 0; i < 1000; i++)
  // {
  //   sign_test(&sess, &op, &err_origin);
  // }
  // printf("---------- End ED25519 Signing Tests ----------\n");

  // printf("---------- Begin ED25519 Verifying Tests ----------\n");
  // for (int i = 0; i < 1000; i++)
  // {
  //   verify_test(&sess, &op, &err_origin);
  // }
  // printf("---------- End ED25519 Verifying Tests ----------\n");

  invoke_command(TA_RUN_CREATE_HMAC_KEY, &sess, &op, &err_origin);

	TEEC_CloseSession(&sess);
	TEEC_FinalizeContext(&ctx);
	return 0;
}
