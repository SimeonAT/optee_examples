/** 
 * Code written by UCI authors, adapted from the official OP-TEE
 * optee_examples (secure_storage and hello_world), https://github.com/linaro-swg/optee_examples
 * and the GlobalPlatform TEE Internal Core API Specification v1.4.
 *
 * Debugging assistance and conceptual guidance (secure storage design,
 * persistent object handling, TEE/CA parameter mismatches) provided by
 * Claude (Anthropic), December 2026.
 * 
 * Additionally, the following Stack Overflow answer: https://stackoverflow.com/a/11765441,
 * has example code on how to use `clock_gettime`, which I used for the tests/experiments
 * source code throughout this file.
 *
 * Furthermore, I got the idea to use `CLOCK_MONOTONIC_RAW` from Claude AI, as `CLOCK_REALTIME`,
 * which is what I originally use, can be interrupted by the OS.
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
  ClearBufMem(op, sizeof(TEEC_Operation));
  TEEC_Result result = TEEC_InvokeCommand(sess, commmand_id, op, err_origin);
	if (result != TEEC_SUCCESS)
  {
    errx(1, "TEEC_InvokeCommand failed with code 0x%x origin 0x%x", result, *err_origin);
  }
  return;
}

/**
 * Resource Utilized on how to properly print out `size_t` in `printf()`:
 * https://stackoverflow.com/a/2524675
 */
void attestation_test(size_t msg_len, TEEC_Session *sess, 
                      TEEC_Operation *op, uint32_t *err_origin)
{
  ClearBufMem(op, sizeof(TEEC_Operation));
  op->paramTypes = TEEC_PARAM_TYPES(
    TEEC_MEMREF_TEMP_INPUT,           // message to hash
    TEEC_NONE, TEEC_NONE, TEEC_NONE
  );

  uint8_t message[msg_len];
  Lib_RandomBuffer_System_randombytes(message, msg_len);

  op->params[0].tmpref.buffer = (void *) message;
  op->params[0].tmpref.size = msg_len;

  struct timespec start_time;
  struct timespec end_time;

  ClearBufMem(&start_time, sizeof(start_time));
  ClearBufMem(&end_time, sizeof(end_time));

  clock_gettime(CLOCK_MONOTONIC_RAW, &start_time);

  TEEC_Result res = TEEC_InvokeCommand(sess, TA_RUN_TEST_ATTESTATION, op, err_origin);
	if (res != TEEC_SUCCESS)
  {
    errx(1, "TEEC_InvokeCommand failed with code 0x%x origin 0x%x", res, *err_origin);
  }

  clock_gettime(CLOCK_MONOTONIC_RAW, &end_time);
  uint32_t elapsed_ns = get_elapsed_ns(start_time, end_time);

  printf("(Attestation Test, Message: %zu bytes) Nanoseconds Elapsed: %" PRIu32 "\n",
         msg_len, elapsed_ns);
  return;
}

void sign_test(TEEC_Session *sess, TEEC_Operation *op, uint32_t *err_origin)
{
  ClearBufMem(op, sizeof(TEEC_Operation));
  op->paramTypes = TEEC_PARAM_TYPES(
    TEEC_MEMREF_TEMP_INPUT,           // message to sign
    TEEC_NONE, TEEC_NONE, TEEC_NONE
  );

  uint8_t message[SIGN_VERIFY_TEST_MESSAGE_SIZE];
  Lib_RandomBuffer_System_randombytes(message, SIGN_VERIFY_TEST_MESSAGE_SIZE);

  op->params[0].tmpref.buffer = (void *) message;
  op->params[0].tmpref.size = SIGN_VERIFY_TEST_MESSAGE_SIZE;

  struct timespec start_time;
  struct timespec end_time;

  ClearBufMem(&start_time, sizeof(start_time));
  ClearBufMem(&end_time, sizeof(end_time));

  clock_gettime(CLOCK_MONOTONIC_RAW, &start_time);

  TEEC_Result res = TEEC_InvokeCommand(sess, TA_RUN_TEST_SIGN, op, err_origin);
	if (res != TEEC_SUCCESS)
  {
    errx(1, "TEEC_InvokeCommand failed with code 0x%x origin 0x%x", res, *err_origin);
  }

  clock_gettime(CLOCK_MONOTONIC_RAW, &end_time);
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

  Lib_RandomBuffer_System_randombytes(&private_key, ED25519_PRIVATE_KEY_LENGTH);

  Hacl_Ed25519_secret_to_public(public_key, private_key);
  Hacl_Ed25519_sign(signature, private_key, sizeof(message), (uint8_t *) message);

  ClearBufMem(op, sizeof(TEEC_Operation));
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

  clock_gettime(CLOCK_MONOTONIC_RAW, &start_time);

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

  clock_gettime(CLOCK_MONOTONIC_RAW, &end_time);
  uint32_t elapsed_ns = get_elapsed_ns(start_time, end_time);

  printf("(Verification Test) Nanoseconds Elapsed: %" PRIu32 "\n", elapsed_ns);
  return;
}

void run_all_attestation_tests(size_t msg_size, TEEC_Session *sess, 
                               TEEC_Operation *op, uint32_t *err_origin)
{
  printf("---------- Begin HMAC-SHA256 Attestation Tests: %zu bytes ----------\n", msg_size);
  for (int i = 0; i < NUM_TRIALS; i++)
  {
    attestation_test(msg_size, sess, op, err_origin);
  }
  printf("---------- End HMAC-SHA256 Attestation Tests ----------\n"); 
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

  invoke_command(TA_RUN_CREATE_PRIVATE_KEY, &sess, &op, &err_origin);
  invoke_command(TA_RUN_CREATE_HMAC_KEY, &sess, &op, &err_origin);

  // printf("---------- Begin ED25519 Signing Tests ----------\n");
  // for (int i = 0; i < NUM_TRIALS; i++)
  // {
  //   sign_test(&sess, &op, &err_origin);
  // }
  // printf("---------- End ED25519 Signing Tests ----------\n");

  // printf("---------- Begin ED25519 Verifying Tests ----------\n");
  // for (int i = 0; i < NUM_TRIALS; i++)
  // {
  //   verify_test(&sess, &op, &err_origin);
  // }
  // printf("---------- End ED25519 Verifying Tests ----------\n");

  // run_all_attestation_tests(32, &sess, &op, &err_origin);
  // run_all_attestation_tests(64, &sess, &op, &err_origin);
  // run_all_attestation_tests(128, &sess, &op, &err_origin);
  // run_all_attestation_tests(256, &sess, &op, &err_origin);

  // 100 MB
  attestation_test(KB_TO_BYTES(102400), &sess, &op, &err_origin);

	TEEC_CloseSession(&sess);
	TEEC_FinalizeContext(&ctx);
	return 0;
}
