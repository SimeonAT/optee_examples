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
#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>

#include <Hacl_Ed25519.h>
#include <Hacl_HKDF.h>
#include <Lib_RandomBuffer_System.h>

#include <arm_user_sysreg.h>

#include <sign_verify_tests.h>
#include <common.h>

/*
 * Called when the instance of the TA is created. This is the first call in
 * the TA.
 */
TEE_Result TA_CreateEntryPoint(void)
{
	DMSG("Created TA Entry Point.\n");
	return TEE_SUCCESS;
}

/*
 * Called when the instance of the TA is destroyed if the TA has not
 * crashed or panicked. This is the last call in the TA.
 */
void TA_DestroyEntryPoint(void)
{
	DMSG("Destroyed TA Entry Point.\n");
  return;
}

/*
 * Called when a new session is opened to the TA. *sess_ctx can be updated
 * with a value to be able to identify this session in subsequent calls to the
 * TA. In this function you will normally do the global initialization for the
 * TA.
 */
TEE_Result TA_OpenSessionEntryPoint(uint32_t param_types,
		TEE_Param __maybe_unused params[4],
		void __maybe_unused **sess_ctx)
{
	uint32_t exp_param_types = TEE_PARAM_TYPES(TEE_PARAM_TYPE_NONE,
						   TEE_PARAM_TYPE_NONE,
						   TEE_PARAM_TYPE_NONE,
						   TEE_PARAM_TYPE_NONE);

	DMSG("has been called");

	if (param_types != exp_param_types)
		return TEE_ERROR_BAD_PARAMETERS;

	/* Unused parameters */
	(void)&params;
	(void)&sess_ctx;

	return TEE_SUCCESS;
}

/*
 * Called when a session is closed, sess_ctx hold the value that was
 * assigned by TA_OpenSessionEntryPoint().
 */
void TA_CloseSessionEntryPoint(void __maybe_unused *sess_ctx)
{
	(void)&sess_ctx;
  return;
}

/**
 * This function utilizes the API provided by `arm_user_sysreg.h` to get the
 * elapsed time in microseconds. The code for this function is from:
 * https://github.com/OP-TEE/optee_os/issues/3513
 * 
 * The GitHub issue linekd below was an additional helpful resource as well:
 * https://github.com/OP-TEE/optee_os/issues/6034
 */
uint64_t get_time_us()
{
  uint64_t cntpct = read_cntpct();
  uint32_t cntfrq = read_cntfrq();
  return (cntpct * 1000000) / cntfrq;
}

/**
 * Wrapper function for HKDF SHA-256 key generation.
 * 
 * @param[out] 32 byte private key
 * @param[out] 32 byte public key 
 */
void generate(uint8_t *private_key, uint8_t *public_key) 
{
  const char *salt = "This is a test salt!";
  const char *ikm = "This a test input key material!";
  const char *ad = "This is test associated data!";

  uint8_t prk[SHA2_256_HASH_LENGTH];
  ClearBufMem(prk, sizeof(prk));

  Hacl_HKDF_extract_sha2_256(prk, (uint8_t *) salt, sizeof(salt), (uint8_t *) ikm, 
                             sizeof(ikm));
  Hacl_HKDF_expand_sha2_256(private_key, prk, sizeof(prk), (uint8_t *) ad, sizeof(ad),
                            ED25519_PRIVATE_KEY_LENGTH);

  Hacl_Ed25519_secret_to_public(public_key, private_key);
  return;
}

static TEE_Result sign_verify_test(uint32_t param_types, TEE_Param params[4]) 
{
	uint32_t exp_param_types = TEE_PARAM_TYPES(TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE,
                                             TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE);
  if (param_types != exp_param_types) { return TEE_ERROR_BAD_PARAMETERS; }

  (void)&params;
  uint8_t private_key[ED25519_PRIVATE_KEY_LENGTH];
  uint8_t public_key[ED25519_PUBLIC_KEY_LENGTH];
  uint8_t signature[ED25519_SIGNATURE_LENGTH];
  uint8_t message[SIGN_VERIFY_TEST_MESSAGE_SIZE];
  TEE_Time start_time, end_time;

  ClearBufMem(private_key, sizeof(private_key));
  ClearBufMem(public_key, sizeof(public_key));
  ClearBufMem(message, sizeof(message));
  ClearBufMem(&start_time, sizeof(start_time));
  ClearBufMem(&end_time, sizeof(end_time));

  Lib_RandomBuffer_System_randombytes(private_key, sizeof(private_key));
  Lib_RandomBuffer_System_randombytes(message, sizeof(message));

  TEE_GetSystemTime(&start_time);
  Hacl_Ed25519_secret_to_public(public_key, private_key);
  TEE_GetSystemTime(&end_time);

  printf("Start Time is %" PRIu32 " secs and %" PRIu32 " ms.\n",
         start_time.seconds, start_time.millis);
  printf("End Time is %" PRIu32 " secs and %" PRIu32 " ms.\n",
         end_time.seconds, end_time.millis);

  // hexdump(private_key, sizeof(private_key), " --- Private Key ---");
  // hexdump(public_key, sizeof(public_key), "--- Public Key ---");

  Hacl_Ed25519_sign(signature, private_key, sizeof(message), message);
  // hexdump(signature, sizeof(signature), "--- Signature ---");

  bool valid = Hacl_Ed25519_verify(public_key, sizeof(message), 
                                   (uint8_t *) message, signature);
  if (valid) {
    printf("The signature is valid!\n");
  }
  else {
    printf("The signature is NOT valid.\n");
  }

  return TEE_SUCCESS;
}

/*
 * Called when a TA is invoked. sess_ctx hold that value that was
 * assigned by TA_OpenSessionEntryPoint(). The rest of the paramters
 * comes from normal world.
 */
TEE_Result TA_InvokeCommandEntryPoint(void __maybe_unused *sess_ctx,
			uint32_t cmd_id,
			uint32_t param_types, TEE_Param params[4])
{
	(void)&sess_ctx;
  (void)&cmd_id;
	return sign_verify_test(param_types, params);
}