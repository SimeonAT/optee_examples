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
#include <Lib_RandomBuffer_System.h>

#include <sign_verify_tests.h>
#include <common.h>

#define PRIVATE_KEY_ID "ED25519_PRIVATE_KEY"

static uint8_t PRIVATE_KEY[ED25519_PRIVATE_KEY_LENGTH];
static TEE_ObjectHandle PRIVATE_KEY_OBJ;

/*
 * Called when the instance of the TA is created. This is the first call in
 * the TA.
 */
TEE_Result TA_CreateEntryPoint(void)
{
	return TEE_SUCCESS;
}

/*
 * Called when the instance of the TA is destroyed if the TA has not
 * crashed or panicked. This is the last call in the TA.
 */
void TA_DestroyEntryPoint(void)
{
  return;
}

/*
 * Called when a new session is opened to the TA. *sess_ctx can be updated
 * with a value to be able to identify this session in subsequent calls to the
 * TA. In this function you will normally do the global initialization for the
 * TA.
 */
TEE_Result TA_OpenSessionEntryPoint(uint32_t param_types, TEE_Param __maybe_unused params[4],
		                                void __maybe_unused **sess_ctx)
{
	uint32_t exp_param_types = TEE_PARAM_TYPES(TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE,
						                                 TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE);
	if (param_types != exp_param_types) { return TEE_ERROR_BAD_PARAMETERS; }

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

static TEE_Result create_private_key(uint32_t param_types, TEE_Param params[4])
{
	uint32_t exp_param_types = TEE_PARAM_TYPES(TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE,
                                             TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE);
  if (param_types != exp_param_types) { return TEE_ERROR_BAD_PARAMETERS; }

  (void)&params;

  ClearBufMem(PRIVATE_KEY, ED25519_PRIVATE_KEY_LENGTH);
  ClearBufMem(&PRIVATE_KEY_OBJ, sizeof(TEE_ObjectHandle));

  Lib_RandomBuffer_System_randombytes(PRIVATE_KEY, ED25519_PRIVATE_KEY_LENGTH);

	uint32_t obj_data_flag = TEE_DATA_FLAG_ACCESS_READ | TEE_DATA_FLAG_ACCESS_WRITE |
                           TEE_DATA_FLAG_ACCESS_WRITE_META | TEE_DATA_FLAG_OVERWRITE;

  TEE_Result result = TEE_CreatePersistentObject(
    TEE_STORAGE_PRIVATE, PRIVATE_KEY_ID, sizeof(PRIVATE_KEY_ID),
    obj_data_flag, TEE_HANDLE_NULL, NULL, 0, &PRIVATE_KEY_OBJ
  );
	if (result != TEE_SUCCESS)
  { 
    EMSG("TEE_CreatePersistentObject failed 0x%08x", result);
  }

  result = TEE_WriteObjectData(PRIVATE_KEY_OBJ, (void * ) PRIVATE_KEY, 
                               ED25519_PRIVATE_KEY_LENGTH);
  if (result != TEE_SUCCESS) 
  { 
    EMSG("TEE_WriteObjectData failed 0x%08x", result); 
  }

  TEE_CloseObject(PRIVATE_KEY_OBJ);
  return result;
}

/**
 * Randomly generates a public and private key pair and a message, and signs the message.
 */
static TEE_Result sign_test(uint32_t param_types, TEE_Param params[4])
{
	uint32_t exp_param_types = TEE_PARAM_TYPES(
    TEE_PARAM_TYPE_MEMREF_INPUT,  // message to sign
    TEE_PARAM_TYPE_NONE, 
    TEE_PARAM_TYPE_NONE, 
    TEE_PARAM_TYPE_NONE
  );
  if (param_types != exp_param_types) { return TEE_ERROR_BAD_PARAMETERS; }

  uint32_t object_data_flags = TEE_DATA_FLAG_ACCESS_READ | TEE_DATA_FLAG_SHARE_READ;

  TEE_Result result = TEE_OpenPersistentObject(
    TEE_STORAGE_PRIVATE, PRIVATE_KEY_ID, sizeof(PRIVATE_KEY_ID),
    object_data_flags, &PRIVATE_KEY_OBJ
  );
	if (result != TEE_SUCCESS)
  {
		EMSG("Failed to open persistent object, res=0x%08x", result);
		return result;
	}

  uint8_t signature[ED25519_SIGNATURE_LENGTH];
  uint8_t private_key[ED25519_PRIVATE_KEY_LENGTH];
  uint32_t bytes_read = 0;

  result = TEE_ReadObjectData(PRIVATE_KEY_OBJ, (void *) private_key, 
                              ED25519_PRIVATE_KEY_LENGTH, &bytes_read);

	if (result != TEE_SUCCESS || bytes_read != ED25519_PRIVATE_KEY_LENGTH) 
  {
		EMSG("TEE_ReadObjectData failed 0x%08x, read %" PRIu32 " over %u",
				 result, bytes_read, ED25519_PRIVATE_KEY_LENGTH);
    return result;
	}

  uint8_t *message = (uint8_t *) params[1].memref.buffer;
  uint32_t msg_len = params[1].memref.size;

  Hacl_Ed25519_sign(signature, private_key, msg_len, message);
  TEE_CloseObject(PRIVATE_KEY_OBJ);
  return TEE_SUCCESS;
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

  ClearBufMem(private_key, sizeof(private_key));
  ClearBufMem(public_key, sizeof(public_key));
  ClearBufMem(message, sizeof(message));

  Lib_RandomBuffer_System_randombytes(private_key, sizeof(private_key));
  Lib_RandomBuffer_System_randombytes(message, sizeof(message));

  Hacl_Ed25519_secret_to_public(public_key, private_key);

  Hacl_Ed25519_sign(signature, private_key, sizeof(message), message);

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

  switch (cmd_id)
  {
    case TA_RUN_CREATE_PRIVATE_KEY:
      return create_private_key(param_types, params);
    case TA_RUN_TEST_SIGN:
      return sign_test(param_types, params);
    default:
      return TEE_ERROR_BAD_PARAMETERS; 
  }
}