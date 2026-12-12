/*
 * Code written by UCI authors, adapted from the official OP-TEE
 * optee_examples (secure_storage and hello_world), https://github.com/linaro-swg/optee_examples
 * and the GlobalPlatform TEE Internal Core API Specification v1.4.
 *
 * Debugging assistance and conceptual guidance (secure storage design,
 * persistent object handling, TEE/CA parameter mismatches) provided by
 * Claude (Anthropic), December 2026. Claude did not author this code.
 */
#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>

#include <Hacl_Ed25519.h>
#include <Hacl_HMAC.h>
#include <Lib_RandomBuffer_System.h>

#include <sign_verify_tests.h>
#include <common.h>

#define PRIVATE_KEY_ID "ED25519_PRIVATE_KEY"
#define HMAC_KEY_ID "HMAC_SHA256_KEY"

static uint8_t PRIVATE_KEY[ED25519_PRIVATE_KEY_LENGTH];
static TEE_ObjectHandle PRIVATE_KEY_OBJ;

static uint8_t HMAC_KEY[HMAC_SHA_256_KEY_LENGTH];
static TEE_ObjectHandle HMAC_KEY_OBJ;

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

static TEE_Result create_hmac_key(uint32_t param_types, TEE_Param params[4])
{
	uint32_t exp_param_types = TEE_PARAM_TYPES(TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE,
                                             TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE);
  if (param_types != exp_param_types) { return TEE_ERROR_BAD_PARAMETERS; }

  (void)&params;

  ClearBufMem(HMAC_KEY, HMAC_SHA_256_KEY_LENGTH);
  ClearBufMem(&HMAC_KEY_OBJ, sizeof(TEE_ObjectHandle));

  Lib_RandomBuffer_System_randombytes(HMAC_KEY, HMAC_SHA_256_KEY_LENGTH);

	uint32_t obj_data_flag = TEE_DATA_FLAG_ACCESS_READ | TEE_DATA_FLAG_ACCESS_WRITE |
                           TEE_DATA_FLAG_ACCESS_WRITE_META | TEE_DATA_FLAG_OVERWRITE;

  TEE_Result result = TEE_CreatePersistentObject(
    TEE_STORAGE_PRIVATE, HMAC_KEY_ID, sizeof(HMAC_KEY_ID),
    obj_data_flag, TEE_HANDLE_NULL, NULL, 0, &HMAC_KEY_OBJ
  );
	if (result != TEE_SUCCESS)
  { 
    EMSG("TEE_CreatePersistentObject failed 0x%08x", result);
  }

  result = TEE_WriteObjectData(HMAC_KEY_OBJ, (void * ) HMAC_KEY, 
                               HMAC_SHA_256_KEY_LENGTH);
  if (result != TEE_SUCCESS) 
  { 
    EMSG("TEE_WriteObjectData failed 0x%08x", result); 
  }

  TEE_CloseObject(HMAC_KEY_OBJ);
  return result;
}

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
    return TEE_ERROR_CORRUPT_OBJECT;
	}

  uint8_t *message = (uint8_t *) params[0].memref.buffer;
  uint32_t msg_len = params[0].memref.size;

  Hacl_Ed25519_sign(signature, private_key, msg_len, message);
  TEE_CloseObject(PRIVATE_KEY_OBJ);
  return result;
}

static TEE_Result verify_test(uint32_t param_types, TEE_Param params[4])
{
	uint32_t exp_param_types = TEE_PARAM_TYPES(
    TEE_PARAM_TYPE_MEMREF_INPUT,   // public key
    TEE_PARAM_TYPE_MEMREF_INPUT,   // message
    TEE_PARAM_TYPE_MEMREF_INPUT,   // signature
    TEE_PARAM_TYPE_NONE
  );
  if (param_types != exp_param_types) { 
    return TEE_ERROR_BAD_PARAMETERS;
  }

  uint8_t *public_key = (uint8_t *) params[0].memref.buffer;

  uint8_t *message = (uint8_t *) params[1].memref.buffer;
  uint32_t msg_len = params[1].memref.size;

  uint8_t *signature = (uint8_t *) params[2].memref.buffer;

  bool valid = Hacl_Ed25519_verify(public_key, msg_len, message, signature);
  if (!valid)
  {
    return TEE_ERROR_SIGNATURE_INVALID;
  }
	return TEE_SUCCESS;
}

/**
 * Compute the HMAC-SHA256 of a message of arbitrary size consisting of random bytes.
 * 
 * Using the same private key is alright, since do you want to take into account how much
 * time it takes to get the key from secure storage.
 */
static TEE_Result attestation_test(uint32_t param_types, TEE_Param params[4])
{
	uint32_t exp_param_types = TEE_PARAM_TYPES(
    TEE_PARAM_TYPE_MEMREF_INPUT,  // message to hash
    TEE_PARAM_TYPE_NONE, 
    TEE_PARAM_TYPE_NONE, 
    TEE_PARAM_TYPE_NONE
  );
  if (param_types != exp_param_types) { return TEE_ERROR_BAD_PARAMETERS; }

  uint32_t object_data_flags = TEE_DATA_FLAG_ACCESS_READ | TEE_DATA_FLAG_SHARE_READ;

  TEE_Result result = TEE_OpenPersistentObject(
    TEE_STORAGE_PRIVATE, HMAC_KEY_ID, sizeof(HMAC_KEY_ID),
    object_data_flags, &HMAC_KEY_OBJ
  );
	if (result != TEE_SUCCESS)
  {
		EMSG("Failed to open persistent object, res=0x%08x", result);
		return result;
	}

  uint8_t hash[SHA2_256_HASH_LENGTH];
  uint8_t hmac_key[HMAC_SHA_256_KEY_LENGTH];
  uint32_t bytes_read = 0;

  result = TEE_ReadObjectData(HMAC_KEY_OBJ, (void *) hmac_key, 
                              HMAC_SHA_256_KEY_LENGTH, &bytes_read);

	if (result != TEE_SUCCESS || bytes_read != HMAC_SHA_256_KEY_LENGTH) 
  {
		EMSG("TEE_ReadObjectData failed 0x%08x, read %" PRIu32 " over %u",
				 result, bytes_read, HMAC_SHA_256_KEY_LENGTH);
    return TEE_ERROR_CORRUPT_OBJECT;
	}

  uint8_t *message = (uint8_t *) params[0].memref.buffer;
  uint32_t msg_len = params[0].memref.size;

  Hacl_HMAC_compute_sha2_256(hash, hmac_key, HMAC_SHA_256_KEY_LENGTH,
                             message, msg_len);
  TEE_CloseObject(HMAC_KEY_OBJ);
  return result;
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
    case TA_RUN_TEST_VERIFY:
      return verify_test(param_types, params);
    case TA_RUN_CREATE_HMAC_KEY:
      return create_hmac_key(param_types, params);
    case TA_RUN_TEST_ATTESTATION:
      return attestation_test(param_types, params);
    default:
      return TEE_ERROR_BAD_PARAMETERS; 
  }
}