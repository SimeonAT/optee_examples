/*
 * Copyright (c) 2016-2017, Linaro Limited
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
#ifndef TA_SIGN_VERIFY_H
#define TA_SIGN_VERIFY_H

/*
 * This UUID is generated with UUID generator at:
 * https://www.uuidgenerator.net/version4
 */
#define TA_SIGN_VERIFY_TESTS_UUID \
	{ 0x26cc4f93, 0x0251, 0x4c18, \
		{ 0xaf, 0x25, 0x46, 0x78, 0x29, 0x18, 0x7d, 0x92} }

/* The function IDs implemented in this TA */
#define TA_RUN_CREATE_PRIVATE_KEY 0
#define TA_RUN_TEST_SIGN 1
#define TA_RUN_TEST_VERIFY 2
#define TA_RUN_CREATE_HMAC_KEY 3
#define TA_RUN_TEST_ATTESTATION 4

void generate(uint8_t *private_key, uint8_t *public_key);

#endif /*TA_SIGN_VERIFY_H*/
