/***********************************************************************************
    Filename: utils.cpp
***********************************************************************************/

#include "utils.hpp"
#include "aes.hpp"
// #include<assert.h>


//----------------------------------------------------------------------------
// Functions
//----------------------------------------------------------------------------

//-------------------------------------------------------------------------------------------------------
//  void dumpHex(uint8_t* data, uint8_t len, bool newLine) 
//
//  DESCRIPTION:
//      Print data buffer in HEX 
//
//  ARGUMENTS: 
//      uint8_t* data  - Data to perform the CRC-16 operation on.
//      uint8_t len    - Length to print
//      bool newLine   - Should add new line at the end
//-------------------------------------------------------------------------------------------------------
void dumpHex(uint8_t* data, uint8_t len, bool newLine) {
  static const char hex[] = "0123456789ABCDEF";
  for (uint8_t i = 0; i < len; i++) {
    char buffHex[3] = { hex[data[i] >> 4], hex[data[i] & 0x0F], '\0' };
    Serial.print(buffHex);
  }
  if (newLine) {
    Serial.println();
  }
  else {
    Serial.print(" ");
  }
}

unsigned char *safeButUnsafeVectorPtr(std::vector<unsigned char> &v) {
    if (v.size() == 0) return NULL;
    return &v[0];
}

bool decrypt_TPL_AES_CBC_IV(std::vector<unsigned char> &frame,
                            std::vector<unsigned char>::iterator &pos,
                            std::vector<unsigned char> &key,
                            unsigned char *iv,
                            int *num_encrypted_bytes,
                            int *num_not_encrypted_at_end) {
  size_t remaining = frame.end() - pos;
  uint8_t tpl_num_encr_blocks = 3; //t->tpl_num_encr_blocks
  size_t num_bytes_to_decrypt = tpl_num_encr_blocks
      ? tpl_num_encr_blocks * AES_BLOCKLEN
      : remaining;

  *num_encrypted_bytes = num_bytes_to_decrypt;

  if (key.size() == 0) {
    *num_not_encrypted_at_end = remaining;
    return false;
  }

  if (remaining < num_bytes_to_decrypt) {
    num_bytes_to_decrypt = remaining;
  }

  num_bytes_to_decrypt -= num_bytes_to_decrypt % AES_BLOCKLEN;
  *num_encrypted_bytes = num_bytes_to_decrypt;
  *num_not_encrypted_at_end = remaining - num_bytes_to_decrypt;

  std::vector<unsigned char> buffer(pos, frame.end());
  std::vector<unsigned char> decrypted(buffer.begin(),
                                      buffer.begin() + num_bytes_to_decrypt);

  struct AES_ctx ctx;
  AES_init_ctx_iv(&ctx, &key[0], iv);

  AES_CBC_decrypt_buffer(&ctx, decrypted.data(), num_bytes_to_decrypt);

  // Remove the encrypted bytes.
  frame.erase(pos, frame.end());

  // Insert the decrypted bytes.
  frame.insert(frame.end(), decrypted.begin(), decrypted.end());
  if (num_bytes_to_decrypt < buffer.size()) {
    frame.insert(frame.end(), buffer.begin() + num_bytes_to_decrypt, buffer.end());
  }
  return true;
}