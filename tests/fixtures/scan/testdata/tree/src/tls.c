/* Test fixture for aegis scan. */
#include <openssl/evp.h>

void f(void) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    const EVP_MD *md = EVP_sha1();
    const EVP_CIPHER *c = EVP_aes_128_cbc();
}
