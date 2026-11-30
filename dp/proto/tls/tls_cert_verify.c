#include <openssl/x509.h>

#include "tls.h"

bool tls_cert_verify_signature(struct tls_cert *cert)
{
    if (!cert || !cert->present || !cert->der || cert->der_len > TLS_HANDSHAKE_MAX) {
        return false;
    }
    const unsigned char *p = cert->der;
    X509 *x509 = d2i_X509(NULL, &p, cert->der_len);
    if (!x509 || p != cert->der + cert->der_len) {
        X509_free(x509);
        return false;
    }
    if (X509_NAME_cmp(X509_get_issuer_name(x509), X509_get_subject_name(x509)) != 0) {
        cert->self_signed_known = true;
        cert->self_signed = false;
    } else {
        EVP_PKEY *key = X509_get0_pubkey(x509);
        int result = key ? X509_verify(x509, key) : -1;
        cert->self_signed_known = result >= 0;
        cert->self_signed = result == 1;
    }
    X509_free(x509);
    return cert->self_signed_known;
}
