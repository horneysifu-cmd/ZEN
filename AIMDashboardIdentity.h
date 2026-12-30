#ifndef AIM_DASHBOARD_IDENTITY_H
#define AIM_DASHBOARD_IDENTITY_H
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <CommonCrypto/CommonDigest.h>

// The private P-256 key is generated on this installation and never sent to a server.
static inline SecKeyRef AIMDashboardPrivateKey(void) CF_RETURNS_RETAINED {
    static SecKeyRef cached = NULL;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSData *tag = [@"com.aimcore.dashboard.identity.v1" dataUsingEncoding:NSUTF8StringEncoding];
        NSDictionary *query = @{(__bridge id)kSecClass:(__bridge id)kSecClassKey,
                                (__bridge id)kSecAttrApplicationTag:tag,
                                (__bridge id)kSecAttrKeyClass:(__bridge id)kSecAttrKeyClassPrivate,
                                (__bridge id)kSecAttrKeyType:(__bridge id)kSecAttrKeyTypeECSECPrimeRandom,
                                (__bridge id)kSecReturnRef:@YES};
        CFTypeRef found = NULL;
        OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &found);
        if (status == errSecSuccess && found) { cached = (SecKeyRef)found; return; }
        if (status != errSecItemNotFound) return;
        NSDictionary *attrs = @{
            (__bridge id)kSecAttrKeyType:(__bridge id)kSecAttrKeyTypeECSECPrimeRandom,
            (__bridge id)kSecAttrKeySizeInBits:@256,
            (__bridge id)kSecPrivateKeyAttrs:@{
                (__bridge id)kSecAttrIsPermanent:@YES,
                (__bridge id)kSecAttrApplicationTag:tag,
                (__bridge id)kSecAttrAccessible:(__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            }
        };
        cached = SecKeyCreateRandomKey((__bridge CFDictionaryRef)attrs, NULL);
    });
    return cached ? (SecKeyRef)CFRetain(cached) : NULL;
}

static inline NSData *AIMDashboardPublicPoint(void) {
    SecKeyRef key = AIMDashboardPrivateKey();
    if (!key) return nil;
    SecKeyRef pub = SecKeyCopyPublicKey(key);
    CFRelease(key);
    if (!pub) return nil;
    NSData *point = CFBridgingRelease(SecKeyCopyExternalRepresentation(pub, NULL));
    CFRelease(pub);
    return point.length == 65 ? point : nil;
}

static inline NSString *AIMDashboardInstallation(void) {
    NSData *point = AIMDashboardPublicPoint();
    if (!point) return nil;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(point.bytes, (CC_LONG)point.length, digest);
    digest[6]=(digest[6]&0x0f)|0x40;
    digest[8]=(digest[8]&0x3f)|0x80;
    return [[[NSUUID alloc] initWithUUIDBytes:digest].UUIDString lowercaseString];
}

static inline NSString *AIMDashboardSign(NSData *data) {
    if (!data.length) return nil;
    SecKeyRef key = AIMDashboardPrivateKey();
    if (!key) return nil;
    NSData *signature = CFBridgingRelease(SecKeyCreateSignature(key,
        kSecKeyAlgorithmECDSASignatureMessageX962SHA256, (__bridge CFDataRef)data, NULL));
    CFRelease(key);
    return [signature base64EncodedStringWithOptions:0];
}

static inline void AIMDashboardAddLeaseProof(NSMutableURLRequest *req) {
    NSString *installation = AIMDashboardInstallation();
    if (!installation.length) return;
    NSString *timestamp = [NSString stringWithFormat:@"%lld", (long long)NSDate.date.timeIntervalSince1970];
    NSString *nonce = NSUUID.UUID.UUIDString.lowercaseString;
    NSString *message = [@[ @"POST", @"/api/v1/session/lease", installation, timestamp, nonce ] componentsJoinedByString:@"\n"];
    NSString *proof = AIMDashboardSign([message dataUsingEncoding:NSUTF8StringEncoding]);
    if (!proof.length) return;
    [req setValue:installation forHTTPHeaderField:@"x-tola-installation-id"];
    [req setValue:timestamp forHTTPHeaderField:@"x-tola-timestamp"];
    [req setValue:nonce forHTTPHeaderField:@"x-tola-nonce"];
    [req setValue:proof forHTTPHeaderField:@"x-tola-proof"];
}
#endif
