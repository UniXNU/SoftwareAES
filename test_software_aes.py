#!/usr/bin/env python3
"""Host ASan+UBSan tests for SoftwareAES: CBC/ECB/CTR, nullable IV, UID1/0xbb8 selectors, local selectors, scrubbing & telemetry."""
from pathlib import Path
import subprocess
import tempfile
import unittest

AES_DIR = Path(__file__).resolve().parent

HARNESS_HEADERS = {
    'IOKit/IOService.h': r'''#pragma once
#include <cstddef>
#include <cstdint>

using IOReturn = int;
using IOOptionBits = unsigned;
using task_t = void *;
using mach_vm_address_t = uintptr_t;

constexpr IOReturn kIOReturnSuccess = 0;
constexpr IOReturn kIOReturnNoMemory = -536870211;
constexpr IOReturn kIOReturnBadArgument = -536870206;
constexpr IOReturn kIOReturnUnsupported = -536870201;
constexpr IOReturn kIOReturnIOError = -536870186;

class OSSymbol;
class OSObject {
public:
  virtual ~OSObject() = default;
  virtual void release() { delete this; }
};

#define OSDeclareDefaultStructors(cls)
#define OSDefineMetaClassAndStructors(cls, super)
#define OSDynamicCast(cls, obj) dynamic_cast<cls *>(obj)

class OSData : public OSObject {
  const uint8_t *ptr_;
  size_t len_;
public:
  OSData(const void *p, size_t n) : ptr_(static_cast<const uint8_t *>(p)), len_(n) {}
  size_t getLength() const { return len_; }
  const void *getBytesNoCopy() const { return ptr_; }
};

class IORegistryPlane {};
extern const IORegistryPlane *gIODTPlane;

class IORegistryEntry : public OSObject {
public:
  static IORegistryEntry *fromPath(const char *path, const IORegistryPlane *plane = nullptr);
  virtual OSObject *getProperty(const char *key) const;
};

class IOWorkLoop;
class alignas(8) IOService : public IORegistryEntry {
public:
  bool started = false;
  bool registered = false;
  bool softwareKeysOnly = false;
private:
  uint8_t pad_[0x88 - sizeof(IORegistryEntry) - 8]{};
public:
  virtual bool start(IOService *) { started = true; return true; }
  virtual IOWorkLoop *getWorkLoop() const { return nullptr; }
  virtual IOReturn callPlatformFunction(const OSSymbol *, bool, void *, void *, void *, void *) { return kIOReturnUnsupported; }
  void setProperty(const char *key, bool val);
  void registerService() { registered = true; }
};
''',
    'IOKit/IOMemoryDescriptor.h': r'''#pragma once
#include <IOKit/IOService.h>
#include <algorithm>
#include <cstring>
#include <vector>

enum IODirection : int { kIODirectionNone = 0, kIODirectionIn = 1, kIODirectionOut = 2, kIODirectionInOut = 3 };

class IOMemoryDescriptor : public OSObject {
protected:
  uint8_t *external_ = nullptr;
  std::vector<uint8_t> owned_;
  size_t length_ = 0;
public:
  static IOMemoryDescriptor *withAddressRange(mach_vm_address_t addr, size_t len, int, task_t) {
    auto *d = new IOMemoryDescriptor();
    d->external_ = reinterpret_cast<uint8_t *>(addr);
    d->length_ = len;
    return d;
  }
  size_t getLength() const { return length_; }
  IOReturn prepare() { return kIOReturnSuccess; }
  void complete() {}
  size_t readBytes(size_t offset, void *dst, size_t count) {
    if (offset > length_) return 0;
    size_t n = std::min(count, length_ - offset);
    const uint8_t *base = external_ ? external_ : owned_.data();
    if (n) std::memcpy(dst, base + offset, n);
    return n;
  }
  size_t writeBytes(size_t offset, const void *src, size_t count) {
    if (offset > length_) return 0;
    size_t n = std::min(count, length_ - offset);
    uint8_t *base = external_ ? external_ : owned_.data();
    if (n) std::memcpy(base + offset, src, n);
    return n;
  }
};
''',
    'IOKit/IOBufferMemoryDescriptor.h': r'''#pragma once
#include <IOKit/IOMemoryDescriptor.h>

class IOBufferMemoryDescriptor : public IOMemoryDescriptor {
public:
  static IOBufferMemoryDescriptor *withCapacity(size_t cap, int) {
    auto *d = new IOBufferMemoryDescriptor();
    d->owned_.assign(cap, 0);
    d->length_ = cap;
    return d;
  }
};
''',
    'IOKit/IOLib.h': r'''#pragma once
#include <cstdlib>
#include <cstdint>

inline void *IOMalloc(size_t n) { return std::malloc(n); }
inline void IOFree(void *p, size_t) { std::free(p); }
inline uint64_t mach_absolute_time() { static uint64_t t = 100; t += 25; return t; }
''',
    'IOKit/IODeviceTreeSupport.h': r'''#pragma once
#include <IOKit/IOService.h>
''',
    'kern/task.h': r'''#pragma once
#include <IOKit/IOService.h>
extern task_t kernel_task;
''',
    'corecrypto/cc.h': r'''#pragma once
#include <cstddef>
extern size_t gCcClearLastLen;
extern size_t gCcClearKeyDataCount;
inline void cc_clear(size_t len, void *dst) {
  gCcClearLastLen = len;
  if (len == 40) ++gCcClearKeyDataCount;
  volatile unsigned char *p = static_cast<volatile unsigned char *>(dst);
  while (len--) *p++ = 0;
}
''',
    'libkern/crypto/crypto_internal.h': r'''#pragma once
struct crypto_functions {
  void *ccaes_cbc_encrypt;
  void *ccaes_cbc_decrypt;
};
extern const crypto_functions *g_crypto_funcs;
''',
    'libkern/crypto/aes.h': r'''#pragma once
#include <cstdint>
struct aes_encrypt_ctx { uint32_t rk[60]; int nr; };
struct aes_decrypt_ctx { uint32_t rk[60]; int nr; };
int aes_encrypt_key(const unsigned char *key, int key_len, aes_encrypt_ctx *ctx);
int aes_decrypt_key(const unsigned char *key, int key_len, aes_decrypt_ctx *ctx);
int aes_encrypt_cbc(const unsigned char *in, const unsigned char *iv, unsigned num_blk,
                    unsigned char *out, const aes_encrypt_ctx *ctx);
int aes_decrypt_cbc(const unsigned char *in, const unsigned char *iv, unsigned num_blk,
                    unsigned char *out, const aes_decrypt_ctx *ctx);
''',
    'libkern/crypto/sha2.h': r'''#pragma once
#include <cstddef>
#include <cstdint>
constexpr size_t SHA256_DIGEST_LENGTH = 32;
struct SHA256_CTX {
  uint32_t state[8];
  uint64_t bitcount;
  uint8_t buffer[64];
};
void SHA256_Init(SHA256_CTX *ctx);
void SHA256_Update(SHA256_CTX *ctx, const void *data, size_t len);
void SHA256_Final(unsigned char digest[SHA256_DIGEST_LENGTH], SHA256_CTX *ctx);
''',
}

COMMON_GLUE = r'''
#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonDigest.h>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <memory>
#include <vector>

#include "NativeAES.cpp"

size_t gCcClearLastLen = 0;
size_t gCcClearKeyDataCount = 0;
static_assert(sizeof(IOAESKeyData) == 40, "IOAESKeyData size matches cc_clear probe");

static int dummy_cbc_fn = 1;
static const crypto_functions kCryptoFuncs = { &dummy_cbc_fn, &dummy_cbc_fn };
const crypto_functions *g_crypto_funcs = &kCryptoFuncs;
const IORegistryPlane *gIODTPlane = reinterpret_cast<const IORegistryPlane *>(1);
static int dummy_kernel_task = 1;
task_t kernel_task = &dummy_kernel_task;

static std::vector<uint8_t> gChipIdBytes;
static std::vector<uint8_t> gFairPlayLocalFlag;
static bool gChosenPresent = true;
static std::vector<std::unique_ptr<OSData>> gOwnedProps;

IORegistryEntry *IORegistryEntry::fromPath(const char *path, const IORegistryPlane *) {
  if (!gChosenPresent || std::strcmp(path, "/chosen") != 0) return nullptr;
  return new IORegistryEntry();
}

OSObject *IORegistryEntry::getProperty(const char *key) const {
  if (std::strcmp(key, "unique-chip-id") == 0 && !gChipIdBytes.empty()) {
    gOwnedProps.emplace_back(new OSData(gChipIdBytes.data(), gChipIdBytes.size()));
    return gOwnedProps.back().get();
  }
  if (std::strcmp(key, "fairplay-local-selectors") == 0 && !gFairPlayLocalFlag.empty()) {
    gOwnedProps.emplace_back(new OSData(gFairPlayLocalFlag.data(), gFairPlayLocalFlag.size()));
    return gOwnedProps.back().get();
  }
  return nullptr;
}

void IOService::setProperty(const char *key, bool val) {
  if (std::strcmp(key, "NativeAESSoftwareKeysOnly") == 0) softwareKeysOnly = val;
}

const char *IOCryptoAccelerator::getAlgorithmName() { return "AES"; }
bool IOAESAccelerator::start(IOService *p) { return IOService::start(p); }
IOWorkLoop *IOAESAccelerator::getWorkLoop() const { return nullptr; }
IOReturn IOAESAccelerator::callPlatformFunction(const OSSymbol *, bool, void *, void *, void *, void *) { return kIOReturnUnsupported; }
const char *IOAESAccelerator::getAlgorithmName() { return "AES"; }
IOReturn IOAESAccelerator::performAES(void *, void *, task_t, unsigned long long, IOAESIV *, IOAESOperation, IOAESKeyData *, IOAESCompletion, void *) { return kIOReturnUnsupported; }
IOReturn IOAESAccelerator::performAES(IOMemoryDescriptor *, IOMemoryDescriptor *, unsigned long long, IOAESIV *, IOAESOperation, IOAESKeyData *, unsigned long long, unsigned long long, IOAESCompletion, void *) { return kIOReturnUnsupported; }
bool IOAESAccelerator::isKeySupported(unsigned) { return false; }
unsigned IOAESAccelerator::getSupportedOptions() { return 0; }
IOReturn IOAESAccelerator::performAESQuantum(IOAESAcceleratorCommand *) { return kIOReturnUnsupported; }
void IOAESAccelerator::completeAESQuantum(IOAESAcceleratorCommand *) {}
IOReturn IOAESAccelerator::performImmediateAES(IOAESAcceleratorCommand *) { return kIOReturnUnsupported; }
void IOAESAccelerator::disableHardwareKey(unsigned) {}
void IOAESAccelerator::createSpecialKeys() {}
IOReturn IOAESAccelerator::_queueLocked(IOAESAcceleratorCommand *) { return kIOReturnUnsupported; }
void IOAESAccelerator::_startCommand() {}
void IOAESAccelerator::_completeAES(IOAESAcceleratorCommand *) {}

int aes_encrypt_key(const unsigned char *key, int key_len, aes_encrypt_ctx *ctx) {
  if (key_len != 16 && key_len != 24 && key_len != 32) return -1;
  std::memset(ctx, 0, sizeof(*ctx));
  std::memcpy(ctx->rk, key, static_cast<size_t>(key_len));
  ctx->nr = key_len;
  return 0;
}
int aes_decrypt_key(const unsigned char *key, int key_len, aes_decrypt_ctx *ctx) {
  if (key_len != 16 && key_len != 24 && key_len != 32) return -1;
  std::memset(ctx, 0, sizeof(*ctx));
  std::memcpy(ctx->rk, key, static_cast<size_t>(key_len));
  ctx->nr = key_len;
  return 0;
}
int aes_encrypt_cbc(const unsigned char *in, const unsigned char *iv, unsigned num_blk,
                    unsigned char *out, const aes_encrypt_ctx *ctx) {
  size_t moved = 0;
  CCCryptorStatus st = CCCrypt(kCCEncrypt, kCCAlgorithmAES, 0, ctx->rk, static_cast<size_t>(ctx->nr),
                               iv, in, static_cast<size_t>(num_blk) * 16, out, static_cast<size_t>(num_blk) * 16, &moved);
  return st == kCCSuccess && moved == static_cast<size_t>(num_blk) * 16 ? 0 : -1;
}
int aes_decrypt_cbc(const unsigned char *in, const unsigned char *iv, unsigned num_blk,
                    unsigned char *out, const aes_decrypt_ctx *ctx) {
  size_t moved = 0;
  CCCryptorStatus st = CCCrypt(kCCDecrypt, kCCAlgorithmAES, 0, ctx->rk, static_cast<size_t>(ctx->nr),
                               iv, in, static_cast<size_t>(num_blk) * 16, out, static_cast<size_t>(num_blk) * 16, &moved);
  return st == kCCSuccess && moved == static_cast<size_t>(num_blk) * 16 ? 0 : -1;
}

static_assert(sizeof(CC_SHA256_CTX) <= 128, "CC_SHA256 fits");
void SHA256_Init(SHA256_CTX *ctx) { CC_SHA256_Init(reinterpret_cast<CC_SHA256_CTX *>(ctx)); }
void SHA256_Update(SHA256_CTX *ctx, const void *data, size_t len) {
  CC_SHA256_Update(reinterpret_cast<CC_SHA256_CTX *>(ctx), data, static_cast<CC_LONG>(len));
}
void SHA256_Final(unsigned char digest[SHA256_DIGEST_LENGTH], SHA256_CTX *ctx) {
  CC_SHA256_Final(digest, reinterpret_cast<CC_SHA256_CTX *>(ctx));
}

[[maybe_unused]] static void setChipU64(uint64_t v) {
  gChosenPresent = true;
  gChipIdBytes.resize(8);
  std::memcpy(gChipIdBytes.data(), &v, 8);
}
'''

HARNESS_STANDALONE = COMMON_GLUE + r'''
int main() {
  auto *provider = new NativeAES();
  IOService dummyProvider;
  assert(provider->start(&dummyProvider));
  assert(native_aes_kat_status == 1);
  assert(native_aes_registered == 1);
  assert(provider->getSupportedOptions() == 5U);
  assert(native_aes_last_unsupported_selector == 0);
  assert(native_aes_unsupported_key == 0);
  assert(native_aes_last_unsupported_bits == 0);
  assert(native_aes_key_queries == 0);
  assert(native_aes_refused_queries == 0);
  assert(native_aes_last_refused_query == 0);
  assert(native_aes_bad_requests == 0);
  assert(native_aes_local_hw_key_uses == 0);

  // NIST SP800-38A F.1.1 AES-128-ECB & nullable IV
  const unsigned char ecbPlain[64] = {
    0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a,
    0xae,0x2d,0x8a,0x57,0x1e,0x03,0xac,0x9c,0x9e,0xb7,0x6f,0xac,0x45,0xaf,0x8e,0x51,
    0x30,0xc8,0x1c,0x46,0xa3,0x5c,0xe4,0x11,0xe5,0xfb,0xc1,0x19,0x1a,0x0a,0x52,0xef,
    0xf6,0x9f,0x24,0x45,0xdf,0x4f,0x9b,0x17,0xad,0x2b,0x41,0x7b,0xe6,0x6c,0x37,0x10};
  const unsigned char ecbExpected[64] = {
    0x3a,0xd7,0x7b,0xb4,0x0d,0x7a,0x36,0x60,0xa8,0x9e,0xca,0xf3,0x24,0x66,0xef,0x97,
    0xf5,0xd3,0xd5,0x85,0x03,0xb9,0x69,0x9d,0xe7,0x85,0x89,0x5a,0x96,0xfd,0xba,0xaf,
    0x43,0xb1,0xcd,0x7f,0x59,0x8e,0xce,0x23,0x88,0x1b,0x00,0xe3,0xed,0x03,0x06,0x88,
    0x7b,0x0c,0x78,0x5e,0x27,0xe8,0xad,0x3f,0x82,0x23,0x20,0x71,0x04,0x72,0x5d,0xd4};
  IOAESKeyData rawKey = {128, {0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,
                               0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c}, 0};
  unsigned char outBuf[64], backBuf[64];
  assert(provider->performAES(const_cast<unsigned char *>(ecbPlain), outBuf, kernel_task, 64,
                              nullptr, static_cast<IOAESOperation>(2U), &rawKey, nullptr, nullptr) == kIOReturnSuccess);
  assert(std::memcmp(outBuf, ecbExpected, 64) == 0);
  assert(provider->performAES(outBuf, backBuf, kernel_task, 64,
                              nullptr, static_cast<IOAESOperation>(3U), &rawKey, nullptr, nullptr) == kIOReturnSuccess);
  assert(std::memcmp(backBuf, ecbPlain, 64) == 0);

  // CBC with nullable IV must match all-zero IV
  IOAESIV zeroIv = {};
  unsigned char cbcNullOut[64], cbcZeroOut[64];
  assert(provider->performAES(const_cast<unsigned char *>(ecbPlain), cbcNullOut, kernel_task, 64,
                              nullptr, IOAESEncrypt, &rawKey, nullptr, nullptr) == kIOReturnSuccess);
  assert(provider->performAES(const_cast<unsigned char *>(ecbPlain), cbcZeroOut, kernel_task, 64,
                              &zeroIv, IOAESEncrypt, &rawKey, nullptr, nullptr) == kIOReturnSuccess);
  assert(std::memcmp(cbcNullOut, cbcZeroOut, 64) == 0);

  // NIST SP800-38A F.5.1 AES-128-CTR + chunk boundary counter continuity
  const unsigned char ctrExpected[64] = {
    0x87,0x4d,0x61,0x91,0xb6,0x20,0xe3,0x26,0x1b,0xef,0x68,0x64,0x99,0x0d,0xb6,0xce,
    0x98,0x06,0xf6,0x6b,0x79,0x70,0xfd,0xff,0x86,0x17,0x18,0x7b,0xb9,0xff,0xfd,0xff,
    0x5a,0xe4,0xdf,0x3e,0xdb,0xd5,0xd3,0x5e,0x5b,0x4f,0x09,0x02,0x0d,0xb0,0x3e,0xab,
    0x1e,0x03,0x1d,0xda,0x2f,0xbe,0x03,0xd1,0x79,0x21,0x70,0xa0,0xf3,0x00,0x9c,0xee};
  IOAESIV ctrIv = {{0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9,0xfa,0xfb,0xfc,0xfd,0xfe,0xff}};
  IOAESIV ctrIv2 = ctrIv;
  assert(provider->performAES(const_cast<unsigned char *>(ecbPlain), outBuf, kernel_task, 64,
                              &ctrIv, static_cast<IOAESOperation>(4U), &rawKey, nullptr, nullptr) == kIOReturnSuccess);
  assert(std::memcmp(outBuf, ctrExpected, 64) == 0);
  // Counter incremented 4 times: ...fe ff -> ...ff 03
  assert(ctrIv.bytes[14] == 0xff && ctrIv.bytes[15] == 0x03);
  assert(provider->performAES(outBuf, backBuf, kernel_task, 64,
                              &ctrIv2, static_cast<IOAESOperation>(5U), &rawKey, nullptr, nullptr) == kIOReturnSuccess);
  assert(std::memcmp(backBuf, ecbPlain, 64) == 0);

  // CTR across >4096-byte boundary with carry across byte 15
  std::vector<uint8_t> bigPlain(4160), bigCipher(4160), bigRound(4160);
  for (size_t i = 0; i < bigPlain.size(); ++i) bigPlain[i] = static_cast<uint8_t>(i * 13 + 7);
  IOAESIV bigIv = {{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0xf0}};
  IOAESIV bigIv2 = bigIv;
  assert(provider->performAES(bigPlain.data(), bigCipher.data(), kernel_task, bigPlain.size(),
                              &bigIv, static_cast<IOAESOperation>(4U), &rawKey, nullptr, nullptr) == kIOReturnSuccess);
  assert(bigIv.bytes[14] == 0x01 && bigIv.bytes[15] == 0xf4); // 0x00f0 + 260 (0x104) = 0x01f4
  assert(provider->performAES(bigCipher.data(), bigRound.data(), kernel_task, bigPlain.size(),
                              &bigIv2, static_cast<IOAESOperation>(5U), &rawKey, nullptr, nullptr) == kIOReturnSuccess);
  assert(bigRound == bigPlain);

  // Unsupported op > 5
  const uint32_t unsupBefore = native_aes_unsupported_key;
  assert(provider->performAES(const_cast<unsigned char *>(ecbPlain), outBuf, kernel_task, 64,
                              nullptr, static_cast<IOAESOperation>(6U), &rawKey, nullptr, nullptr) == kIOReturnUnsupported);
  assert(native_aes_unsupported_key == unsupBefore + 1);

  // Per-device UID1 selectors (0x899/0x89b/0x89c/0x89d/0x8a0/0x8a3/0x8a4) and FairPlay 0xbb8 (3000)
  // + domain separation + key scrubbing + refusal telemetry
  const uint64_t kChip = 0x1122334455667788ULL;
  setChipU64(kChip);
  const uint32_t kDefaultSelectors[] = {0x899, 0x89b, 0x89c, 0x89d, 0x8a0, 0x8a3, 0x8a4, 0xbb8};
  for (uint32_t sel : kDefaultSelectors) {
    assert(provider->isKeySupported(sel));
  }
  assert(!provider->isKeySupported(0x8a1));
  assert(!provider->isKeySupported(1000));
  assert(!provider->isKeySupported(1001));
  assert(!provider->isKeySupported(2000));
  assert(!provider->isKeySupported(2001));
  assert(native_aes_last_refused_query == 2001);

  for (unsigned bits : {128u, 256u}) {
    IOAESKeyData k89c = {bits, {}, 0x89c};
    size_t clears = gCcClearKeyDataCount;
    assert(provider->performAES(const_cast<unsigned char *>(ecbPlain), outBuf, kernel_task, 64,
                                nullptr, static_cast<IOAESOperation>(4U), &k89c, nullptr, nullptr) == kIOReturnSuccess);
    assert(gCcClearKeyDataCount > clears);
    assert(provider->performAES(outBuf, backBuf, kernel_task, 64,
                                nullptr, static_cast<IOAESOperation>(5U), &k89c, nullptr, nullptr) == kIOReturnSuccess);
    assert(std::memcmp(backBuf, ecbPlain, 64) == 0);
  }
  assert(native_aes_fairplay_89c_uses == 4);

  // FairPlay 0xbb8 (3000): 128-bit and 256-bit CBC/ECB/CTR round-trip + domain separation from 0x899
  unsigned char ct899[64], ctBb8_128[64], ctBb8_256[64], ct89d[64];
  IOAESKeyData k899 = {128, {}, 0x899};
  assert(provider->performAES(const_cast<unsigned char *>(ecbPlain), ct899, kernel_task, 64,
                              nullptr, IOAESEncrypt, &k899, nullptr, nullptr) == kIOReturnSuccess);
  const uint32_t fpUsesBeforeBb8 = native_aes_fairplay_key_uses;
  for (unsigned bits : {128u, 256u}) {
    IOAESKeyData kBb8 = {bits, {}, 0xbb8};
    unsigned char *dst = (bits == 128u) ? ctBb8_128 : ctBb8_256;
    size_t clears = gCcClearKeyDataCount;
    assert(provider->performAES(const_cast<unsigned char *>(ecbPlain), dst, kernel_task, 64,
                                nullptr, IOAESEncrypt, &kBb8, nullptr, nullptr) == kIOReturnSuccess);
    assert(gCcClearKeyDataCount > clears);
    assert(provider->performAES(dst, backBuf, kernel_task, 64,
                                nullptr, IOAESDecrypt, &kBb8, nullptr, nullptr) == kIOReturnSuccess);
    assert(std::memcmp(backBuf, ecbPlain, 64) == 0);
    // Also exercise ECB decrypt/encrypt (ops 2/3) used by FairPlayCryptoUtilities
    assert(provider->performAES(const_cast<unsigned char *>(ecbPlain), outBuf, kernel_task, 64,
                                nullptr, static_cast<IOAESOperation>(2U), &kBb8, nullptr, nullptr) == kIOReturnSuccess);
    assert(provider->performAES(outBuf, backBuf, kernel_task, 64,
                                nullptr, static_cast<IOAESOperation>(3U), &kBb8, nullptr, nullptr) == kIOReturnSuccess);
    assert(std::memcmp(backBuf, ecbPlain, 64) == 0);
  }
  assert(native_aes_fairplay_key_uses == fpUsesBeforeBb8 + 8);
  assert(std::memcmp(ctBb8_128, ct899, 64) != 0);
  assert(std::memcmp(ctBb8_128, ctBb8_256, 64) != 0);
  // 192-bit 0xbb8 is rejected while local hardware selectors remain disabled
  IOAESKeyData kBb8BadBits = {192, {}, 0xbb8};
  assert(provider->performAES(const_cast<unsigned char *>(ecbPlain), outBuf, kernel_task, 64,
                              nullptr, IOAESEncrypt, &kBb8BadBits, nullptr, nullptr) == kIOReturnUnsupported);
  assert(native_aes_last_unsupported_selector == 0xbb8);
  assert(native_aes_last_unsupported_bits == 192);

  // Per-device UID1 selectors 0x89b / 0x89d / 0x8a0 / 0x8a3: 128-bit round-trip, 256-bit refused, domain-separated
  for (uint32_t sel : {0x89bu, 0x89du, 0x8a0u, 0x8a3u}) {
    IOAESKeyData k128 = {128, {}, sel};
    unsigned char *dst = (sel == 0x89du) ? ct89d : outBuf;
    assert(provider->performAES(const_cast<unsigned char *>(ecbPlain), dst, kernel_task, 64,
                                nullptr, IOAESEncrypt, &k128, nullptr, nullptr) == kIOReturnSuccess);
    assert(provider->performAES(dst, backBuf, kernel_task, 64,
                                nullptr, IOAESDecrypt, &k128, nullptr, nullptr) == kIOReturnSuccess);
    assert(std::memcmp(backBuf, ecbPlain, 64) == 0);
    IOAESKeyData k256 = {256, {}, sel};
    assert(provider->performAES(const_cast<unsigned char *>(ecbPlain), outBuf, kernel_task, 64,
                                nullptr, IOAESEncrypt, &k256, nullptr, nullptr) == kIOReturnUnsupported);
  }
  assert(std::memcmp(ct89d, ct899, 64) != 0);
  assert(std::memcmp(ct89d, ctBb8_128, 64) != 0);

  // Shared GID1 selector 0x8a1 and raw hardware keys stay refused by default
  for (uint32_t refusedSel : {0x8a1u, 1000u, 1001u, 2000u, 2001u}) {
    IOAESKeyData kRef = {128, {}, refusedSel};
    assert(provider->performAES(const_cast<unsigned char *>(ecbPlain), outBuf, kernel_task, 64,
                                nullptr, IOAESEncrypt, &kRef, nullptr, nullptr) == kIOReturnUnsupported);
  }

  // /chosen/fairplay-local-selectors enables broad local hardware selector range while preserving refusal outside range
  gFairPlayLocalFlag = {1};
  assert(provider->isKeySupported(2000));
  assert(provider->isKeySupported(0x8a1));
  assert(provider->isKeySupported(0x80000000U | 2000U));
  assert(!provider->isKeySupported(5000));
  assert(native_aes_last_refused_query == 5000);

  IOAESKeyData localKey = {192, {}, 0x80000000U | 2000U};
  assert(provider->performAES(const_cast<unsigned char *>(ecbPlain), outBuf, kernel_task, 64,
                              nullptr, IOAESEncrypt, &localKey, nullptr, nullptr) == kIOReturnSuccess);
  assert(provider->performAES(outBuf, backBuf, kernel_task, 64,
                              nullptr, IOAESDecrypt, &localKey, nullptr, nullptr) == kIOReturnSuccess);
  assert(std::memcmp(backBuf, ecbPlain, 64) == 0);
  assert(native_aes_local_hw_key_uses == 2);

  IOAESKeyData badLocal = {128, {}, 5000};
  assert(provider->performAES(const_cast<unsigned char *>(ecbPlain), outBuf, kernel_task, 64,
                              nullptr, IOAESEncrypt, &badLocal, nullptr, nullptr) == kIOReturnUnsupported);
  assert(native_aes_last_unsupported_selector == 5000);
  assert(native_aes_last_unsupported_bits == 128);

  provider->release();
  std::puts("PASS: SoftwareAES standalone CBC/ECB/CTR, nullable IV, selectors, scrubbing & telemetry");
  return 0;
}
'''

HARNESS_AKS_STUB = r'''
#include <cstddef>
#include <cstdint>
#include <cstring>

extern "C" {
bool gAksEnabled = true;
uint8_t gAksId[32] = {
  0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0x10,0x32,0x54,0x76,0x98,0xba,0xdc,0xfe,
  0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0x00,
};
int gLocalHookMode = 1;

bool native_aks_state_enabled(void) { return gAksEnabled; }
size_t native_aks_device_id(uint8_t *out, size_t capacity) {
  if (!gAksEnabled || capacity < 32) return 0;
  std::memcpy(out, gAksId, 32);
  return 32;
}
int native_aes_local_hardware_selectors(void) { return gLocalHookMode; }
}
'''

HARNESS_AKS_LINKED = COMMON_GLUE + r'''
extern "C" {
extern bool gAksEnabled;
extern uint8_t gAksId[32];
extern int gLocalHookMode;
}

int main() {
  // No /chosen/unique-chip-id, only AKS device ID
  gChosenPresent = false;
  auto *provider = new NativeAES();
  IOService dummyProvider;
  assert(provider->start(&dummyProvider));
  assert(native_aes_kat_status == 1);
  assert(native_aes_registered == 1);

  assert(provider->isKeySupported(0x899));
  assert(provider->isKeySupported(0x89b));
  assert(provider->isKeySupported(0x89c));
  assert(provider->isKeySupported(0x89d));
  assert(provider->isKeySupported(0x8a0));
  assert(provider->isKeySupported(0x8a3));
  assert(provider->isKeySupported(0x8a4));
  assert(provider->isKeySupported(0xbb8));
  assert(provider->isKeySupported(2000));
  assert(provider->isKeySupported(3101));
  assert(!provider->isKeySupported(9999));

  const unsigned char plain[32] = {
    0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,
    0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f};
  unsigned char c1[32], c2[32], back[32];
  IOAESKeyData k2000 = {256, {}, 2000};
  assert(provider->performAES(const_cast<unsigned char *>(plain), c1, kernel_task, 32,
                              nullptr, static_cast<IOAESOperation>(2U), &k2000, nullptr, nullptr) == kIOReturnSuccess);
  assert(provider->performAES(c1, back, kernel_task, 32,
                              nullptr, static_cast<IOAESOperation>(3U), &k2000, nullptr, nullptr) == kIOReturnSuccess);
  assert(std::memcmp(back, plain, 32) == 0);

  // Verify exact xigua domain-separated key formula for local selector 2000
  unsigned char expectedKey[32];
  {
    const char domain[] = "unixnu-xigua-local-aes-v1";
    const uint8_t selLe[4] = {0xd0, 0x07, 0x00, 0x00};
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    CC_SHA256_Update(&ctx, domain, sizeof(domain) - 1);
    CC_SHA256_Update(&ctx, gAksId, 32);
    CC_SHA256_Update(&ctx, selLe, 4);
    CC_SHA256_Final(expectedKey, &ctx);
  }
  unsigned char refOut[32];
  size_t moved = 0;
  for (size_t off = 0; off < 32; off += 16) {
    assert(CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionECBMode, expectedKey, 32, nullptr,
                   plain + off, 16, refOut + off, 16, &moved) == kCCSuccess);
  }
  assert(std::memcmp(c1, refOut, 32) == 0);

  // When AKS is disabled and chip-id absent, keys must be refused
  gAksEnabled = false;
  assert(!provider->isKeySupported(0x89c));
  assert(!provider->isKeySupported(0x89d));
  assert(!provider->isKeySupported(0xbb8));
  assert(!provider->isKeySupported(2000));
  IOAESKeyData kBb8NoId = {128, {}, 0xbb8};
  assert(provider->performAES(const_cast<unsigned char *>(plain), c2, kernel_task, 32,
                              nullptr, IOAESEncrypt, &kBb8NoId, nullptr, nullptr) == kIOReturnUnsupported);
  assert(provider->performAES(const_cast<unsigned char *>(plain), c2, kernel_task, 32,
                              nullptr, IOAESEncrypt, &k2000, nullptr, nullptr) == kIOReturnUnsupported);

  provider->release();
  std::puts("PASS: SoftwareAES AKS device ID fallback and local hardware selector hook");
  return 0;
}
'''


class SoftwareAesTests(unittest.TestCase):
    def _run_harness(self, source: str, expected_marker: str, extra_tu: str = ''):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            for rel, content in HARNESS_HEADERS.items():
                target = tmp_path / 'include' / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content)
            harness_cpp = tmp_path / 'harness.cpp'
            harness_cpp.write_text(source)
            sources = [str(harness_cpp)]
            if extra_tu:
                extra_cpp = tmp_path / 'extra.cpp'
                extra_cpp.write_text(extra_tu)
                sources.append(str(extra_cpp))
            exe = tmp_path / 'software-aes-test'
            cmd = [
                'clang++', '-std=c++17', '-O1', '-g',
                '-Wall', '-Wextra', '-Werror', '-Wno-unused-private-field',
                '-fsanitize=address,undefined',
                '-DNATIVE_AES_DARWIN26=1',
                '-I', str(tmp_path / 'include'),
                '-I', str(AES_DIR),
                *sources,
                '-o', str(exe),
            ]
            build = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(build.returncode, 0, f'compile failed:\n{build.stderr}')
            run = subprocess.run([str(exe)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, f'run failed:\n{run.stdout}\n{run.stderr}')
            self.assertIn(expected_marker, run.stdout)

    def test_standalone_modes_and_selectors(self):
        self._run_harness(
            HARNESS_STANDALONE,
            'PASS: SoftwareAES standalone CBC/ECB/CTR, nullable IV, selectors, scrubbing & telemetry',
        )

    def test_aks_identity_fallback_and_local_selectors(self):
        self._run_harness(
            HARNESS_AKS_LINKED,
            'PASS: SoftwareAES AKS device ID fallback and local hardware selector hook',
            extra_tu=HARNESS_AKS_STUB,
        )


if __name__ == '__main__':
    unittest.main()
