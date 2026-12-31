// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "OriginalAESABI.h"
#include <IOKit/IOLib.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <libkern/crypto/aes.h>
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wextern-c-compat"
#include <libkern/crypto/crypto_internal.h>
#pragma clang diagnostic pop
#include <corecrypto/cc.h>
#include <kern/task.h>
#include <libkern/crypto/sha2.h>
#include <IOKit/IODeviceTreeSupport.h>

extern "C" {
volatile uint32_t native_aes_kat_status = 0;
volatile uint32_t native_aes_registered = 0;
volatile uint32_t native_aes_interface_status = 0;
volatile uint32_t native_aes_completed = 0;
volatile uint32_t native_aes_unsupported_key = 0;
volatile uint32_t native_aes_last_unsupported_selector = 0;
volatile uint32_t native_aes_nonce_key_uses = 0;
volatile uint32_t native_aes_fairplay_key_uses = 0;
// Uses of the FairPlay Streaming key 0x89c, local UID-derived hardware selectors, and the key length of the last refused request.
volatile uint32_t native_aes_fairplay_89c_uses = 0;
volatile uint32_t native_aes_local_hw_key_uses = 0;
volatile uint32_t native_aes_last_unsupported_bits = 0;
// Questions to isKeySupported(): a caller that asks first and gets "no" never sends the request, so the refused ones and the last
// refused selector are kept here. Malformed requests (no buffers, a length that is not whole blocks, a key length other than
// 128/192/256 bits, a range outside the buffers) are refused before the selector is read and are counted apart.
volatile uint32_t native_aes_key_queries = 0;
volatile uint32_t native_aes_refused_queries = 0;
volatile uint32_t native_aes_last_refused_query = 0;
volatile uint32_t native_aes_bad_requests = 0;
// The bytes of the completed requests and the time spent in them (mach_absolute_time ticks), for a board's log: together with
// native_aes_completed they show whether anything sends bulk data through this provider and at what rate it is served.
volatile uint64_t native_aes_bytes = 0, native_aes_ticks = 0;

// Optional board / AKS hooks (weak defaults so SoftwareAES links standalone without AppleKeyStoreState,
// while strong definitions in AppleKeyStoreState or board packages override them at link time).
__attribute__((weak)) bool native_aks_state_enabled(void) { return false; }
__attribute__((weak)) size_t native_aks_device_id(uint8_t *, size_t) { return 0; }
__attribute__((weak)) int native_aes_local_hardware_selectors(void) { return -1; }
}

// Per-device UID-parented and FairPlayIOKit wrapped-key selectors:
//   - 0x8a4: AppleImage4 boot nonce entangling (_darwin_el2_entangle_nonce) and FairPlayIOKit
//   - 0x899, 0x89b, 0x89c (128/256-bit FairPlay Streaming), 0x89d, 0x8a0, 0x8a3:
//     FairPlayIOKit local state/seed/SUInfo wrapping (parent UID1 = 0x7d0 / 2000)
//   - 0xbb8 (3000, 128/256-bit): FairPlayIOKit hardware wrapped-key (LegacySKG / UID-wrapped)
//     selector used by FairPlayCryptoUtilities (fixes status -22 when hardware SKG/UID is absent)
// On Apple hardware all eight descend from per-device UID/SKG keys (unknown to Apple servers);
// non-Apple boards have no hardware UID key, so domain-separated SHA-256 keys are derived from
// /chosen/unique-chip-id (or persistent AKS native_aks_device_id when unique-chip-id is absent).
// Shared GID selectors (such as 0x8a1, parent 1001) and raw hardware keys (1000/1001/2000/2001)
// stay unsupported by default and record native_aes_last_unsupported_selector, unless broad local
// UID-derived hardware selector emulation is explicitly enabled via
// native_aes_local_hardware_selectors() or /chosen/fairplay-local-selectors.
struct SoftwareKeySelector {
  uint32_t selector;
  const char *label;
  size_t labelBytes;
  bool isNonce;
  bool allow256;
  bool is89c;
};

static const char kFairPlayKeyLabel899[] = "UniXNU software AES key 0x899";
static const char kFairPlayKeyLabel89b[] = "UniXNU software AES key 0x89b";
static const char kFairPlayKeyLabel89c[] = "UniXNU software AES key 0x89c";
static const char kFairPlayKeyLabel89d[] = "UniXNU software AES key 0x89d";
static const char kFairPlayKeyLabel8a0[] = "UniXNU software AES key 0x8a0";
static const char kFairPlayKeyLabel8a3[] = "UniXNU software AES key 0x8a3";
static const char kNonceKeyLabel8a4[]    = "UniXNU software AES key 0x8a4";
static const char kFairPlayKeyLabelBb8[] = "UniXNU software AES key 0xbb8";

static const SoftwareKeySelector kSoftwareKeySelectors[] = {
  { 0x899, kFairPlayKeyLabel899, sizeof(kFairPlayKeyLabel899), false, false, false },
  { 0x89b, kFairPlayKeyLabel89b, sizeof(kFairPlayKeyLabel89b), false, false, false },
  { 0x89c, kFairPlayKeyLabel89c, sizeof(kFairPlayKeyLabel89c), false, true,  true  },
  { 0x89d, kFairPlayKeyLabel89d, sizeof(kFairPlayKeyLabel89d), false, false, false },
  { 0x8a0, kFairPlayKeyLabel8a0, sizeof(kFairPlayKeyLabel8a0), false, false, false },
  { 0x8a3, kFairPlayKeyLabel8a3, sizeof(kFairPlayKeyLabel8a3), false, false, false },
  { 0x8a4, kNonceKeyLabel8a4,    sizeof(kNonceKeyLabel8a4),    true,  false, false },
  { 0xbb8, kFairPlayKeyLabelBb8, sizeof(kFairPlayKeyLabelBb8), false, true,  false },
};

static bool gInKnownAnswerTest = false;

static const SoftwareKeySelector *findSoftwareKeySelector(uint32_t selector)
{
  for (size_t i = 0; i < sizeof(kSoftwareKeySelectors) / sizeof(kSoftwareKeySelectors[0]); ++i) {
    if (kSoftwareKeySelectors[i].selector == selector) return &kSoftwareKeySelectors[i];
  }
  return nullptr;
}

static bool readUniqueChipId(uint64_t *chipOut)
{
  uint64_t chip = 0;
  if (IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane)) {
    OSData *id = OSDynamicCast(OSData, chosen->getProperty("unique-chip-id"));
    if (id && id->getLength() >= sizeof(chip)) memcpy(&chip, id->getBytesNoCopy(), sizeof(chip));
    chosen->release();
  }
  if (!chip) return false;
  if (chipOut) *chipOut = chip;
  return true;
}

static bool readAksDeviceId(uint8_t out[32])
{
  if (!native_aks_state_enabled()) return false;
  uint8_t tmp[32] = {};
  const size_t got = native_aks_device_id(tmp, sizeof(tmp));
  bool nonZero = false;
  if (got == sizeof(tmp)) {
    for (size_t i = 0; i < sizeof(tmp); ++i) {
      if (tmp[i] != 0) {
        nonZero = true;
        break;
      }
    }
  }
  if (nonZero && out) memcpy(out, tmp, sizeof(tmp));
  cc_clear(sizeof(tmp), tmp);
  return nonZero;
}

static bool hasDeviceIdentity()
{
  return readUniqueChipId(nullptr) || readAksDeviceId(nullptr);
}

static bool readChosenFlag(const char *name)
{
  bool enabled = false;
  if (IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane)) {
    if (OSData *data = OSDynamicCast(OSData, chosen->getProperty(name))) {
      const unsigned char *bytes = static_cast<const unsigned char *>(data->getBytesNoCopy());
      const size_t len = data->getLength();
      for (size_t i = 0; i < len; ++i) {
        if (bytes[i] != 0) {
          enabled = true;
          break;
        }
      }
    }
    chosen->release();
  }
  return enabled;
}

static bool localHardwareSelectorsEnabled()
{
  if (gInKnownAnswerTest) return false;
  int mode = native_aes_local_hardware_selectors();
  if (mode >= 0) return mode > 0;
  return readChosenFlag("fairplay-local-selectors");
}

static bool isLocalHardwareSelector(unsigned sel)
{
  return sel == 1000U || sel == 1001U || sel == 2000U || sel == 2001U ||
         sel == 3000U || (sel >= 2100U && sel <= 2999U) ||
         (sel >= 3100U && sel <= 3103U) || (sel >= 4000U && sel <= 4004U);
}

// The first bits/8 bytes of SHA-256(label || chip ID) (or SHA-256(label || aksId) if chip ID is absent):
// 128 bits for 0x899/0x89b/0x89d/0x8a0/0x8a3/0x8a4, 128 or 256 for 0x89c and 0xbb8.
static bool derivedDeviceKey(const char *label, size_t labelBytes, unsigned bits, IOAESKeyData *out)
{
  uint64_t chip = 0;
  uint8_t aksId[32] = {};
  const bool haveChip = readUniqueChipId(&chip);
  const bool haveAks = !haveChip && readAksDeviceId(aksId);
  if (!haveChip && !haveAks) {
    cc_clear(sizeof(aksId), aksId);
    cc_clear(sizeof(chip), &chip);
    return false;
  }
  unsigned char digest[SHA256_DIGEST_LENGTH];
  SHA256_CTX context;
  SHA256_Init(&context);
  SHA256_Update(&context, label, labelBytes);
  if (haveChip) {
    SHA256_Update(&context, &chip, sizeof(chip));
  } else {
    SHA256_Update(&context, aksId, sizeof(aksId));
  }
  SHA256_Final(digest, &context);
  memset(out, 0, sizeof(*out));
  out->bits = bits;
  memcpy(out->bytes, digest, bits / 8);
  cc_clear(sizeof(digest), digest);
  cc_clear(sizeof(context), &context);
  cc_clear(sizeof(aksId), aksId);
  cc_clear(sizeof(chip), &chip);
  return true;
}

static bool deriveLocalHardwareKey(unsigned sel, unsigned requestedBits, IOAESKeyData *out)
{
  uint8_t aksId[32] = {};
  uint64_t chip = 0;
  const bool haveAks = readAksDeviceId(aksId);
  const bool haveChip = !haveAks && readUniqueChipId(&chip);
  if (!haveAks && !haveChip) {
    cc_clear(sizeof(aksId), aksId);
    cc_clear(sizeof(chip), &chip);
    return false;
  }
  static const char domain[] = "unixnu-xigua-local-aes-v1";
  const uint8_t selLe[4] = {
    static_cast<uint8_t>(sel & 0xffU),
    static_cast<uint8_t>((sel >> 8) & 0xffU),
    static_cast<uint8_t>((sel >> 16) & 0xffU),
    static_cast<uint8_t>((sel >> 24) & 0xffU),
  };
  unsigned char digest[SHA256_DIGEST_LENGTH];
  SHA256_CTX sha;
  SHA256_Init(&sha);
  SHA256_Update(&sha, domain, sizeof(domain) - 1);
  if (haveAks) {
    SHA256_Update(&sha, aksId, sizeof(aksId));
  } else {
    SHA256_Update(&sha, &chip, sizeof(chip));
  }
  SHA256_Update(&sha, selLe, sizeof(selLe));
  SHA256_Final(digest, &sha);
  memset(out, 0, sizeof(*out));
  out->bits = requestedBits;
  memcpy(out->bytes, digest, requestedBits / 8);
  out->selector = 0;
  cc_clear(sizeof(digest), digest);
  cc_clear(sizeof(sha), &sha);
  cc_clear(sizeof(aksId), aksId);
  cc_clear(sizeof(chip), &chip);
  return true;
}

class NativeAES : public IOAESAccelerator {
  OSDeclareDefaultStructors(NativeAES)
public:
  bool start(IOService *) override;
  IOWorkLoop *getWorkLoop() const override { return IOService::getWorkLoop(); }
  IOReturn callPlatformFunction(const OSSymbol *name, bool wait, void *a, void *b, void *c, void *d) override {
    return IOService::callPlatformFunction(name, wait, a, b, c, d);
  }
  const char *getAlgorithmName() override { return "AES-CBC"; }
  bool isKeySupported(unsigned selector) override {
    const unsigned sel = selector & 0x7fffffffU;
    bool supported = (sel == 0U);
    if (!supported && hasDeviceIdentity()) {
      if (findSoftwareKeySelector(selector) != nullptr) {
        supported = true;
      } else if (localHardwareSelectorsEnabled() && isLocalHardwareSelector(sel)) {
        supported = true;
      }
    }
    __atomic_fetch_add(&native_aes_key_queries, 1, __ATOMIC_RELAXED);
    if (!supported) {
      __atomic_fetch_add(&native_aes_refused_queries, 1, __ATOMIC_RELAXED);
      __atomic_store_n(&native_aes_last_refused_query, selector, __ATOMIC_RELAXED);
    }
    return supported;
  }
  unsigned getSupportedOptions() override { return 5U; }
  IOReturn performAES(void *, void *, task_t, unsigned long long, IOAESIV *,
                     IOAESOperation, IOAESKeyData *, IOAESCompletion, void *) override;
  IOReturn performAES(IOMemoryDescriptor *, IOMemoryDescriptor *, unsigned long long,
                     IOAESIV *, IOAESOperation, IOAESKeyData *, unsigned long long,
                     unsigned long long, IOAESCompletion, void *) override;
};
OSDefineMetaClassAndStructors(NativeAES, IOAESAccelerator)

// No padding, hidden device keys, or change to the registered corecrypto modes.
static int cbc(const unsigned char *input, unsigned char *output, size_t bytes,
               unsigned char iv[16], const IOAESKeyData &key, IOAESOperation operation)
{
  union { aes_encrypt_ctx encrypt; aes_decrypt_ctx decrypt; } context;
  unsigned char nextIV[16];
  int result;
  if (operation == IOAESDecrypt) {
    memcpy(nextIV, input + bytes - 16, 16);
    result = aes_decrypt_key(key.bytes, key.bits / 8, &context.decrypt);
    if (!result) result = aes_decrypt_cbc(input, iv, static_cast<unsigned>(bytes / 16), output, &context.decrypt);
  } else {
    result = aes_encrypt_key(key.bytes, key.bits / 8, &context.encrypt);
    if (!result) result = aes_encrypt_cbc(input, iv, static_cast<unsigned>(bytes / 16), output, &context.encrypt);
    if (!result) memcpy(nextIV, output + bytes - 16, 16);
  }
  if (!result) memcpy(iv, nextIV, 16);
  cc_clear(sizeof(context), &context);
  cc_clear(sizeof(nextIV), nextIV);
  return result;
}

static int runAES(const unsigned char *input, unsigned char *output, size_t bytes,
                  unsigned char iv[16], const IOAESKeyData &key, unsigned op)
{
  if (op == IOAESEncrypt || op == IOAESDecrypt) {
    return cbc(input, output, bytes, iv, key, static_cast<IOAESOperation>(op));
  }
  union { aes_encrypt_ctx encrypt; aes_decrypt_ctx decrypt; } context;
  static const unsigned char zeroIV[16] = {};
  int result = 0;
  if (op == 2U) {
    // AES-ECB Encrypt
    result = aes_encrypt_key(key.bytes, key.bits / 8, &context.encrypt);
    for (size_t off = 0; !result && off < bytes; off += 16) {
      result = aes_encrypt_cbc(input + off, zeroIV, 1U, output + off, &context.encrypt);
    }
  } else if (op == 3U) {
    // AES-ECB Decrypt
    result = aes_decrypt_key(key.bytes, key.bits / 8, &context.decrypt);
    for (size_t off = 0; !result && off < bytes; off += 16) {
      result = aes_decrypt_cbc(input + off, zeroIV, 1U, output + off, &context.decrypt);
    }
  } else if (op == 4U || op == 5U) {
    // AES-CTR
    unsigned char ks[16];
    result = aes_encrypt_key(key.bytes, key.bits / 8, &context.encrypt);
    for (size_t off = 0; !result && off < bytes; off += 16) {
      result = aes_encrypt_cbc(iv, zeroIV, 1U, ks, &context.encrypt);
      if (result) break;
      for (size_t i = 0; i < 16; ++i) {
        output[off + i] = static_cast<unsigned char>(input[off + i] ^ ks[i]);
      }
      for (int i = 15; i >= 0; --i) {
        if (++iv[i] != 0) break;
      }
    }
    cc_clear(sizeof(ks), ks);
  } else {
    result = -1;
  }
  cc_clear(sizeof(context), &context);
  return result;
}

// NIST SP800-38A F.2.1/F.2.2 (CBC), F.1.1 (ECB), F.5.1 (CTR), then split/in-place decryption.
static bool knownAnswerTest(NativeAES *provider)
{
  const unsigned char input[64] = {
    0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a,
    0xae,0x2d,0x8a,0x57,0x1e,0x03,0xac,0x9c,0x9e,0xb7,0x6f,0xac,0x45,0xaf,0x8e,0x51,
    0x30,0xc8,0x1c,0x46,0xa3,0x5c,0xe4,0x11,0xe5,0xfb,0xc1,0x19,0x1a,0x0a,0x52,0xef,
    0xf6,0x9f,0x24,0x45,0xdf,0x4f,0x9b,0x17,0xad,0x2b,0x41,0x7b,0xe6,0x6c,0x37,0x10};
  const unsigned char expected[64] = {
    0x76,0x49,0xab,0xac,0x81,0x19,0xb2,0x46,0xce,0xe9,0x8e,0x9b,0x12,0xe9,0x19,0x7d,
    0x50,0x86,0xcb,0x9b,0x50,0x72,0x19,0xee,0x95,0xdb,0x11,0x3a,0x91,0x76,0x78,0xb2,
    0x73,0xbe,0xd6,0xb8,0xe3,0xc1,0x74,0x3b,0x71,0x16,0xe6,0x9e,0x22,0x22,0x95,0x16,
    0x3f,0xf1,0xca,0xa1,0x68,0x1f,0xac,0x09,0x12,0x0e,0xca,0x30,0x75,0x86,0xe1,0xa7};
  const unsigned char ecbExpected[16] = {
    0x3a,0xd7,0x7b,0xb4,0x0d,0x7a,0x36,0x60,0xa8,0x9e,0xca,0xf3,0x24,0x66,0xef,0x97};
  const unsigned char ctrExpected[32] = {
    0x87,0x4d,0x61,0x91,0xb6,0x20,0xe3,0x26,0x1b,0xef,0x68,0x64,0x99,0x0d,0xb6,0xce,
    0x98,0x06,0xf6,0x6b,0x79,0x70,0xfd,0xff,0x86,0x17,0x18,0x7b,0xb9,0xff,0xfd,0xff};
  IOAESKeyData key = {128, {0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,
                           0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c}, 0};
  unsigned char iv[16], output[64];
  for (unsigned i = 0; i < 16; ++i) iv[i] = static_cast<unsigned char>(i);
  bool result = !cbc(input, output, 64, iv, key, IOAESEncrypt) && !memcmp(output, expected, 64) &&
                !memcmp(iv, expected + 48, 16);
  for (unsigned i = 0; i < 16; ++i) iv[i] = static_cast<unsigned char>(i);
  result = result && !cbc(output, output, 16, iv, key, IOAESDecrypt) &&
           !cbc(output + 16, output + 16, 48, iv, key, IOAESDecrypt) && !memcmp(output, input, 64) &&
           !memcmp(iv, expected + 48, 16);
  // ECB and CTR KAT checks (NIST SP800-38A F.1.1 & F.5.1)
  memset(iv, 0, sizeof(iv));
  result = result && !runAES(input, output, 16, iv, key, 2U) && !memcmp(output, ecbExpected, 16) &&
           !runAES(output, output, 16, iv, key, 3U) && !memcmp(output, input, 16);
  const unsigned char ctrInit[16] = {
    0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9,0xfa,0xfb,0xfc,0xfd,0xfe,0xff};
  memcpy(iv, ctrInit, 16);
  result = result && !runAES(input, output, 32, iv, key, 4U) && !memcmp(output, ctrExpected, 32);
  memcpy(iv, ctrInit, 16);
  result = result && !runAES(output, output, 32, iv, key, 5U) && !memcmp(output, input, 32);
  const IOAESKeyData wideKeys[2] = {
    {192, {0x8e,0x73,0xb0,0xf7,0xda,0x0e,0x64,0x52,0xc8,0x10,0xf3,0x2b,0x80,0x90,0x79,0xe5,
           0x62,0xf8,0xea,0xd2,0x52,0x2c,0x6b,0x7b}, 0},
    {256, {0x60,0x3d,0xeb,0x10,0x15,0xca,0x71,0xbe,0x2b,0x73,0xae,0xf0,0x85,0x7d,0x77,0x81,
           0x1f,0x35,0x2c,0x07,0x3b,0x61,0x08,0xd7,0x2d,0x98,0x10,0xa3,0x09,0x14,0xdf,0xf4}, 0}};
  const unsigned char wideExpected[2][16] = {
    {0x4f,0x02,0x1d,0xb2,0x43,0xbc,0x63,0x3d,0x71,0x78,0x18,0x3a,0x9f,0xa0,0x71,0xe8},
    {0xf5,0x8c,0x4c,0x04,0xd6,0xe5,0xf1,0xba,0x77,0x9e,0xab,0xfb,0x5f,0x7b,0xfb,0xd6}};
  for (unsigned n = 0; n < 2; ++n) {
    for (unsigned i = 0; i < 16; ++i) iv[i] = static_cast<unsigned char>(i);
    result = result && !cbc(input, output, 16, iv, wideKeys[n], IOAESEncrypt) && !memcmp(output, wideExpected[n], 16);
    for (unsigned i = 0; i < 16; ++i) iv[i] = static_cast<unsigned char>(i);
    result = result && !cbc(output, output, 16, iv, wideKeys[n], IOAESDecrypt) && !memcmp(output, input, 16);
  }
  IOBufferMemoryDescriptor *source = IOBufferMemoryDescriptor::withCapacity(128, kIODirectionInOut);
  IOBufferMemoryDescriptor *destination = IOBufferMemoryDescriptor::withCapacity(128, kIODirectionInOut);
  IOAESIV publicIV;
  for (unsigned i = 0; i < 16; ++i) publicIV.bytes[i] = static_cast<unsigned char>(i);
  struct Completion { unsigned count; int status; } completion = {};
  auto callback = [](void *argument, int status) {
    Completion *state = static_cast<Completion *>(argument);
    state->count++;
    state->status = status;
  };
  bool interface = source && destination && source->writeBytes(16, input, 64) == 64 &&
    !provider->performAES(source, destination, 64, &publicIV, IOAESEncrypt, &key, 16, 32, callback, &completion) &&
    destination->readBytes(32, output, 64) == 64 && !memcmp(output, expected, 64) &&
    !memcmp(publicIV.bytes, expected + 48, 16) && completion.count == 1 && completion.status == 0;
  key.selector = 2001; // Original hardware-key selector, deliberately unsupported during KAT.
  interface = interface && provider->performAES(source, destination, 64, &publicIV,
    IOAESEncrypt, &key, 16, 32, callback, &completion) == kIOReturnUnsupported && completion.count == 1 &&
    destination->readBytes(32, output, 64) == 64 && !memcmp(output, expected, 64) &&
    !memcmp(publicIV.bytes, expected + 48, 16) && !provider->isKeySupported(key.selector);
  key.selector = 0;
  interface = interface && provider->performAES(source, destination, 64, &publicIV,
    IOAESEncrypt, &key, 16, 80, callback, &completion) == kIOReturnBadArgument && completion.count == 1;
  for (unsigned i = 0; i < 16; ++i) publicIV.bytes[i] = static_cast<unsigned char>(i);
  interface = interface && !provider->performAES(const_cast<unsigned char *>(input), output, kernel_task,
    64, &publicIV, IOAESEncrypt, &key, nullptr, nullptr) && !memcmp(output, expected, 64);
  for (unsigned i = 0; i < 16; ++i) publicIV.bytes[i] = static_cast<unsigned char>(i);
  interface = interface && !provider->performAES(output, output, kernel_task, 64, &publicIV,
    IOAESDecrypt, &key, nullptr, nullptr) && !memcmp(output, input, 64) && !memcmp(publicIV.bytes, expected + 48, 16);
  native_aes_interface_status = interface ? 1 : 2;
  if (source) source->release();
  if (destination) destination->release();
  result = result && interface;
  cc_clear(sizeof(key), &key);
  cc_clear(sizeof(output), output);
  return result;
}

bool NativeAES::start(IOService *provider)
{
  if (!g_crypto_funcs || !g_crypto_funcs->ccaes_cbc_encrypt || !g_crypto_funcs->ccaes_cbc_decrypt ||
      !IOService::start(provider)) return false;
  gInKnownAnswerTest = true;
  native_aes_kat_status = knownAnswerTest(this) ? 1 : 2;
  gInKnownAnswerTest = false;
  if (native_aes_kat_status != 1) return false;
  // The self test refused selector 2001, asked about it and sent a malformed request on purpose: clear what it left so the
  // telemetry counts clients only.
  __atomic_store_n(&native_aes_last_unsupported_selector, 0, __ATOMIC_RELAXED);
  __atomic_store_n(&native_aes_last_unsupported_bits, 0, __ATOMIC_RELAXED);
  __atomic_store_n(&native_aes_unsupported_key, 0, __ATOMIC_RELAXED);
  __atomic_store_n(&native_aes_key_queries, 0, __ATOMIC_RELAXED);
  __atomic_store_n(&native_aes_refused_queries, 0, __ATOMIC_RELAXED);
  __atomic_store_n(&native_aes_last_refused_query, 0, __ATOMIC_RELAXED);
  __atomic_store_n(&native_aes_bad_requests, 0, __ATOMIC_RELAXED);
  __atomic_store_n(&native_aes_local_hw_key_uses, 0, __ATOMIC_RELAXED);
  setProperty("NativeAESSoftwareKeysOnly", true);
  native_aes_registered = 1;
  registerService();
  return true;
}

static IOReturn badRequest()
{
  __atomic_fetch_add(&native_aes_bad_requests, 1, __ATOMIC_RELAXED);
  return kIOReturnBadArgument;
}

IOReturn NativeAES::performAES(IOMemoryDescriptor *input, IOMemoryDescriptor *output,
                              unsigned long long bytes, IOAESIV *iv, IOAESOperation operation,
                              IOAESKeyData *key, unsigned long long inputOffset,
                              unsigned long long outputOffset, IOAESCompletion callback, void *refcon)
{
  if (!input || !output || !key || !bytes || (bytes & 15ULL) ||
      (key->bits != 128U && key->bits != 192U && key->bits != 256U)) return badRequest();
  const unsigned op = static_cast<unsigned>(operation);
  const unsigned rawSel = key->selector;
  const unsigned sel = rawSel & 0x7fffffffU;
  IOAESKeyData derived = {};
  struct DerivedKeyScrubber {
    IOAESKeyData *data;
    ~DerivedKeyScrubber() { cc_clear(sizeof(*data), data); }
  } derivedScrubber{&derived};
  if (const SoftwareKeySelector *sw = findSoftwareKeySelector(rawSel)) {
    const bool validBits = (key->bits == 128U) || (sw->allow256 && key->bits == 256U);
    if (validBits && derivedDeviceKey(sw->label, sw->labelBytes, key->bits, &derived)) {
      if (sw->isNonce) {
        __atomic_fetch_add(&native_aes_nonce_key_uses, 1, __ATOMIC_RELAXED);
      } else if (sw->is89c) {
        __atomic_fetch_add(&native_aes_fairplay_89c_uses, 1, __ATOMIC_RELAXED);
      } else {
        __atomic_fetch_add(&native_aes_fairplay_key_uses, 1, __ATOMIC_RELAXED);
      }
      key = &derived;
    }
  } else if (rawSel != 0U && sel != 0U && localHardwareSelectorsEnabled() &&
             isLocalHardwareSelector(sel) && deriveLocalHardwareKey(sel, key->bits, &derived)) {
    __atomic_fetch_add(&native_aes_local_hw_key_uses, 1, __ATOMIC_RELAXED);
    key = &derived;
  }
  if ((key->selector & 0x7fffffffU) != 0U || op > 5U) {
    if (key->selector) {
      __atomic_store_n(&native_aes_last_unsupported_selector, key->selector, __ATOMIC_RELAXED);
      __atomic_store_n(&native_aes_last_unsupported_bits, key->bits, __ATOMIC_RELAXED);
    }
    __atomic_fetch_add(&native_aes_unsupported_key, 1, __ATOMIC_RELAXED);
    return kIOReturnUnsupported;
  }
  if (inputOffset > input->getLength() || bytes > input->getLength() - inputOffset ||
      outputOffset > output->getLength() || bytes > output->getLength() - outputOffset) return badRequest();
  const uint64_t entered = mach_absolute_time();
  unsigned char *buffer = static_cast<unsigned char *>(IOMalloc(4096));
  if (!buffer) return kIOReturnNoMemory;
  IOReturn result = input->prepare();
  if (result) {
    IOFree(buffer, 4096);
    return result;
  }
  result = output->prepare();
  if (result) {
    input->complete();
    IOFree(buffer, 4096);
    return result;
  }
  unsigned char chaining[16];
  if (iv) memcpy(chaining, iv->bytes, 16);
  else memset(chaining, 0, 16);
  for (unsigned long long done = 0; done < bytes; ) {
    size_t count = static_cast<size_t>(bytes - done > 4096 ? 4096 : bytes - done);
    if (input->readBytes(inputOffset + done, buffer, count) != count ||
        runAES(buffer, buffer, count, chaining, *key, op) ||
        output->writeBytes(outputOffset + done, buffer, count) != count) {
      result = kIOReturnIOError;
      break;
    }
    done += count;
  }
  if (!result) {
    if (iv && (op <= 1U || op == 4U || op == 5U)) memcpy(iv->bytes, chaining, 16);
    __atomic_fetch_add(&native_aes_completed, 1, __ATOMIC_RELAXED);
    __atomic_fetch_add(&native_aes_bytes, bytes, __ATOMIC_RELAXED);
    __atomic_fetch_add(&native_aes_ticks, mach_absolute_time() - entered, __ATOMIC_RELAXED);
  }
  cc_clear(4096, buffer);
  IOFree(buffer, 4096);
  cc_clear(sizeof(chaining), chaining);
  output->complete();
  input->complete();
  if (callback) {
    callback(refcon, result);
    return kIOReturnSuccess;
  }
  return result;
}

IOReturn NativeAES::performAES(void *input, void *output, task_t task, unsigned long long bytes,
                              IOAESIV *iv, IOAESOperation operation, IOAESKeyData *key,
                              IOAESCompletion callback, void *refcon)
{
  if (!task || !input || !output || !bytes) return badRequest();
  IOMemoryDescriptor *source = IOMemoryDescriptor::withAddressRange(
      reinterpret_cast<mach_vm_address_t>(input), bytes, kIODirectionOut, task);
  IOMemoryDescriptor *destination = IOMemoryDescriptor::withAddressRange(
      reinterpret_cast<mach_vm_address_t>(output), bytes, kIODirectionIn, task);
  if (!source || !destination) {
    if (source) source->release();
    if (destination) destination->release();
    return kIOReturnNoMemory;
  }
  IOReturn result = performAES(source, destination, bytes, iv, operation, key, 0, 0, callback, refcon);
  source->release();
  destination->release();
  return result;
}
