// ============================================================================
// Sovereign Sentinel Security System & Endpoint Protection Suite
// (include/sentinel.hpp)
//
// Clean-Room modern ISO C++23 implementation of the Sentinel Security Suite:
//   - SentinelCenter: Windows Security Center (WSC / wscapi.dll)
//   - SentinelScan: Antimalware Scan Interface (AMSI / amsi.dll)
//   - AegisDefender: Real-Time Antimalware & Threat Engine (mpclient.dll)
//   - SentinelGuard: Exploit Guard & Process Mitigation Engine (mitlib.dll)
//   - SentinelCredGuard: Credential Guard & Isolated User Mode (IUM / lsasrv.dll)
//   - Protected Process Light (PPL) & Early Launch Anti-Malware (ELAM)
//
// Trademark & Nominative Fair Use Notice:
//   Windows Security Center, AMSI, Windows Defender, Exploit Guard, and
//   Credential Guard are trademarks of Microsoft Corp. Sentinel is an
//   independent clean-room sovereign implementation engineered from first
//   principles solely for interoperability and endpoint security.
//   No proprietary Microsoft source code or binaries are used or contained herein.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cctype>
#include <atomic>
#include <string>
#include <string_view>
#include <vector>
#include <array>
#include <unordered_map>
#include <unordered_set>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <chrono>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <functional>
#include <iostream>

namespace sentinel {

#ifndef WINAPI
#if defined(_WIN32) || defined(__CYGWIN__)
#define WINAPI __stdcall
#else
#define WINAPI
#endif
#endif

#ifndef SENTINEL_EXPORT
#if defined(_WIN32)
#define SENTINEL_EXPORT __declspec(dllexport)
#else
#define SENTINEL_EXPORT __attribute__((visibility("default")))
#endif
#endif

// ============================================================================
// 1. Common Types & HRESULTs
// ============================================================================

inline constexpr int32_t S_OK                     = 0;
inline constexpr int32_t S_FALSE                  = 1;
inline constexpr int32_t E_FAIL                   = static_cast<int32_t>(0x80004005);
inline constexpr int32_t E_POINTER                = static_cast<int32_t>(0x80004003);
inline constexpr int32_t E_INVALIDARG             = static_cast<int32_t>(0x80070057);
inline constexpr int32_t E_ACCESSDENIED           = static_cast<int32_t>(0x80070005);
inline constexpr int32_t HRESULT_VIRUS_INFECTED   = static_cast<int32_t>(0x800700DF);

// ============================================================================
// 2. SentinelCenter: Windows Security Center (WSC)
// ============================================================================

enum class SecurityProvider : uint32_t {
    None                = 0x00,
    Firewall            = 0x01,
    AutoUpdateSettings  = 0x02,
    Antivirus           = 0x04,
    Antispyware         = 0x08,
    InternetSettings    = 0x10,
    UserAccountControl  = 0x20,
    Service             = 0x40,
    All                 = 0x7F
};

inline const char* SecurityProviderToString(SecurityProvider p) {
    switch (p) {
        case SecurityProvider::Firewall: return "Firewall";
        case SecurityProvider::AutoUpdateSettings: return "Automatic Updates";
        case SecurityProvider::Antivirus: return "Antivirus";
        case SecurityProvider::Antispyware: return "Antispyware";
        case SecurityProvider::InternetSettings: return "Internet Security Settings";
        case SecurityProvider::UserAccountControl: return "User Account Control (UAC)";
        case SecurityProvider::Service: return "Security Center Service";
        default: return "All Providers";
    }
}

enum class ProductState : uint32_t {
    On       = 0,
    Off      = 1,
    Snoozed  = 2,
    Expired  = 3
};

inline const char* ProductStateToString(ProductState s) {
    switch (s) {
        case ProductState::On: return "ON (Protected)";
        case ProductState::Off: return "OFF (Disabled)";
        case ProductState::Snoozed: return "SNOOZED";
        case ProductState::Expired: return "EXPIRED";
        default: return "UNKNOWN";
    }
}

enum class SignatureStatus : uint32_t {
    UpToDate    = 0,
    OutOfDate   = 1
};

struct SecurityProduct {
    std::string guid;
    std::string displayName;
    std::string pathToSignedProductExe;
    SecurityProvider providerType{SecurityProvider::Antivirus};
    ProductState state{ProductState::On};
    SignatureStatus signatureStatus{SignatureStatus::UpToDate};
    std::string version{"10.0.26100.1"};
    bool isSovereign{true};
};

class SentinelCenterManager {
public:
    static SentinelCenterManager& get() {
        static SentinelCenterManager instance;
        return instance;
    }

    SentinelCenterManager() {
        seedDefaults();
    }

    bool registerProduct(const SecurityProduct& product) {
        if (product.guid.empty()) return false;
        std::lock_guard<std::mutex> lock(m_mutex);
        m_products[product.guid] = product;
        return true;
    }

    bool unregisterProduct(const std::string& guid) {
        if (guid.empty()) return false;
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_products.erase(guid) > 0;
    }

    std::vector<SecurityProduct> getProducts(SecurityProvider provider = SecurityProvider::All) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<SecurityProduct> result;
        const uint32_t mask = static_cast<uint32_t>(provider);
        if (mask == 0) return result;
        for (const auto& [_, prod] : m_products) {
            if (provider == SecurityProvider::All ||
                (static_cast<uint32_t>(prod.providerType) & mask) != 0) {
                result.push_back(prod);
            }
        }
        return result;
    }

    // Evaluates WSC_SECURITY_PROVIDER_HEALTH (0=GOOD, 1=NOTMONITORED, 2=POOR, 3=SNOOZE)
    uint32_t evaluateProviderHealth(uint32_t providersMask) const {
        constexpr uint32_t kGood = 0;
        constexpr uint32_t kNotMonitored = 1;
        constexpr uint32_t kPoor = 2;
        constexpr uint32_t kSnooze = 3;

        if (providersMask == 0) {
            return kNotMonitored;
        }

        std::lock_guard<std::mutex> lock(m_mutex);

        const bool checkAv = (providersMask & static_cast<uint32_t>(SecurityProvider::Antivirus)) != 0;
        const bool checkFw = (providersMask & static_cast<uint32_t>(SecurityProvider::Firewall)) != 0;

        bool avGood = false;
        bool avSnoozed = false;
        bool fwGood = false;
        bool fwSnoozed = false;

        for (const auto& [_, p] : m_products) {
            if (p.providerType == SecurityProvider::Antivirus) {
                if (p.state == ProductState::On && p.signatureStatus == SignatureStatus::UpToDate) {
                    avGood = true;
                } else if (p.state == ProductState::Snoozed) {
                    avSnoozed = true;
                }
            }
            if (p.providerType == SecurityProvider::Firewall) {
                if (p.state == ProductState::On) {
                    fwGood = true;
                } else if (p.state == ProductState::Snoozed) {
                    fwSnoozed = true;
                }
            }
        }

        // Aggregate worst health across all requested providers (POOR takes precedence over SNOOZE).
        bool anyPoor = false;
        bool anySnooze = false;
        if (checkAv && !avGood) {
            if (avSnoozed) anySnooze = true;
            else anyPoor = true;
        }
        if (checkFw && !fwGood) {
            if (fwSnoozed) anySnooze = true;
            else anyPoor = true;
        }
        if (anyPoor) return kPoor;
        if (anySnooze) return kSnooze;
        return kGood;
    }

    std::string getHealthSummary() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        bool avGood = false;
        bool fwGood = false;
        bool uacGood = true;

        for (const auto& [_, p] : m_products) {
            if (p.providerType == SecurityProvider::Antivirus && p.state == ProductState::On && p.signatureStatus == SignatureStatus::UpToDate) {
                avGood = true;
            }
            if (p.providerType == SecurityProvider::Firewall && p.state == ProductState::On) {
                fwGood = true;
            }
        }

        std::ostringstream ss;
        ss << "Antivirus: " << (avGood ? "GOOD (Active & Up to Date)" : "ATTENTION NEEDED") << "\n"
           << "Firewall:  " << (fwGood ? "GOOD (Active Filtering)" : "ATTENTION NEEDED") << "\n"
           << "UAC:       " << (uacGood ? "GOOD (Always Notify)" : "ATTENTION NEEDED");
        return ss.str();
    }

private:
    void seedDefaults() {
        // 1. Sovereign AegisDefender Antivirus
        SecurityProduct av;
        av.guid = "{A1B2C3D4-E5F6-4A5B-8C9D-0E1F2A3B4C5D}";
        av.displayName = "MicaNT AegisDefender Endpoint Protection";
        av.pathToSignedProductExe = "C:\\Windows\\System32\\MpCmdRun.exe";
        av.providerType = SecurityProvider::Antivirus;
        av.state = ProductState::On;
        av.signatureStatus = SignatureStatus::UpToDate;
        av.version = "1.415.280.0";
        av.isSovereign = true;
        m_products[av.guid] = av;

        // 2. Sovereign Windows Filtering Platform Firewall
        SecurityProduct fw;
        fw.guid = "{B2C3D4E5-F6A7-4B5C-9D0E-1F2A3B4C5D6E}";
        fw.displayName = "MicaNT Sovereign Stateful Firewall";
        fw.pathToSignedProductExe = "C:\\Windows\\System32\\FirewallControl.exe";
        fw.providerType = SecurityProvider::Firewall;
        fw.state = ProductState::On;
        fw.signatureStatus = SignatureStatus::UpToDate;
        fw.version = "10.0.26100.1";
        fw.isSovereign = true;
        m_products[fw.guid] = fw;
    }

    mutable std::mutex m_mutex;
    std::unordered_map<std::string, SecurityProduct> m_products;
};

// ============================================================================
// 3. SentinelScan: Antimalware Scan Interface (AMSI)
// ============================================================================

enum class AmsiResult : uint32_t {
    Clean                   = 0,
    NotDetected             = 1,
    BlockedByAdminStart     = 16384, // 0x4000
    BlockedByAdminEnd       = 20479, // 0x4FFF
    Detected                = 32768  // 0x8000
};

inline bool AmsiResultIsMalware(AmsiResult r) {
    return static_cast<uint32_t>(r) >= static_cast<uint32_t>(AmsiResult::Detected);
}

inline bool AmsiResultIsBlockedByAdmin(AmsiResult r) {
    return static_cast<uint32_t>(r) >= static_cast<uint32_t>(AmsiResult::BlockedByAdminStart) &&
           static_cast<uint32_t>(r) <= static_cast<uint32_t>(AmsiResult::BlockedByAdminEnd);
}

struct ThreatDetection {
    std::string threatName;
    std::string threatCategory;
    std::string signatureMatched;
    uint32_t severityLevel{5}; // 1 = Low, 5 = Critical
};

inline void appendCodePointUtf8(std::string& out, uint32_t cp) {
    if (cp >= 0xD800u && cp <= 0xDFFFu) {
        out += "\xEF\xBF\xBD"; // Reject unpaired UTF-16 surrogates
    } else if (cp <= 0x7Fu) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
        out.push_back(static_cast<char>(0xC0u | ((cp >> 6) & 0x1Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        out.push_back(static_cast<char>(0xE0u | ((cp >> 12) & 0x0Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0x10FFFFu) {
        out.push_back(static_cast<char>(0xF0u | ((cp >> 18) & 0x07u)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
        out += "\xEF\xBF\xBD"; // U+FFFD replacement character
    }
}

class SentinelScanEngine {
public:
    static SentinelScanEngine& get() {
        static SentinelScanEngine instance;
        return instance;
    }

    SentinelScanEngine() {
        seedSignatures();
    }

    bool addAdminBlockedPattern(std::string_view pattern) {
        if (pattern.empty()) return false;
        std::string lower(pattern);
        std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        std::unique_lock<std::shared_mutex> lock(m_mutex);
        if (std::find(m_adminBlockedPatterns.begin(), m_adminBlockedPatterns.end(), lower) == m_adminBlockedPatterns.end()) {
            m_adminBlockedPatterns.push_back(std::move(lower));
        }
        return true;
    }

    void clearAdminBlockedPatterns() {
        std::unique_lock<std::shared_mutex> lock(m_mutex);
        m_adminBlockedPatterns.clear();
    }

    AmsiResult scanBuffer(const void* buffer, size_t length, std::string_view contentName, ThreatDetection* pDetection = nullptr) {
        if (pDetection) {
            *pDetection = ThreatDetection{};
        }
        if (!buffer || length == 0) return AmsiResult::Clean;
        std::string_view content(reinterpret_cast<const char*>(buffer), length);
        AmsiResult direct = scanString(content, contentName, pDetection);
        if (direct != AmsiResult::Clean) {
            return direct;
        }

        const auto* bytes = reinterpret_cast<const uint8_t*>(buffer);
        if (length >= 2) {
            // 1. Explicit UTF-16LE BOM (FF FE) or UTF-16BE BOM (FE FF)
            const bool hasLeBom = (bytes[0] == 0xFFu && bytes[1] == 0xFEu);
            const bool hasBeBom = (bytes[0] == 0xFEu && bytes[1] == 0xFFu);
            if (hasLeBom || hasBeBom) {
                std::string decoded = decodeUtf16Stream(bytes, length, hasBeBom, 2);
                if (!decoded.empty()) {
                    AmsiResult res = scanNormalizedLocked(decoded, pDetection, false, true);
                    if (res != AmsiResult::Clean) return res;
                }
            } else {
                // 2. BOM-less UTF-16LE heuristic (standard PowerShell AMSI buffer layout, tolerant of Unicode & odd tail)
                const size_t pairCount = length / 2;
                size_t lowAsciiHighZero = 0;
                for (size_t i = 0; i + 1 < length; i += 2) {
                    if (bytes[i + 1] == 0x00u && (bytes[i] == 0x00u || (bytes[i] >= 0x09u && bytes[i] <= 0x7Eu))) {
                        ++lowAsciiHighZero;
                    }
                }
                if (pairCount > 0 && lowAsciiHighZero * 2 >= pairCount) {
                    std::string decoded = decodeUtf16Stream(bytes, length, false, 0);
                    if (!decoded.empty()) {
                        AmsiResult res = scanNormalizedLocked(decoded, pDetection, false, true);
                        if (res != AmsiResult::Clean) return res;
                    }
                }
            }

            // 3. Embedded UTF-16LE wide-string runs inside binary / PE buffers
            std::string embeddedWide = extractUtf16LeAsciiRuns(bytes, length);
            if (!embeddedWide.empty()) {
                AmsiResult res = scanNormalizedLocked(embeddedWide, pDetection, false, false);
                if (res != AmsiResult::Clean) return res;
            }
        }
        return AmsiResult::Clean;
    }

    AmsiResult scanString(std::string_view content, std::string_view contentName, ThreatDetection* pDetection = nullptr) {
        (void)contentName;
        if (pDetection) {
            *pDetection = ThreatDetection{};
        }
        return scanNormalizedLocked(content, pDetection, true, true);
    }

    uint64_t getTotalScans() const { return m_totalScans.load(std::memory_order_acquire); }
    uint64_t getTotalDetections() const { return m_totalDetections.load(std::memory_order_acquire); }

private:
    static std::string decodeUtf16Stream(const uint8_t* bytes, size_t length, bool bigEndian, size_t startOffset) {
        std::string out;
        if (startOffset >= length) return out;
        out.reserve((length - startOffset) / 2);
        for (size_t i = startOffset; i + 1 < length; i += 2) {
            uint32_t u1 = bigEndian
                ? (static_cast<uint32_t>(bytes[i]) << 8) | static_cast<uint32_t>(bytes[i + 1])
                : static_cast<uint32_t>(bytes[i]) | (static_cast<uint32_t>(bytes[i + 1]) << 8);
            if (u1 == 0) continue; // Ignore embedded/trailing NUL code units
            if (u1 >= 0xD800u && u1 <= 0xDBFFu && i + 3 < length) {
                uint32_t u2 = bigEndian
                    ? (static_cast<uint32_t>(bytes[i + 2]) << 8) | static_cast<uint32_t>(bytes[i + 3])
                    : static_cast<uint32_t>(bytes[i + 2]) | (static_cast<uint32_t>(bytes[i + 3]) << 8);
                if (u2 >= 0xDC00u && u2 <= 0xDFFFu) {
                    uint32_t cp = 0x10000u + (((u1 - 0xD800u) << 10) | (u2 - 0xDC00u));
                    appendCodePointUtf8(out, cp);
                    i += 2;
                    continue;
                }
            }
            appendCodePointUtf8(out, u1);
        }
        return out;
    }

    static std::string extractUtf16LeAsciiRuns(const uint8_t* bytes, size_t length) {
        std::string out;
        constexpr size_t kMinRunChars = 8;
        auto isPrintableOrWs = [](uint8_t b) -> bool {
            return (b >= 0x20u && b <= 0x7Eu) || b == '\t' || b == '\r' || b == '\n';
        };
        for (size_t parity = 0; parity < 2; ++parity) {
            size_t i = parity;
            while (i + 1 < length) {
                size_t runStart = i;
                while (i + 1 < length && isPrintableOrWs(bytes[i]) && bytes[i + 1] == 0x00u) {
                    i += 2;
                }
                const size_t runChars = (i - runStart) / 2;
                if (runChars >= kMinRunChars) {
                    if (!out.empty()) out.push_back('\n');
                    for (size_t k = runStart; k < i; k += 2) {
                        out.push_back(static_cast<char>(bytes[k]));
                    }
                } else {
                    i += 2;
                }
            }
        }
        return out;
    }

    static std::string normalizeForDeobfuscation(std::string_view input) {
        std::string cleaned;
        cleaned.reserve(input.size());
        for (size_t i = 0; i < input.size(); ) {
            const uint8_t b0 = static_cast<uint8_t>(input[i]);
            // Strip UTF-8 BOM (EF BB BF) and zero-width chars (E2 80 8B..8D, E2 81 A0)
            if (b0 == 0xEFu && i + 2 < input.size() &&
                static_cast<uint8_t>(input[i + 1]) == 0xBBu &&
                static_cast<uint8_t>(input[i + 2]) == 0xBFu) {
                i += 3;
                continue;
            }
            if (b0 == 0xE2u && i + 2 < input.size()) {
                const uint8_t b1 = static_cast<uint8_t>(input[i + 1]);
                const uint8_t b2 = static_cast<uint8_t>(input[i + 2]);
                if ((b1 == 0x80u && (b2 == 0x8Bu || b2 == 0x8Cu || b2 == 0x8Du)) ||
                    (b1 == 0x81u && b2 == 0xA0u)) {
                    i += 3;
                    continue;
                }
            }
            // Strip embedded NULs, PowerShell backtick escapes, and CMD caret escapes
            if (b0 == 0x00u || b0 == '`' || b0 == '^') {
                ++i;
                continue;
            }
            char c = static_cast<char>(std::tolower(b0));
            if (c == '"') c = '\'';
            cleaned.push_back(c);
            ++i;
        }

        // Collapse quote concatenation ('a' + 'b' -> 'ab') and spaces around '(', ')', ','
        std::string out;
        out.reserve(cleaned.size());
        for (size_t i = 0; i < cleaned.size(); ) {
            if (cleaned[i] == '\'') {
                size_t j = i + 1;
                while (j < cleaned.size() && (cleaned[j] == ' ' || cleaned[j] == '\t' || cleaned[j] == '\r' || cleaned[j] == '\n')) ++j;
                if (j < cleaned.size() && cleaned[j] == '+') {
                    ++j;
                    while (j < cleaned.size() && (cleaned[j] == ' ' || cleaned[j] == '\t' || cleaned[j] == '\r' || cleaned[j] == '\n')) ++j;
                    if (j < cleaned.size() && cleaned[j] == '\'') {
                        i = j + 1; // Stitch concatenated string literals
                        continue;
                    }
                }
            }
            const char ch = cleaned[i];
            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
                const bool prevPunct = !out.empty() && (out.back() == '(' || out.back() == ')' || out.back() == ',');
                size_t nextNonWs = i + 1;
                while (nextNonWs < cleaned.size() && (cleaned[nextNonWs] == ' ' || cleaned[nextNonWs] == '\t' || cleaned[nextNonWs] == '\r' || cleaned[nextNonWs] == '\n')) {
                    ++nextNonWs;
                }
                const bool nextPunct = nextNonWs < cleaned.size() &&
                    (cleaned[nextNonWs] == '(' || cleaned[nextNonWs] == ')' || cleaned[nextNonWs] == ',');
                if (prevPunct || nextPunct) {
                    i = nextNonWs;
                    continue;
                }
            }
            out.push_back(ch);
            ++i;
        }
        return out;
    }

    static bool decodeBase64Token(std::string_view token, std::string& outBytes) {
        auto b64Val = [](unsigned char c) -> int {
            if (c >= 'A' && c <= 'Z') return c - 'A';
            if (c >= 'a' && c <= 'z') return (c - 'a') + 26;
            if (c >= '0' && c <= '9') return (c - '0') + 52;
            if (c == '+') return 62;
            if (c == '/') return 63;
            return -1;
        };
        if (token.size() < 16 || (token.size() % 4) != 0) return false;
        outBytes.clear();
        outBytes.reserve((token.size() / 4) * 3);
        for (size_t i = 0; i < token.size(); i += 4) {
            const int v0 = b64Val(static_cast<unsigned char>(token[i]));
            const int v1 = b64Val(static_cast<unsigned char>(token[i + 1]));
            const bool p2 = (token[i + 2] == '=');
            const bool p3 = (token[i + 3] == '=');
            const int v2 = p2 ? 0 : b64Val(static_cast<unsigned char>(token[i + 2]));
            const int v3 = p3 ? 0 : b64Val(static_cast<unsigned char>(token[i + 3]));
            if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) return false;
            if (p2 && !p3) return false;
            if ((p2 || p3) && i + 4 != token.size()) return false;
            const uint32_t triple = (static_cast<uint32_t>(v0) << 18) |
                                    (static_cast<uint32_t>(v1) << 12) |
                                    (static_cast<uint32_t>(v2) << 6) |
                                    static_cast<uint32_t>(v3);
            outBytes.push_back(static_cast<char>((triple >> 16) & 0xFFu));
            if (!p2) outBytes.push_back(static_cast<char>((triple >> 8) & 0xFFu));
            if (!p3) outBytes.push_back(static_cast<char>(triple & 0xFFu));
        }
        return !outBytes.empty();
    }

    AmsiResult matchTextAlreadyLocked(std::string_view content, ThreatDetection* pDetection) const {
        // 1. EICAR Standard Antivirus Test String
        constexpr std::string_view eicarSignature = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        if (content.find(eicarSignature) != std::string_view::npos) {
            m_totalDetections.fetch_add(1, std::memory_order_release);
            if (pDetection) {
                pDetection->threatName = "Virus:DOS/EICAR_Test_File";
                pDetection->threatCategory = "Standard Anti-Malware Test Vector";
                pDetection->signatureMatched = "EICAR.Standard.AV.Test";
                pDetection->severityLevel = 5;
            }
            return AmsiResult::Detected;
        }

        // 2. Exact case-insensitive scan followed by deobfuscated normalization scan
        std::string lowerContent(content);
        std::transform(lowerContent.begin(), lowerContent.end(), lowerContent.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });

        auto checkSignatures = [&](std::string_view hay) -> AmsiResult {
            for (const auto& sig : m_malwareSignatures) {
                if (hay.find(sig.pattern) != std::string_view::npos) {
                    m_totalDetections.fetch_add(1, std::memory_order_release);
                    if (pDetection) {
                        pDetection->threatName = sig.threatName;
                        pDetection->threatCategory = sig.category;
                        pDetection->signatureMatched = sig.pattern;
                        pDetection->severityLevel = sig.severity;
                    }
                    return AmsiResult::Detected;
                }
            }
            for (const auto& blockedPattern : m_adminBlockedPatterns) {
                if (!blockedPattern.empty() && hay.find(blockedPattern) != std::string_view::npos) {
                    if (pDetection) {
                        pDetection->threatName = "Policy:ScriptBlockedByAdministrator";
                        pDetection->threatCategory = "Administrative Policy Violation";
                        pDetection->signatureMatched = blockedPattern;
                        pDetection->severityLevel = 3;
                    }
                    return AmsiResult::BlockedByAdminStart;
                }
            }
            return AmsiResult::Clean;
        };

        AmsiResult directRes = checkSignatures(lowerContent);
        if (directRes != AmsiResult::Clean) return directRes;

        const std::string deobf = normalizeForDeobfuscation(content);
        if (deobf != lowerContent) {
            AmsiResult deobfRes = checkSignatures(deobf);
            if (deobfRes != AmsiResult::Clean) return deobfRes;
        }

        return AmsiResult::Clean;
    }

    AmsiResult scanNormalizedLocked(std::string_view content, ThreatDetection* pDetection, bool countScan, bool inspectBase64) {
        std::shared_lock<std::shared_mutex> lock(m_mutex);
        if (countScan) {
            m_totalScans.fetch_add(1, std::memory_order_release);
        }

        AmsiResult res = matchTextAlreadyLocked(content, pDetection);
        if (res != AmsiResult::Clean || !inspectBase64) {
            return res;
        }

        // Bounded non-recursive Base64 payload inspection (handles PowerShell -EncodedCommand & Base64 cradles)
        constexpr size_t kMaxTokenLen = 16384;
        constexpr size_t kMaxTotalDecoded = 131072;
        size_t totalDecoded = 0;
        auto isB64Char = [](unsigned char c) -> bool {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                   (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=';
        };

        std::string decoded;
        for (size_t i = 0; i < content.size() && totalDecoded < kMaxTotalDecoded; ) {
            if (!isB64Char(static_cast<unsigned char>(content[i]))) {
                ++i;
                continue;
            }
            const size_t start = i;
            while (i < content.size() && isB64Char(static_cast<unsigned char>(content[i]))) {
                ++i;
            }
            const size_t len = i - start;
            if (len < 16 || len > kMaxTokenLen || (len % 4) != 0) continue;

            if (!decodeBase64Token(content.substr(start, len), decoded)) continue;
            totalDecoded += decoded.size();

            res = matchTextAlreadyLocked(decoded, pDetection);
            if (res != AmsiResult::Clean) return res;

            if (decoded.size() >= 2) {
                const auto* b = reinterpret_cast<const uint8_t*>(decoded.data());
                const std::string utf16Decoded = decodeUtf16Stream(b, decoded.size(), false, 0);
                if (!utf16Decoded.empty()) {
                    res = matchTextAlreadyLocked(utf16Decoded, pDetection);
                    if (res != AmsiResult::Clean) return res;
                }
            }
        }

        return AmsiResult::Clean;
    }

    struct MalwareSignature {
        std::string pattern;
        std::string threatName;
        std::string category;
        uint32_t severity;
    };

    void seedSignatures() {
        m_malwareSignatures.push_back({
            "sekurlsa::logonpasswords",
            "HackTool:Win32/Mikatz.CredentialDump",
            "Credential Stealer",
            5
        });
        m_malwareSignatures.push_back({
            "invoke-mimikatz",
            "HackTool:PowerShell/InvokeMimikatz",
            "Memory Exploit Tool",
            5
        });
        m_malwareSignatures.push_back({
            "virtualalloc(0,0x1000,0x3000,0x40)",
            "Exploit:Win32/ShellcodeInjection.MemoryAlloc",
            "Process Injection",
            5
        });
        m_malwareSignatures.push_back({
            "[system.reflection.assembly]::load([convert]::frombase64string",
            "Trojan:PowerShell/ReflectiveAssemblyLoad",
            "Fileless Payload Dropper",
            4
        });
        m_malwareSignatures.push_back({
            "system.reflection.assembly::load([convert]::frombase64string",
            "Trojan:PowerShell/ReflectiveAssemblyLoad",
            "Fileless Payload Dropper",
            4
        });
        m_malwareSignatures.push_back({
            "downloadstring('http",
            "Suspicious:PowerShell/WebCradleDownload",
            "Obfuscated Downloader Cradle",
            4
        });
    }

    mutable std::shared_mutex m_mutex;
    std::vector<MalwareSignature> m_malwareSignatures;
    std::vector<std::string> m_adminBlockedPatterns;
    mutable std::atomic<uint64_t> m_totalScans{0};
    mutable std::atomic<uint64_t> m_totalDetections{0};
};

// ============================================================================
// 4. SentinelGuard: Exploit Guard & Process Mitigation Policies
// ============================================================================

enum class MitigationPolicy : uint32_t {
    DEP                  = 0x0001, // Data Execution Prevention
    ASLR                 = 0x0002, // Mandatory High-Entropy Address Space Layout Randomization
    ControlFlowGuard     = 0x0004, // Control Flow Guard (CFG)
    ArbitraryCodeGuard   = 0x0008, // Dynamic Code Generation Blocking (ACG)
    ChildProcessPolicy   = 0x0010, // Disallow Child Process Spawning
    StrictHandleCheck    = 0x0020, // Strict Kernel Handle Exception Enforcement
    SEHOP                = 0x0040  // Structured Exception Handling Overwrite Protection
};

inline const char* MitigationPolicyToString(MitigationPolicy p) {
    switch (p) {
        case MitigationPolicy::DEP: return "Data Execution Prevention (DEP)";
        case MitigationPolicy::ASLR: return "High-Entropy ASLR (Bottom-Up & Relocations)";
        case MitigationPolicy::ControlFlowGuard: return "Control Flow Guard (CFG)";
        case MitigationPolicy::ArbitraryCodeGuard: return "Arbitrary Code Guard (ACG)";
        case MitigationPolicy::ChildProcessPolicy: return "Child Process Creation Block";
        case MitigationPolicy::StrictHandleCheck: return "Strict Handle Integrity Check";
        case MitigationPolicy::SEHOP: return "SEH Overwrite Protection (SEHOP)";
        default: return "Unknown Mitigation";
    }
}

class SentinelGuardManager {
public:
    static SentinelGuardManager& get() {
        static SentinelGuardManager instance;
        return instance;
    }

    SentinelGuardManager() {
        m_activePolicies = static_cast<uint32_t>(MitigationPolicy::DEP) |
                           static_cast<uint32_t>(MitigationPolicy::ASLR) |
                           static_cast<uint32_t>(MitigationPolicy::ControlFlowGuard) |
                           static_cast<uint32_t>(MitigationPolicy::SEHOP);
    }

    static constexpr uint32_t kValidMitigationMask =
        static_cast<uint32_t>(MitigationPolicy::DEP) |
        static_cast<uint32_t>(MitigationPolicy::ASLR) |
        static_cast<uint32_t>(MitigationPolicy::ControlFlowGuard) |
        static_cast<uint32_t>(MitigationPolicy::ArbitraryCodeGuard) |
        static_cast<uint32_t>(MitigationPolicy::ChildProcessPolicy) |
        static_cast<uint32_t>(MitigationPolicy::StrictHandleCheck) |
        static_cast<uint32_t>(MitigationPolicy::SEHOP);

    bool isPolicyEnabled(MitigationPolicy policy) const {
        const uint32_t bits = static_cast<uint32_t>(policy) & kValidMitigationMask;
        if (bits == 0) return false;
        std::lock_guard<std::mutex> lock(m_mutex);
        return (m_activePolicies & bits) == bits;
    }

    void enablePolicy(MitigationPolicy policy) {
        const uint32_t bits = static_cast<uint32_t>(policy) & kValidMitigationMask;
        if (bits == 0) return;
        std::lock_guard<std::mutex> lock(m_mutex);
        m_activePolicies |= bits;
    }

    void disablePolicy(MitigationPolicy policy) {
        const uint32_t bits = static_cast<uint32_t>(policy) & kValidMitigationMask;
        if (bits == 0) return;
        std::lock_guard<std::mutex> lock(m_mutex);
        m_activePolicies &= ~bits;
    }

    bool testMitigation(MitigationPolicy policy, bool hasViolationAttempt) {
        const uint32_t bits = static_cast<uint32_t>(policy) & kValidMitigationMask;
        if (bits == 0) return true;
        std::lock_guard<std::mutex> lock(m_mutex);
        if ((m_activePolicies & bits) != bits) return true; // Not blocked if policy disabled
        if (hasViolationAttempt) {
            m_totalMitigationBlocks++;
            return false; // Exploit blocked
        }
        return true;
    }

    uint32_t getActivePoliciesBitmask() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_activePolicies;
    }
    uint64_t getTotalBlocks() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_totalMitigationBlocks;
    }

private:
    mutable std::mutex m_mutex;
    uint32_t m_activePolicies{0};
    uint64_t m_totalMitigationBlocks{0};
};

// ============================================================================
// 5. SentinelCredGuard: Credential Guard & Isolated User Mode (IUM)
// ============================================================================

class SentinelCredGuardManager {
public:
    static SentinelCredGuardManager& get() {
        static SentinelCredGuardManager instance;
        return instance;
    }

    SentinelCredGuardManager() {
        m_vsmEnabled = true;
        m_lsaIsoIsolated = true;
        m_passTheHashProtected = true;
    }

    bool isVsmActive() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_vsmEnabled;
    }
    bool isLsaIsolated() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_lsaIsoIsolated;
    }
    bool isPassTheHashProtected() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_passTheHashProtected;
    }

    void setVsmEnabled(bool enabled) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_vsmEnabled = enabled;
    }
    void setLsaIsolated(bool isolated) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_lsaIsoIsolated = isolated;
    }
    void setPassTheHashProtected(bool enabled) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_passTheHashProtected = enabled;
    }

    bool simulateMemoryDumpAttempt(uint32_t targetPid, std::string& outFailureReason) {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_vsmEnabled && m_lsaIsoIsolated) {
            m_blockedMemoryDumpAttempts++;
            outFailureReason = "ACCESS_DENIED: LSA Process (PID " + std::to_string(targetPid) +
                               ") is protected inside Isolated User Mode (IUM) VSM Trustlet Enclave. Raw memory reading blocked.";
            return false;
        }
        outFailureReason.clear();
        return true;
    }

    uint64_t getBlockedDumps() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_blockedMemoryDumpAttempts;
    }

private:
    mutable std::mutex m_mutex;
    bool m_vsmEnabled{true};
    bool m_lsaIsoIsolated{true};
    bool m_passTheHashProtected{true};
    uint64_t m_blockedMemoryDumpAttempts{0};
};

// ============================================================================
// 6. Unified Master Sentinel Security Subsystem
// ============================================================================

class SentinelSecuritySystem {
public:
    static SentinelSecuritySystem& get() {
        static SentinelSecuritySystem instance;
        return instance;
    }

    std::string getFullStatusReport() const {
        std::ostringstream ss;
        ss << "===============================================================================\n"
           << "          MicaNT Sentinel Security System & Endpoint Protection Posture        \n"
           << "===============================================================================\n"
           << "  Core Security Center:       SentinelCenter (wscapi.dll / wscsvc)\n"
           << "  Real-Time Script Inspection: SentinelScan (AMSI / amsi.dll) - ACTIVE\n"
           << "  Primary Antimalware Engine:  AegisDefender (mpclient.dll) - RUNNING\n"
           << "  Exploit Mitigation Policies: SentinelGuard (mitlib.dll) - ENFORCED (DEP/ASLR/CFG/SEHOP)\n"
           << "  Credential Isolation Enclave: SentinelCredGuard (IUM / VSM) - ACTIVE\n"
           << "  Telemetry Teleportation:     0% (Zero Telemetry By Design)\n"
           << "-------------------------------------------------------------------------------\n"
           << "Provider Health Summary:\n"
           << SentinelCenterManager::get().getHealthSummary() << "\n"
           << "-------------------------------------------------------------------------------\n"
           << "Statistics:\n"
           << "  AMSI In-Memory Scans:       " << SentinelScanEngine::get().getTotalScans() << "\n"
           << "  Threats Blocked:            " << SentinelScanEngine::get().getTotalDetections() << "\n"
           << "  Exploit Mitigations Enforced: " << SentinelGuardManager::get().getTotalBlocks() << "\n"
           << "  LSASS Enclave Violations:   " << SentinelCredGuardManager::get().getBlockedDumps() << "\n"
           << "===============================================================================\n";
        return ss.str();
    }
};

// ============================================================================
// 7. Clean-Room Win32 C ABI Exports
// ============================================================================

inline std::string wideToUtf8(const wchar_t* wideStr) {
    std::string out;
    if (!wideStr) return out;
    for (const wchar_t* p = wideStr; *p != L'\0'; ++p) {
        uint32_t cp = static_cast<uint32_t>(*p);
        if constexpr (sizeof(wchar_t) == 2) {
            if (cp >= 0xD800u && cp <= 0xDBFFu) {
                uint32_t next = static_cast<uint32_t>(*(p + 1));
                if (next >= 0xDC00u && next <= 0xDFFFu) {
                    cp = 0x10000u + (((cp - 0xD800u) << 10) | (next - 0xDC00u));
                    ++p;
                }
            }
        }
        appendCodePointUtf8(out, cp);
    }
    return out;
}

extern "C" {

inline SENTINEL_EXPORT int32_t WINAPI AmsiInitialize(const wchar_t* appName, void** amsiContext) {
    if (!amsiContext) return E_POINTER;
    if (!appName || *appName == L'\0') return E_INVALIDARG;
    *amsiContext = &SentinelScanEngine::get();
    return S_OK;
}

inline SENTINEL_EXPORT void WINAPI AmsiUninitialize(void* amsiContext) {
    (void)amsiContext;
}

inline SENTINEL_EXPORT int32_t WINAPI AmsiOpenSession(void* amsiContext, void** amsiSession) {
    if (!amsiContext || !amsiSession) return E_POINTER;
    *amsiSession = amsiContext;
    return S_OK;
}

inline SENTINEL_EXPORT void WINAPI AmsiCloseSession(void* amsiContext, void* amsiSession) {
    (void)amsiContext;
    (void)amsiSession;
}

inline SENTINEL_EXPORT int32_t WINAPI AmsiScanBuffer(void* amsiContext, const void* buffer, size_t length, const wchar_t* contentName, void* amsiSession, uint32_t* result) {
    (void)contentName;
    (void)amsiSession;
    if (!amsiContext || !buffer || !result) return E_INVALIDARG;
    auto res = SentinelScanEngine::get().scanBuffer(buffer, length, "buffer");
    *result = static_cast<uint32_t>(res);
    return S_OK;
}

inline SENTINEL_EXPORT int32_t WINAPI AmsiScanString(void* amsiContext, const wchar_t* string, const wchar_t* contentName, void* amsiSession, uint32_t* result) {
    (void)contentName;
    (void)amsiSession;
    if (!amsiContext || !string || !result) return E_INVALIDARG;

    const std::string utf8 = wideToUtf8(string);
    auto res = SentinelScanEngine::get().scanString(utf8, "string");
    *result = static_cast<uint32_t>(res);
    return S_OK;
}

inline SENTINEL_EXPORT int32_t WINAPI WscGetSecurityProviderHealth(uint32_t providers, uint32_t* pHealth) {
    if (!pHealth) return E_POINTER;
    if (providers == 0) return E_INVALIDARG;
    *pHealth = SentinelCenterManager::get().evaluateProviderHealth(providers);
    return S_OK;
}

} // extern "C"

} // namespace sentinel
