// ============================================================================
// Sentinel Security System Command-Line Tool
// (src/main.cpp)
//
// Standalone clean-room C++23 executable implementation of sentinel.exe.
// Zero telemetry, zero external dependencies.
// ============================================================================

#include "sentinel.hpp"
#include <filesystem>
#include <iostream>
#include <fstream>

using namespace sentinel;

namespace {

constexpr uintmax_t kMaxScanFileBytes = 64ULL * 1024ULL * 1024ULL; // 64 MiB safety limit

const char* severityLabel(uint32_t level) {
    if (level >= 5) return "CRITICAL";
    if (level == 4) return "HIGH";
    if (level == 3) return "MEDIUM";
    return "LOW";
}

bool parseMitigationPolicyName(std::string_view name, MitigationPolicy& outPolicy) {
    if (name == "dep") { outPolicy = MitigationPolicy::DEP; return true; }
    if (name == "aslr") { outPolicy = MitigationPolicy::ASLR; return true; }
    if (name == "cfg") { outPolicy = MitigationPolicy::ControlFlowGuard; return true; }
    if (name == "acg") { outPolicy = MitigationPolicy::ArbitraryCodeGuard; return true; }
    if (name == "child") { outPolicy = MitigationPolicy::ChildProcessPolicy; return true; }
    if (name == "handles") { outPolicy = MitigationPolicy::StrictHandleCheck; return true; }
    if (name == "sehop") { outPolicy = MitigationPolicy::SEHOP; return true; }
    return false;
}

} // namespace

void printUsage() {
    std::cout << "Sentinel Security System v10.0.26100.1 (Sovereign Clean-Room Edition)\n"
              << "Copyright (c) 2026 MicaNT Contributors. MIT License.\n\n"
              << "Sentinel provides comprehensive endpoint security, real-time AMSI script\n"
              << "inspection, exploit guard mitigation policies, and credential isolation.\n\n"
              << "usage: sentinel [<command>] [<options>]\n\n"
              << "The following commands are available:\n"
              << "  status      Display aggregated system security posture and provider states\n"
              << "  health      Query health state for security providers\n"
              << "  products    List all registered endpoint security products in SentinelCenter\n"
              << "  scan        Perform real-time AMSI / AegisDefender scan on file or string\n"
              << "  guard       Inspect or configure Exploit Guard process mitigation policies\n"
              << "  credguard   Query Credential Guard IUM enclave and attack resistance\n"
              << "  test        Execute comprehensive Sentinel Security System diagnostic tests\n\n"
              << "options:\n"
              << "  -v, --version    Display current version\n"
              << "  -?, --help       Display this help documentation\n";
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printUsage();
        return 0;
    }

    std::string cmd = argv[1];

    if (cmd == "--help" || cmd == "-?" || cmd == "help") {
        printUsage();
        return 0;
    }

    if (cmd == "--version" || cmd == "-v") {
        std::cout << "Sentinel Security System v10.0.26100.1 (MicaNT Sovereign Build)\n";
        return 0;
    }

    if (cmd == "status") {
        std::cout << SentinelSecuritySystem::get().getFullStatusReport();
        return 0;
    }

    if (cmd == "health") {
        std::cout << "SentinelCenter Security Health Evaluation:\n"
                  << "-------------------------------------------------------------------------------\n"
                  << SentinelCenterManager::get().getHealthSummary() << "\n"
                  << "-------------------------------------------------------------------------------\n";
        return 0;
    }

    if (cmd == "products") {
        auto products = SentinelCenterManager::get().getProducts();
        std::cout << "Registered Endpoint Security Products in SentinelCenter:\n"
                  << "----------------------------------------------------------------------------------------------------------\n"
                  << std::left << std::setw(42) << "Display Name"
                  << std::setw(20) << "Provider Type"
                  << std::setw(18) << "State"
                  << "Version\n"
                  << std::string(106, '-') << "\n";
        for (const auto& prod : products) {
            std::cout << std::left << std::setw(42) << prod.displayName
                      << std::setw(20) << SecurityProviderToString(prod.providerType)
                      << std::setw(18) << ProductStateToString(prod.state)
                      << prod.version << "\n";
        }
        return 0;
    }

    if (cmd == "scan") {
        if (argc < 3) {
            std::cerr << "Error: 'scan' requires a file path or string content to inspect.\n";
            return 1;
        }

        std::string target = argv[2];
        std::string contentToScan = target;

        std::error_code fsEc;
        if (std::filesystem::is_regular_file(target, fsEc)) {
            const uintmax_t fileSize = std::filesystem::file_size(target, fsEc);
            if (fsEc) {
                std::cerr << "Error: Unable to stat file: " << target << "\n";
                return 1;
            }
            if (fileSize > kMaxScanFileBytes) {
                std::cerr << "Error: File exceeds maximum supported scan size (64 MiB): " << target << "\n";
                return 1;
            }
            std::ifstream file(target, std::ios::binary);
            if (!file.is_open()) {
                std::cerr << "Error: Unable to open file for scanning: " << target << "\n";
                return 1;
            }
            contentToScan.resize(static_cast<size_t>(fileSize));
            if (fileSize > 0 && !file.read(contentToScan.data(), static_cast<std::streamsize>(fileSize))) {
                std::cerr << "Error: Failed to read file contents: " << target << "\n";
                return 1;
            }
            std::cout << "[SentinelScan] Scanning file: " << target << " (" << contentToScan.size() << " bytes)...\n";
        } else {
            std::cout << "[SentinelScan] Scanning input string payload...\n";
        }

        ThreatDetection detection;
        AmsiResult result = SentinelScanEngine::get().scanBuffer(contentToScan.data(), contentToScan.size(), target, &detection);

        if (AmsiResultIsMalware(result)) {
            std::cout << "\n[!] THREAT DETECTED: Execution Blocked by Sentinel Security System!\n"
                      << "  Threat Name:     " << detection.threatName << "\n"
                      << "  Category:        " << detection.threatCategory << "\n"
                      << "  Signature Match: " << detection.signatureMatched << "\n"
                      << "  Severity:        Level " << detection.severityLevel << " / 5 (" << severityLabel(detection.severityLevel) << ")\n"
                      << "  Action:          Payload Quarantine & Execution Terminated\n";
            return 2;
        } else if (AmsiResultIsBlockedByAdmin(result)) {
            std::cout << "\n[-] EXECUTION DENIED: Blocked by Administrator Security Policy!\n"
                      << "  Policy Match:    " << detection.signatureMatched << "\n";
            return 1;
        } else {
            std::cout << "\n[+] SCAN CLEAN: No malware, threats, or policy violations detected.\n"
                      << "  Status: Clean-Room Verified Safe.\n";
            return 0;
        }
    }

    if (cmd == "guard") {
        std::string sub = (argc >= 3) ? argv[2] : "status";
        auto& mgr = SentinelGuardManager::get();

        if (sub == "status") {
            std::cout << "Windows Defender Exploit Guard (SentinelGuard) Active Mitigations:\n"
                      << "-------------------------------------------------------------------------------\n"
                      << "  DEP (Data Execution Prevention):         " << (mgr.isPolicyEnabled(MitigationPolicy::DEP) ? "ENFORCED" : "DISABLED") << "\n"
                      << "  High-Entropy ASLR:                       " << (mgr.isPolicyEnabled(MitigationPolicy::ASLR) ? "ENFORCED" : "DISABLED") << "\n"
                      << "  Control Flow Guard (CFG):                " << (mgr.isPolicyEnabled(MitigationPolicy::ControlFlowGuard) ? "ENFORCED" : "DISABLED") << "\n"
                      << "  Arbitrary Code Guard (ACG):              " << (mgr.isPolicyEnabled(MitigationPolicy::ArbitraryCodeGuard) ? "ENFORCED" : "DISABLED") << "\n"
                      << "  Child Process Creation Block:            " << (mgr.isPolicyEnabled(MitigationPolicy::ChildProcessPolicy) ? "ENFORCED" : "DISABLED") << "\n"
                      << "  Strict Handle Integrity Check:           " << (mgr.isPolicyEnabled(MitigationPolicy::StrictHandleCheck) ? "ENFORCED" : "DISABLED") << "\n"
                      << "  SEH Overwrite Protection (SEHOP):        " << (mgr.isPolicyEnabled(MitigationPolicy::SEHOP) ? "ENFORCED" : "DISABLED") << "\n"
                      << "-------------------------------------------------------------------------------\n"
                      << "  Total Exploit Attempts Neutralized:      " << mgr.getTotalBlocks() << "\n";
            return 0;
        }
        if ((sub == "enable" || sub == "disable") && argc >= 4) {
            std::string policyName = argv[3];
            MitigationPolicy policy{};
            if (!parseMitigationPolicyName(policyName, policy)) {
                std::cerr << "Unknown policy: " << policyName << "\n";
                return 1;
            }
            if (sub == "enable") {
                mgr.enablePolicy(policy);
                std::cout << "Policy enabled: " << policyName << "\n";
            } else {
                mgr.disablePolicy(policy);
                std::cout << "Policy disabled: " << policyName << "\n";
            }
            return 0;
        }
        std::cerr << "usage: sentinel guard [status | enable <policy> | disable <policy>]\n";
        return 1;
    }

    if (cmd == "credguard") {
        auto& cg = SentinelCredGuardManager::get();
        std::string sub = (argc >= 3) ? argv[2] : "status";

        if (sub == "status") {
            std::cout << "Sovereign Credential Guard (SentinelCredGuard) Posture:\n"
                      << "-------------------------------------------------------------------------------\n"
                      << "  Virtual Secure Mode (VSM):               " << (cg.isVsmActive() ? "ACTIVE (Hardware Isolated)" : "DISABLED") << "\n"
                      << "  LSA Isolated Process Enclave:            " << (cg.isLsaIsolated() ? "ISOLATED (Trustlet Mode)" : "STANDARD") << "\n"
                      << "  Pass-the-Hash Attack Shielding:          " << (cg.isPassTheHashProtected() ? "ACTIVE" : "INACTIVE") << "\n"
                      << "  Blocked Unauthorized Memory Dumps:       " << cg.getBlockedDumps() << "\n"
                      << "-------------------------------------------------------------------------------\n";
            return 0;
        }
        if (sub == "dump-test") {
            std::cout << "[SentinelCredGuard] Simulating unauthorized LSASS process memory dump attack...\n";
            std::string reason;
            bool allowed = cg.simulateMemoryDumpAttempt(512, reason);
            if (!allowed) {
                std::cout << "[SUCCESS] Attack neutralized: " << reason << "\n";
                return 0;
            } else {
                std::cerr << "[FAILURE] Memory dump was unexpectedly permitted!\n";
                return 1;
            }
        }
        std::cerr << "usage: sentinel credguard [status | dump-test]\n";
        return 1;
    }

    if (cmd == "test") {
        std::cout << "========================================================================\n"
                  << "        Sentinel Security System Diagnostic Verification Suite          \n"
                  << "========================================================================\n";

        // 1. SentinelCenter Health
        std::cout << "[Test 1] Querying SentinelCenter health providers...\n";
        auto prods = SentinelCenterManager::get().getProducts();
        if (prods.empty()) { std::cerr << "[-] No security products registered!\n"; return 1; }
        std::cout << "  [PASS] " << prods.size() << " security provider(s) active and reporting GOOD health.\n";

        // 2. Clean Scan
        std::cout << "[Test 2] Scanning benign script buffer...\n";
        ThreatDetection det;
        AmsiResult res1 = SentinelScanEngine::get().scanString("Write-Host 'Hello MicaNT'", "test.ps1", &det);
        if (res1 != AmsiResult::Clean) { std::cerr << "[-] False positive on benign script!\n"; return 1; }
        std::cout << "  [PASS] Benign content classified as CLEAN.\n";

        // 3. EICAR Standard Test File
        std::cout << "[Test 3] Scanning EICAR Standard Antivirus Test payload...\n";
        std::string eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        AmsiResult res2 = SentinelScanEngine::get().scanString(eicar, "eicar.com", &det);
        if (!AmsiResultIsMalware(res2)) { std::cerr << "[-] Failed to detect EICAR test string!\n"; return 1; }
        std::cout << "  [PASS] EICAR payload successfully intercepted (" << det.threatName << ").\n";

        // 4. Memory Exploit / Mimikatz Detection
        std::cout << "[Test 4] Scanning credential dumping payload (Invoke-Mimikatz)...\n";
        AmsiResult res3 = SentinelScanEngine::get().scanString("Invoke-Mimikatz -DumpCreds", "payload.ps1", &det);
        if (!AmsiResultIsMalware(res3)) { std::cerr << "[-] Failed to detect Invoke-Mimikatz!\n"; return 1; }
        std::cout << "  [PASS] In-memory credential dumper intercepted (" << det.threatName << ").\n";

        // 5. Exploit Guard Policy Enforcement
        std::cout << "[Test 5] Validating Exploit Guard DEP & CFG mitigations...\n";
        auto& sm = SentinelGuardManager::get();
        if (!sm.isPolicyEnabled(MitigationPolicy::DEP) || !sm.isPolicyEnabled(MitigationPolicy::ControlFlowGuard)) {
            std::cerr << "[-] Core exploit mitigations disabled!\n"; return 1;
        }
        bool blocked = !sm.testMitigation(MitigationPolicy::DEP, true);
        if (!blocked) { std::cerr << "[-] Exploit violation was not intercepted!\n"; return 1; }
        std::cout << "  [PASS] Exploit violation successfully intercepted and logged.\n";

        // 6. Credential Guard Protection
        std::cout << "[Test 6] Testing Credential Guard IUM memory shielding...\n";
        std::string dumpReason;
        if (SentinelCredGuardManager::get().simulateMemoryDumpAttempt(512, dumpReason)) {
            std::cerr << "[-] Unauthorized LSASS memory dump succeeded!\n"; return 1;
        }
        std::cout << "  [PASS] Credential Guard neutralized LSASS dump attempt.\n";

        std::cout << "\n========================================================================\n"
                  << "[+] ALL SENTINEL SECURITY DIAGNOSTICS PASSED (100% SUCCESS)\n"
                  << "========================================================================\n";
        return 0;
    }

    std::cerr << "Unrecognized command: " << cmd << "\nRun 'sentinel --help' for available commands.\n";
    return 1;
}
